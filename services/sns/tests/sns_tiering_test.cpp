// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Task 8, Requirement 8.1: a FIFO topic's archive in object storage
// (sns_tiering.hpp). Sealed segments every subscription has passed go to
// the tier and leave every replica; a read fetches one back and stops at
// the next segment it lacks instead of skipping it; fetched copies are
// evicted again; trims and topic deletions delete the objects; snapshots
// carry the tiered segments without fetching them; and the S3 client signs
// what a SigV4 verifier accepts.

#define BOOST_TEST_MODULE sns_tiering_test

#include <boost/test/unit_test.hpp>

#include <kythira/sns/sns_delivery.hpp>
#include <kythira/sns/sns_tiering.hpp>
#include <kythira/sns/sns_topic_state_machine.hpp>

#include <raft/record_segment_store.hpp>
#include <raft/sigv4_verifier.hpp>

#include <unistd.h>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <system_error>
#include <vector>

namespace s = kythira::sns;
namespace http = boost::beast::http;

using sm_type = s::topic_state_machine<std::uint64_t>;

BOOST_TEST_DONT_PRINT_LOG_VALUE(s::apply_status)

namespace {

const std::string account = "123456789012";

struct temp_dir {
    std::filesystem::path _path;
    temp_dir() {
        static int counter = 0;
        _path = std::filesystem::temp_directory_path() /
                ("sns_tier_test." + std::to_string(::getpid()) + "." + std::to_string(++counter));
        std::filesystem::remove_all(_path);
        std::filesystem::create_directories(_path);
    }
    ~temp_dir() {
        std::error_code ec;
        std::filesystem::remove_all(_path, ec);
    }
    temp_dir(const temp_dir&) = delete;
    auto operator=(const temp_dir&) -> temp_dir& = delete;
    temp_dir(temp_dir&&) = delete;
    auto operator=(temp_dir&&) -> temp_dir& = delete;
};

auto small_segments(const std::filesystem::path& dir) -> kythira::record_segment_store_options {
    kythira::record_segment_store_options o;
    o._data_dir = dir;
    o._max_segment_bytes = 2048;
    o._barriers_enabled = false;
    return o;
}

auto bytes_of(std::string_view text) -> std::vector<std::byte> {
    std::vector<std::byte> out;
    for (const char c : text) {
        out.push_back(static_cast<std::byte>(c));
    }
    return out;
}

/// An object store in memory, counting what it was asked.
struct memory_tier {
    std::shared_ptr<std::map<std::string, std::string>> _objects =
        std::make_shared<std::map<std::string, std::string>>();
    std::shared_ptr<int> _gets = std::make_shared<int>(0);
    std::shared_ptr<bool> _down = std::make_shared<bool>(false);

    [[nodiscard]] auto store() const -> s::tier_store {
        s::tier_store t;
        t._prefix = "archive/";
        t._put = [o = _objects, down = _down](const std::string& k, std::string_view b) {
            if (*down) {
                throw s::tier_error("down");
            }
            (*o)[k] = std::string(b);
        };
        t._get = [o = _objects, g = _gets,
                  down = _down](const std::string& k) -> std::optional<std::string> {
            ++*g;
            if (*down) {
                throw s::tier_error("down");
            }
            const auto it = o->find(k);
            return it == o->end() ? std::nullopt : std::optional(it->second);
        };
        t._remove = [o = _objects, down = _down](const std::string& k) {
            if (*down) {
                throw s::tier_error("down");
            }
            o->erase(k);
        };
        return t;
    }
};

/// One replica of a FIFO topic under an archive, with `n` messages of 300
/// bytes, so the 2 KiB segments roll every few messages.
struct archive {
    temp_dir _dir;
    std::unique_ptr<kythira::record_segment_store> _store;
    std::unique_ptr<sm_type> _sm;
    std::uint64_t _index = 0;
    std::uint64_t topic = 0;
    std::uint64_t sub = 0;
    s::delivery_partition dp{};
    std::uint64_t token = 0;
    memory_tier tier;
    s::fetched_segments fetched;
    std::int64_t now = 1'000'000;

    explicit archive(int n)
        : _store(std::make_unique<kythira::record_segment_store>(small_segments(_dir._path))),
          _sm(std::make_unique<sm_type>(_store.get())) {
        s::create_topic_command c;
        c._account = account;
        c._name = "a.fifo";
        c._fifo = true;
        c._partitions = 1;
        c._delivery_buckets = 1;
        c._attributes["FifoTopic"] = "true";
        c._now_ms = 1000;
        topic = run(c)._id;
        s::subscribe_command sc;
        sc._account = account;
        sc._name = "a.fifo";
        sc._protocol = "sqs";
        sc._endpoint = "q";
        sc._owner = account;
        sub = run(sc)._id;
        dp = {._topic_id = topic, ._partition = 0, ._bucket = 0};
        token = run(s::acquire_lease_command{
                        ._partition = dp, ._owner = "w", ._now_ms = 0, ._duration_ms = 1'000'000})
                    ._id;
        for (int i = 1; i <= n; ++i) {
            s::publish_command p;
            p._account = account;
            p._name = "a.fifo";
            p._now_ms = 10'000 + i * 1000;
            const auto id = "m" + std::to_string(i);
            p._entries.push_back({._partition = 0,
                                  ._message_id = id,
                                  ._group_id = "g",
                                  ._dedup_id = id,
                                  ._payload = bytes_of(std::string(300, 'x'))});
            BOOST_REQUIRE(run(p)._status == s::apply_status::ok);
        }
        _sm->set_tier_fetcher([this](const kythira::record_segment_descriptor& d) {
            if (!s::fetch_from_tier(*_store, tier.store(), d)) {
                return false;
            }
            fetched.note(d._stream, d._first_seq, now);
            return true;
        });
    }

    auto run(const s::topic_command& c) -> s::apply_result {
        return s::decode_result(_sm->apply(s::encode_command(c), ++_index));
    }

    auto commit_cursor(std::uint64_t seq) -> s::apply_status {
        s::commit_delivery_command c{._partition = dp, ._owner = "w", ._token = token};
        c._cursors = {{._subscription_id = sub, ._seq = seq}};
        return run(c)._status;
    }

    [[nodiscard]] auto group() -> s::tiering_group {
        s::tiering_group g;
        g._candidates = [this](std::int64_t before) { return _sm->tier_candidates(before); };
        g._to_seal = [this](std::int64_t before) { return _sm->seal_candidates(before); };
        g._tiered = [this] { return _sm->tiered_segments(); };
        g._untiered = [this] { return _sm->untiered(); };
        g._propose = [this](const s::topic_command& c) {
            return run(c)._status == s::apply_status::ok;
        };
        return g;
    }

    auto pass(bool leader = true, std::int64_t after_ms = 1) -> s::tiering_stats {
        return s::tiering_pass(group(), *_store, tier.store(), fetched,
                               {._tier_after_ms = after_ms, ._keep_fetched_ms = 60'000}, leader,
                               now);
    }

    [[nodiscard]] auto sealed() const -> std::vector<kythira::record_segment_descriptor> {
        return _sm->partition(topic, 0)->_sealed;
    }

    [[nodiscard]] auto local() const -> std::vector<kythira::record_segment_descriptor> {
        return _store->local_segments(s::publish_log_stream(topic, 0));
    }

    [[nodiscard]] auto read(std::uint64_t from, std::size_t max = 1000,
                            bool* unavailable = nullptr) const
        -> std::vector<kythira::segment_record> {
        return s::read_publish_log(*_sm, topic, 0, from, max, unavailable);
    }
};

auto consecutive_from(const std::vector<kythira::segment_record>& recs, std::uint64_t first)
    -> bool {
    for (std::size_t i = 0; i < recs.size(); ++i) {
        if (recs[i]._seq != first + i) {
            return false;
        }
    }
    return true;
}

}  // namespace

BOOST_AUTO_TEST_CASE(object_keys_sort_in_log_order_and_name_the_digest) {
    kythira::record_segment_descriptor d;
    d._stream = "sns/7/0";
    d._first_seq = 42;
    d._sha256[0] = std::byte{0xab};
    const auto key = s::segment_object_key("p/", d);
    BOOST_TEST(key.starts_with("p/sns/segments/736e732f372f30/00000000000000000042-ab00"));
    BOOST_TEST(key.size() == std::string("p/sns/segments/736e732f372f30/").size() + 20 + 1 + 64);
    auto later = d;
    later._first_seq = 1000;
    BOOST_TEST(s::segment_object_key("p/", d) < s::segment_object_key("p/", later));
    BOOST_TEST(s::tier_prefix("p") == "p/");
    BOOST_TEST(s::tier_prefix("") == "");
}

BOOST_AUTO_TEST_CASE(passed_segments_go_to_the_tier_and_leave_the_replica) {
    archive a(60);
    const auto sealed = a.sealed();
    BOOST_REQUIRE_GE(sealed.size(), 4U);
    // Nothing delivered: nothing to tier.
    BOOST_TEST(a.pass()._tiered == 0U);
    // Delivered through the third sealed segment: those three go.
    BOOST_TEST(a.commit_cursor(sealed[2]._last_seq) == s::apply_status::ok);
    // Too young for the tier: they stay.
    BOOST_TEST(a.pass(true, 10'000'000)._tiered == 0U);
    // Not the leader: nothing uploaded.
    BOOST_TEST(a.pass(false)._tiered == 0U);
    const auto st = a.pass();
    BOOST_TEST(st._tiered == 3U);
    BOOST_TEST(st._failures == 0U);
    BOOST_TEST(a.tier._objects->size() == 3U);
    for (std::size_t i = 0; i < 3; ++i) {
        BOOST_TEST(a._sm->partition(a.topic, 0)->is_tiered(sealed[i]._first_seq));
        BOOST_TEST(!a._store->has_segment(sealed[i]));
        BOOST_TEST(a.tier._objects->contains(s::segment_object_key("archive/", sealed[i])));
    }
    BOOST_TEST(a._store->has_segment(sealed[3]));
    // The log in the state is unchanged: tiering moves bytes, not messages.
    BOOST_TEST(a.sealed() == sealed);
    // A second pass has nothing more to do.
    BOOST_TEST(a.pass()._tiered == 0U);
}

BOOST_AUTO_TEST_CASE(an_idle_archive_is_sealed_so_it_reaches_the_tier) {
    // Three messages never fill a segment: the pass seals it first.
    archive a(3);
    BOOST_REQUIRE(a.sealed().empty());
    BOOST_TEST(a.pass()._sealed == 0U);  // not delivered yet
    BOOST_TEST(a.commit_cursor(3) == s::apply_status::ok);
    // Too young: still nothing.
    BOOST_TEST(a.pass(true, 10'000'000)._sealed == 0U);
    // A seal that a publish overtook is a no-op.
    BOOST_TEST(a.run(s::seal_log_command{
                         ._topic_id = a.topic, ._partition = 0, ._first_seq = 1, ._last_seq = 2})
                   ._id == 0U);
    BOOST_TEST(a.sealed().empty());
    const auto st = a.pass();
    BOOST_TEST(st._sealed == 1U);
    BOOST_TEST(st._tiered == 1U);
    BOOST_REQUIRE(a.sealed().size() == 1U);
    BOOST_TEST(a.sealed()[0]._first_seq == 1U);
    BOOST_TEST(a.sealed()[0]._last_seq == 3U);
    BOOST_TEST(a.local().empty());
    // The log carries on in a new segment.
    s::publish_command p;
    p._account = account;
    p._name = "a.fifo";
    p._now_ms = 99'000;
    p._entries.push_back({._partition = 0,
                          ._message_id = "m4",
                          ._group_id = "g",
                          ._dedup_id = "m4",
                          ._payload = bytes_of("four")});
    BOOST_REQUIRE(a.run(p)._status == s::apply_status::ok);
    // A read from the start fetches the tiered segment and runs on into
    // the active one.
    const auto recs = a.read(1);
    BOOST_TEST(consecutive_from(recs, 1));
    BOOST_TEST(recs.size() == 4U);
}

BOOST_AUTO_TEST_CASE(a_read_fetches_a_tiered_segment_back_and_stops_at_the_next) {
    archive a(60);
    const auto sealed = a.sealed();
    BOOST_REQUIRE(a.commit_cursor(sealed[2]._last_seq) == s::apply_status::ok);
    BOOST_REQUIRE(a.pass()._tiered == 3U);

    // From inside the second segment: that one comes back, and the read
    // stops at its end, since the third is not here yet.
    const auto from = sealed[1]._first_seq + 1;
    auto recs = a.read(from);
    BOOST_TEST(*a.tier._gets == 1);
    BOOST_TEST(a._store->has_segment(sealed[1]));
    BOOST_TEST(consecutive_from(recs, from));
    BOOST_REQUIRE(!recs.empty());
    BOOST_TEST(recs.back()._seq == sealed[1]._last_seq);
    // The next read starts at the gap and fetches the third.
    recs = a.read(recs.back()._seq + 1);
    BOOST_TEST(*a.tier._gets == 2);
    BOOST_TEST(consecutive_from(recs, sealed[2]._first_seq));
    // Past the tiered ones the read runs on to the end of the log.
    BOOST_TEST(recs.back()._seq == 60U);
    // A copy already here is read without the tier.
    recs = a.read(from);
    BOOST_TEST(*a.tier._gets == 2);
}

BOOST_AUTO_TEST_CASE(a_tier_that_cannot_answer_reads_as_not_yet) {
    archive a(60);
    const auto sealed = a.sealed();
    BOOST_REQUIRE(a.commit_cursor(sealed[2]._last_seq) == s::apply_status::ok);
    BOOST_REQUIRE(a.pass()._tiered == 3U);
    *a.tier._down = true;
    bool unavailable = false;
    BOOST_TEST(a.read(1, 1000, &unavailable).empty());
    BOOST_TEST(unavailable);
    // A replay's start cannot be found either: 0, so the worker waits.
    BOOST_TEST(s::first_publish_seq_at(*a._sm, a.topic, 0, 0) == 0U);
    // Messages in the active segment read as before.
    unavailable = false;
    BOOST_TEST(!a.read(60, 1000, &unavailable).empty());
    BOOST_TEST(!unavailable);
    *a.tier._down = false;
    BOOST_TEST(s::first_publish_seq_at(*a._sm, a.topic, 0, 0) == 1U);
    // An object gone missing reads as not yet too, never as skipped.
    a.tier._objects->erase(s::segment_object_key("archive/", sealed[2]));
    const auto recs = a.read(sealed[1]._first_seq);
    BOOST_TEST(recs.back()._seq == sealed[1]._last_seq);
    unavailable = false;
    BOOST_TEST(a.read(sealed[2]._first_seq, 1000, &unavailable).empty());
    BOOST_TEST(unavailable);
}

BOOST_AUTO_TEST_CASE(fetched_copies_are_evicted_once_reads_stop_wanting_them) {
    archive a(60);
    const auto sealed = a.sealed();
    BOOST_REQUIRE(a.commit_cursor(sealed[2]._last_seq) == s::apply_status::ok);
    BOOST_REQUIRE(a.pass()._tiered == 3U);
    BOOST_REQUIRE(!a.read(1).empty());
    BOOST_REQUIRE(a._store->has_segment(sealed[0]));
    // Inside the keep time the copy stays, on any node.
    a.now += 30'000;
    BOOST_TEST(a.pass(false)._evicted == 0U);
    a.now += 31'000;
    BOOST_TEST(a.pass(false)._evicted == 1U);
    BOOST_TEST(!a._store->has_segment(sealed[0]));
    // A copy this node did not fetch since it started (none here) or a
    // read after eviction brings it back again.
    BOOST_TEST(!a.read(1).empty());
    BOOST_TEST(a._store->has_segment(sealed[0]));
}

BOOST_AUTO_TEST_CASE(a_trim_or_a_deletion_deletes_the_objects) {
    archive a(60);
    const auto sealed = a.sealed();
    BOOST_REQUIRE(a.commit_cursor(sealed[2]._last_seq) == s::apply_status::ok);
    BOOST_REQUIRE(a.pass()._tiered == 3U);
    // The archive's retention runs out for the first two.
    const auto r = a.run(s::trim_log_command{._topic_id = a.topic,
                                             ._now_ms = sealed[1]._last_timestamp_ms + 1000,
                                             ._retention_ms = 1000});
    BOOST_TEST(r._id == sealed[1]._last_seq + 1);
    BOOST_TEST(a._sm->untiered().size() == 2U);
    BOOST_TEST(a._sm->partition(a.topic, 0)->_tiered.size() == 1U);
    // While the store is down the objects wait.
    *a.tier._down = true;
    BOOST_TEST(a.pass()._failures == 2U);
    BOOST_TEST(a._sm->untiered().size() == 2U);
    *a.tier._down = false;
    BOOST_TEST(a.pass()._deleted == 2U);
    BOOST_TEST(a._sm->untiered().empty());
    BOOST_TEST(a.tier._objects->size() == 1U);

    // Deleting the topic sends the last one the same way.
    BOOST_TEST(a.run(s::delete_topic_command{._account = account, ._name = "a.fifo"})._status ==
               s::apply_status::ok);
    BOOST_TEST(a._sm->untiered().size() == 1U);
    BOOST_TEST(a.pass()._deleted == 1U);
    BOOST_TEST(a.tier._objects->empty());
}

BOOST_AUTO_TEST_CASE(a_tier_entry_must_name_the_sealed_segment) {
    archive a(60);
    const auto sealed = a.sealed();
    auto wrong = sealed[0]._sha256;
    wrong[0] ^= std::byte{1};
    BOOST_TEST(a.run(s::tier_segment_command{._topic_id = a.topic,
                                             ._partition = 0,
                                             ._first_seq = sealed[0]._first_seq,
                                             ._sha256 = wrong})
                   ._status == s::apply_status::invalid_parameter);
    BOOST_TEST(a.run(s::tier_segment_command{._topic_id = a.topic,
                                             ._partition = 0,
                                             ._first_seq = sealed[0]._first_seq + 1,
                                             ._sha256 = sealed[0]._sha256})
                   ._status == s::apply_status::invalid_parameter);
    BOOST_TEST(a._store->has_segment(sealed[0]));
    // Tiering one twice is one tiering.
    const s::tier_segment_command ok{._topic_id = a.topic,
                                     ._partition = 0,
                                     ._first_seq = sealed[0]._first_seq,
                                     ._sha256 = sealed[0]._sha256};
    BOOST_TEST(a.run(ok)._status == s::apply_status::ok);
    BOOST_TEST(a.run(ok)._status == s::apply_status::ok);
    BOOST_TEST(a._sm->partition(a.topic, 0)->_tiered.size() == 1U);
}

BOOST_AUTO_TEST_CASE(a_snapshot_carries_tiered_segments_without_fetching_them) {
    archive a(60);
    const auto sealed = a.sealed();
    BOOST_REQUIRE(a.commit_cursor(sealed[2]._last_seq) == s::apply_status::ok);
    BOOST_REQUIRE(a.pass()._tiered == 3U);
    BOOST_REQUIRE(a.run(s::trim_log_command{._topic_id = a.topic,
                                            ._now_ms = sealed[0]._last_timestamp_ms + 1000,
                                            ._retention_ms = 1000})
                      ._id != 0U);
    const auto snap = a._sm->get_state();

    // A new replica fetches from its peer (here, `a`'s store) only what is
    // not in the tier.
    temp_dir dir;
    kythira::record_segment_store store(small_segments(dir._path));
    std::vector<std::uint64_t> asked;
    sm_type other(&store, [&](const kythira::record_segment_descriptor& d) {
        asked.push_back(d._first_seq);
        const auto bytes = a._store->read_segment_bytes(d._stream, d._first_seq, d._bytes);
        BOOST_REQUIRE(bytes.has_value());
        store.install_segment(d, *bytes);
    });
    other.restore_from_snapshot(snap, 100);
    for (const auto first : asked) {
        BOOST_TEST(!a._sm->partition(a.topic, 0)->is_tiered(first));
    }
    BOOST_TEST(other.partition(a.topic, 0)->_tiered == a._sm->partition(a.topic, 0)->_tiered);
    BOOST_TEST(other.untiered() == a._sm->untiered());
    BOOST_TEST(other.get_state() == snap);
    // And it reads a tiered segment through its own fetcher.
    other.set_tier_fetcher([&](const kythira::record_segment_descriptor& d) {
        return s::fetch_from_tier(store, a.tier.store(), d);
    });
    const auto recs = s::read_publish_log(other, a.topic, 0, sealed[1]._first_seq, 1000);
    BOOST_TEST(consecutive_from(recs, sealed[1]._first_seq));
    BOOST_TEST(recs.back()._seq == sealed[1]._last_seq);
}

// ---- the S3 client -----------------------------------------------------------

namespace {

auto pinned_clock() -> std::chrono::system_clock::time_point {
    return std::chrono::sys_days{std::chrono::year{2026} / 12 / 25} + std::chrono::hours{12};
}

auto s3_config() -> s::s3_tier_config {
    s::s3_tier_config c;
    c._endpoint = "http://127.0.0.1:9000";
    c._region = "us-east-1";
    c._bucket = "archive";
    c._access_key_id = "AKIDEXAMPLE";
    c._secret_access_key = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY";
    c._now = pinned_clock;
    return c;
}

}  // namespace

BOOST_AUTO_TEST_CASE(the_s3_client_signs_what_a_verifier_accepts) {
    const s::s3_tier_client client(s3_config());
    const std::string body = "segment bytes";
    const auto [url, headers] = client.signed_request("PUT", "p/sns/segments/ab/1-cd", body);
    BOOST_TEST(url._target == "/archive/p/sns/segments/ab/1-cd");
    BOOST_TEST(url._host_port == "127.0.0.1:9000");

    namespace sv = kythira::sigv4;
    sv::service_rules rules;
    rules.service = "s3";
    rules.protocol = sv::error_protocol::s3;
    rules.s3_path_rules = true;
    const auto parsed = sv::parse(sv::request{"PUT", url._target, "", headers, body}, rules,
                                  std::chrono::floor<std::chrono::seconds>(pinned_clock()));
    BOOST_REQUIRE(parsed.has_value());
    const sv::credential_scope scope{"20261225", "us-east-1", "s3"};
    const auto want = sv::compute_signature(
        *parsed, sv::derive_signing_key("wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY", scope));
    std::string auth;
    for (const auto& [k, v] : headers) {
        if (k == "Authorization") {
            auth = v;
        }
    }
    BOOST_TEST(auth.ends_with("Signature=" + want));
    BOOST_TEST(auth.find("Credential=AKIDEXAMPLE/20261225/us-east-1/s3/aws4_request") !=
               std::string::npos);
    // A body that differs from the signed one no longer verifies.
    const auto tampered = sv::parse(sv::request{"PUT", url._target, "", headers, "other"}, rules,
                                    std::chrono::floor<std::chrono::seconds>(pinned_clock()));
    BOOST_TEST(!tampered.has_value());
}

BOOST_AUTO_TEST_CASE(the_s3_client_puts_gets_and_deletes) {
    std::map<std::string, std::string> objects;
    unsigned fail_with = 0;
    auto transport = [&](http::verb method, const s::parsed_url& url,
                         const kythira::https_peer::peer_client::headers&,
                         std::string body) -> std::optional<kythira::https_peer::peer_response> {
        if (fail_with == 1) {
            return std::nullopt;
        }
        if (fail_with != 0) {
            return kythira::https_peer::peer_response{fail_with, "<Error/>"};
        }
        switch (method) {
            case http::verb::put:
                objects[url._target] = std::move(body);
                return kythira::https_peer::peer_response{200, ""};
            case http::verb::get: {
                const auto it = objects.find(url._target);
                if (it == objects.end()) {
                    return kythira::https_peer::peer_response{404, "<Error>NoSuchKey</Error>"};
                }
                return kythira::https_peer::peer_response{200, it->second};
            }
            case http::verb::delete_:
                objects.erase(url._target);
                return kythira::https_peer::peer_response{204, ""};
            default:
                return kythira::https_peer::peer_response{405, ""};
        }
    };
    const auto client = std::make_shared<const s::s3_tier_client>(s3_config(), transport);
    const auto tier = s::make_tier_store(client, "p");
    BOOST_TEST(tier._prefix == "p/");
    tier._put("p/k", "bytes");
    BOOST_TEST(objects.at("/archive/p/k") == "bytes");
    BOOST_TEST(tier._get("p/k").value() == "bytes");
    BOOST_TEST(!tier._get("p/missing").has_value());
    tier._remove("p/k");
    tier._remove("p/k");
    BOOST_TEST(objects.empty());
    fail_with = 503;
    BOOST_CHECK_THROW(tier._put("p/k", "bytes"), s::tier_error);
    BOOST_CHECK_THROW((void)tier._get("p/k"), s::tier_error);
    BOOST_CHECK_THROW(tier._remove("p/k"), s::tier_error);
    fail_with = 1;
    BOOST_CHECK_THROW((void)tier._get("p/k"), s::tier_error);
    BOOST_CHECK_THROW(s::s3_tier_client({._endpoint = "ftp://x"}), std::invalid_argument);
    // Without an endpoint it is AWS S3 in the region.
    s::s3_tier_config aws = s3_config();
    aws._endpoint.clear();
    aws._region = "eu-west-1";
    const auto [url, headers] = s::s3_tier_client(aws).signed_request("GET", "k", "");
    BOOST_TEST(url._tls);
    BOOST_TEST(url._host_port == "s3.eu-west-1.amazonaws.com:443");
}
