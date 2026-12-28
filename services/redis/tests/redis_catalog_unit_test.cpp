// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// The Redis catalog's records, snapshot and state machine
// (.kiro/specs/redis-general-data-types/ task 23, design Component 15).

#define BOOST_TEST_MODULE redis_catalog_unit_test
#include <boost/test/unit_test.hpp>

#include <kythira/redis/redis_catalog.hpp>
#include <kythira/redis/redis_catalog_access.hpp>

#include <chrono>
#include <cstdint>
#include <map>
#include <optional>
#include <random>
#include <string>
#include <thread>
#include <vector>

namespace cat = kythira::redis_catalog;
using namespace std::chrono_literals;

namespace {

auto bytes(const std::string& s) -> std::vector<std::byte> {
    return cat::detail::to_bytes(s);
}

auto result_of(const std::vector<std::byte>& b) -> cat::apply_result {
    auto r = cat::decode_apply_result(cat::detail::to_view(b));
    BOOST_REQUIRE(r);
    return *r;
}

auto sample_batch() -> cat::batch {
    cat::batch b;
    b._expect = 7;
    b._ops.emplace_back(cat::put_op{cat::section::setting, "maxclients", "100"});
    b._ops.emplace_back(
        cat::put_op{cat::section::user, std::string("a\0b", 3), std::string("\xff\x00", 2)});
    b._ops.emplace_back(cat::delete_op{cat::section::library, "lib"});
    b._ops.emplace_back(cat::clear_op{cat::section::keyspace});
    return b;
}

}  // namespace

BOOST_AUTO_TEST_SUITE(records)

BOOST_AUTO_TEST_CASE(a_batch_round_trips) {
    const auto b = sample_batch();
    const auto back = cat::decode_batch(cat::encode(b));
    BOOST_REQUIRE(back);
    BOOST_TEST((*back == b));

    const cat::batch empty;
    const auto e = cat::decode_batch(cat::encode(empty));
    BOOST_REQUIRE(e);
    BOOST_TEST((*e == empty));
}

BOOST_AUTO_TEST_CASE(a_batch_with_truncation_trailing_bytes_or_unknown_parts_is_malformed) {
    const auto wire = cat::encode(sample_batch());
    for (std::size_t n = 0; n < wire.size(); ++n) {
        BOOST_CHECK_MESSAGE(!cat::decode_batch(wire.substr(0, n)), "prefix " << n);
    }
    BOOST_CHECK(!cat::decode_batch(wire + "x"));
    // Version 0, an unknown op kind, an unknown section.
    BOOST_CHECK(!cat::decode_batch(std::string("\0\0\0", 3)));
    BOOST_CHECK(!cat::decode_batch(std::string("\1\0\1\4\1", 5)));
    BOOST_CHECK(!cat::decode_batch(std::string("\1\0\1\3\0", 5)));
    BOOST_CHECK(!cat::decode_batch(std::string("\1\0\1\3\6", 5)));
    BOOST_CHECK(cat::decode_batch(std::string("\1\0\1\3\4", 5)));
}

BOOST_AUTO_TEST_CASE(a_record_from_a_newer_build_stops_the_replica) {
    auto wire = cat::encode(sample_batch());
    wire[0] = '\2';
    try {
        (void)cat::decode_batch(wire);
        BOOST_FAIL("expected redis_format_too_new");
    } catch (const kythira::redis_format_too_new& e) {
        BOOST_TEST(e.needed() == 5U);
    }
    BOOST_CHECK_THROW((void)cat::decode_state(std::string("\3\0\0", 3)),
                      kythira::redis_format_too_new);
}

BOOST_AUTO_TEST_CASE(apply_results_round_trip) {
    for (const auto s : {cat::apply_status::unchanged, cat::apply_status::changed,
                         cat::apply_status::conflict, cat::apply_status::malformed}) {
        const cat::apply_result r{s, 1234567};
        const auto back = cat::decode_apply_result(cat::encode(r));
        BOOST_REQUIRE(back);
        BOOST_TEST((*back == r));
    }
    BOOST_CHECK(!cat::decode_apply_result(std::string("\4\0", 2)));
    BOOST_CHECK(!cat::decode_apply_result(std::string("\1", 1)));
    BOOST_CHECK(!cat::decode_apply_result(std::string("\1\0\0", 3)));
}

BOOST_AUTO_TEST_CASE(seeded_mutations_never_crash_the_decoders) {
    std::mt19937_64 rng(23);
    cat::state st;
    st.apply(sample_batch());
    st.apply(cat::batch{0, {cat::put_op{cat::section::library, "l", std::string(300, 'z')}}});
    const std::vector<std::string> seeds{cat::encode(sample_batch()), cat::encode(st),
                                         cat::encode(cat::apply_result{})};
    for (int i = 0; i < 20000; ++i) {
        auto w = seeds[i % seeds.size()];
        const auto edits = 1 + (rng() % 4);
        for (std::uint64_t e = 0; e < edits && !w.empty(); ++e) {
            const auto at = rng() % w.size();
            switch (rng() % 3) {
                case 0:
                    w[at] = static_cast<char>(rng());
                    break;
                case 1:
                    w.erase(at, 1);
                    break;
                default:
                    w.insert(at, 1, static_cast<char>(rng()));
            }
        }
        try {
            if (auto b = cat::decode_batch(w)) {
                // Whatever decodes re-encodes to the same bytes.
                BOOST_TEST(cat::encode(*b) == w);
            }
            if (auto s = cat::decode_state(w)) {
                BOOST_TEST(cat::encode(*s) == w);
            }
        } catch (const kythira::redis_format_too_new&) {
        }
        (void)cat::decode_apply_result(w);
    }
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(catalog_state)

BOOST_AUTO_TEST_CASE(changes_bump_the_version_and_no_ops_do_not) {
    cat::state st;
    auto r = st.apply(cat::batch{0, {cat::put_op{cat::section::setting, "a", "1"}}});
    BOOST_TEST((r == cat::apply_result{cat::apply_status::changed, 1}));
    r = st.apply(cat::batch{0, {cat::put_op{cat::section::setting, "a", "1"}}});
    BOOST_TEST((r == cat::apply_result{cat::apply_status::unchanged, 1}));
    r = st.apply(cat::batch{0, {cat::delete_op{cat::section::setting, "missing"}}});
    BOOST_TEST((r == cat::apply_result{cat::apply_status::unchanged, 1}));
    r = st.apply(cat::batch{0, {cat::put_op{cat::section::setting, "a", "2"}}});
    BOOST_TEST((r == cat::apply_result{cat::apply_status::changed, 2}));
    BOOST_TEST(*st.get(cat::section::setting, "a") == "2");
}

BOOST_AUTO_TEST_CASE(a_batch_applies_all_or_nothing_under_its_expected_version) {
    cat::state st;
    st.apply(cat::batch{0, {cat::put_op{cat::section::user, "u", "x"}}});
    auto r = st.apply(cat::batch{
        5, {cat::put_op{cat::section::user, "v", "y"}, cat::delete_op{cat::section::user, "u"}}});
    BOOST_TEST((r == cat::apply_result{cat::apply_status::conflict, 1}));
    BOOST_TEST(st.get(cat::section::user, "u").has_value());
    BOOST_TEST(!st.get(cat::section::user, "v").has_value());
    r = st.apply(cat::batch{
        1, {cat::put_op{cat::section::user, "v", "y"}, cat::delete_op{cat::section::user, "u"}}});
    BOOST_TEST((r == cat::apply_result{cat::apply_status::changed, 2}));
    BOOST_TEST(!st.get(cat::section::user, "u").has_value());
    BOOST_TEST(*st.get(cat::section::user, "v") == "y");
}

BOOST_AUTO_TEST_CASE(sections_keep_their_names_apart_and_clear_only_their_own) {
    cat::state st;
    st.apply(cat::batch{
        0,
        {cat::put_op{cat::section::setting, "n", "s"}, cat::put_op{cat::section::user, "n", "u"},
         cat::put_op{cat::section::user, "m", "u2"},
         cat::put_op{cat::section::library, "n", "l"}}});
    BOOST_TEST(*st.get(cat::section::user, "n") == "u");
    const auto users = st.list(cat::section::user);
    BOOST_REQUIRE_EQUAL(users.size(), 2U);
    BOOST_TEST(users[0].first == "m");
    BOOST_TEST(users[1].first == "n");
    st.apply(cat::batch{0, {cat::clear_op{cat::section::user}}});
    BOOST_TEST(st.list(cat::section::user).empty());
    BOOST_TEST(*st.get(cat::section::setting, "n") == "s");
    BOOST_TEST(*st.get(cat::section::library, "n") == "l");
}

BOOST_AUTO_TEST_CASE(a_snapshot_round_trips_and_refuses_disorder) {
    cat::state st;
    st.apply(sample_batch());
    st.apply(cat::batch{0, {cat::put_op{cat::section::library, "z", "body"}}});
    const auto back = cat::decode_state(cat::encode(st));
    BOOST_REQUIRE(back);
    BOOST_TEST((*back == st));
    // Two entries swapped.
    cat::state two;
    two.apply(cat::batch{0,
                         {cat::put_op{cat::section::setting, "a", ""},
                          cat::put_op{cat::section::setting, "b", ""}}});
    auto wire = cat::encode(two);
    const auto a = wire.find('a');
    const auto b = wire.find('b');
    std::swap(wire[a], wire[b]);
    BOOST_CHECK(!cat::decode_state(wire));
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(machine)

BOOST_AUTO_TEST_CASE(apply_answers_and_snapshots_restore) {
    cat::state_machine<std::uint64_t> sm;
    auto r = result_of(sm.apply(bytes(cat::encode(sample_batch())), 1));
    BOOST_TEST((r == cat::apply_result{cat::apply_status::conflict, 0}));
    r = result_of(sm.apply(bytes(cat::encode(cat::batch{0, sample_batch()._ops})), 2));
    BOOST_TEST((r == cat::apply_result{cat::apply_status::changed, 1}));
    r = result_of(sm.apply(bytes("\1garbage"), 3));
    BOOST_TEST((r == cat::apply_result{cat::apply_status::malformed, 1}));
    BOOST_TEST(sm.last_applied() == 3U);

    cat::state_machine<std::uint64_t> other;
    other.restore_from_snapshot(sm.get_state(), 3);
    BOOST_TEST((other.snapshot() == sm.snapshot()));
    other.restore_from_snapshot({}, 0);
    BOOST_TEST(other.version() == 0U);
    BOOST_CHECK_THROW(other.restore_from_snapshot(bytes("\1zz"), 4), std::invalid_argument);

    auto newer = cat::encode(cat::batch{});
    newer[0] = '\7';
    BOOST_CHECK_THROW((void)sm.apply(bytes(newer), 4), kythira::redis_format_too_new);
}

BOOST_AUTO_TEST_CASE(wait_newer_wakes_on_a_change_and_times_out_otherwise) {
    cat::state_machine<std::uint64_t> sm;
    BOOST_CHECK(!sm.wait_newer(0, 20ms));
    std::thread writer([&] {
        std::this_thread::sleep_for(50ms);
        (void)sm.apply(
            bytes(cat::encode(cat::batch{0, {cat::put_op{cat::section::setting, "k", "v"}}})), 1);
    });
    const auto got = sm.wait_newer(0, 5s);
    writer.join();
    BOOST_REQUIRE(got);
    BOOST_TEST(got->_version == 1U);
    // Already newer: no wait.
    BOOST_TEST(sm.wait_newer(0, 0ms).has_value());
}

BOOST_AUTO_TEST_SUITE_END()

namespace {

/// An access whose data nodes answer from `answers` (a missing node is
/// out of reach).
auto access_over(std::vector<std::string> data,
                 std::map<std::string, std::optional<cat::answer>> answers) -> cat::access {
    cat::access::hooks h;
    h._data_nodes = [data] { return data; };
    h._call = [answers](const std::string& node,
                        const std::vector<std::string>&) -> std::optional<std::string> {
        auto it = answers.find(node);
        if (it == answers.end() || !it->second) {
            return std::nullopt;
        }
        const auto body = cat::encode(*it->second);
        return "$" + std::to_string(body.size()) + "\r\n" + body + "\r\n";
    };
    return cat::access(std::move(h));
}

auto no_replica() -> std::optional<cat::answer> {
    return cat::answer{cat::answer_status::no_replica, {}, {}, {}, {}};
}

}  // namespace

BOOST_AUTO_TEST_CASE(no_catalog_is_known_only_once_every_data_node_says_so) {
    {
        auto a = access_over({}, {});
        BOOST_TEST(!a.read(0ms).has_value());
        BOOST_TEST(a.known_absent());  // no data node can hold one
    }
    {
        auto a = access_over({"kd-1:6379", "kd-2:6379"},
                             {{"kd-1:6379", no_replica()}, {"kd-2:6379", no_replica()}});
        BOOST_TEST(!a.read(0ms).has_value());
        BOOST_TEST(a.known_absent());
    }
    {
        // kd-2 is out of reach and may hold the catalog.
        auto a = access_over({"kd-1:6379", "kd-2:6379"}, {{"kd-1:6379", no_replica()}});
        BOOST_TEST(!a.read(0ms).has_value());
        BOOST_TEST(!a.known_absent());
    }
    {
        cat::state s;
        s._version = 7;
        auto a =
            access_over({"kd-1:6379", "kd-2:6379"},
                        {{"kd-1:6379", no_replica()},
                         {"kd-2:6379", cat::answer{cat::answer_status::state, "kd-2", s, {}, {}}}});
        BOOST_TEST(a.read(0ms).has_value());
        BOOST_TEST(a.version() == 7U);
        BOOST_TEST(!a.known_absent());
    }
}

namespace {

/// Three replicas answering SINCE from their own copies, the way a data
/// node does: one that lags can only say it has nothing newer. Records
/// which gateways were asked.
struct replicas {
    struct one {
        cat::state _state;
        std::string _leader;  ///< the leader this replica knows, by id
    };
    std::map<std::string, one> _nodes;
    std::vector<std::string> _asked;

    static auto at(std::uint64_t version) -> cat::state {
        cat::state s;
        for (std::uint64_t i = 0; i < version; ++i) {
            (void)s.apply(
                cat::batch{0, {cat::put_op{cat::section::setting, "k" + std::to_string(i), "v"}}});
        }
        return s;
    }

    auto access() -> cat::access {
        cat::access::hooks h;
        h._data_nodes = [] {
            return std::vector<std::string>{"kd-1:6379", "kd-2:6379", "kd-3:6379"};
        };
        h._endpoint_of = [](const std::string& id) -> std::optional<std::string> {
            return "kd-" + id + ":6379";
        };
        h._call = [this](const std::string& node,
                         const std::vector<std::string>& argv) -> std::optional<std::string> {
            _asked.push_back(node);
            const auto& n = _nodes.at(node);
            cat::answer a{cat::answer_status::unchanged, n._leader, {}, {}, {}};
            if (n._state._version > std::stoull(argv.at(3))) {
                a._status = cat::answer_status::state;
                a._state = n._state;
            }
            const auto body = cat::encode(a);
            return "$" + std::to_string(body.size()) + "\r\n" + body + "\r\n";
        };
        return cat::access(std::move(h));
    }
};

}  // namespace

// A gateway that first asked a lagging replica knowing no leader took its
// copy, or its "nothing newer", as the answer on every read after, and
// kept serving the old catalog. Found while looking for why two gateways
// sat on one catalog version for five minutes after a member's holder was
// killed (cluster_member_chaos_test "export 0-5460: no takeover", run
// 52318590598); not shown to be that run's cause.
BOOST_AUTO_TEST_CASE(a_lagging_replica_that_knows_no_leader_does_not_end_a_read) {
    replicas r;
    r._nodes["kd-1:6379"] = {replicas::at(5), ""};
    r._nodes["kd-2:6379"] = {replicas::at(5), ""};
    r._nodes["kd-3:6379"] = {replicas::at(10), "3"};
    auto a = r.access();
    BOOST_REQUIRE(a.read(0ms).has_value());
    BOOST_TEST(a.version() == 10U);
    r._nodes["kd-3:6379"]._state = replicas::at(12);
    BOOST_TEST(a.read(0ms)->_version == 12U);
}

BOOST_AUTO_TEST_CASE(a_lagging_replica_naming_the_leader_sends_the_read_there_next) {
    replicas r;
    r._nodes["kd-1:6379"] = {replicas::at(5), "3"};
    r._nodes["kd-2:6379"] = {replicas::at(5), "3"};
    r._nodes["kd-3:6379"] = {replicas::at(10), "3"};
    auto a = r.access();
    BOOST_REQUIRE(a.read(0ms).has_value());
    BOOST_TEST(a.version() == 10U);
    // kd-1 first (no leader known yet), then the leader it named, not kd-2.
    BOOST_TEST((r._asked == std::vector<std::string>{"kd-1:6379", "kd-3:6379"}));

    // The leader is known now: a read asks it alone.
    r._asked.clear();
    BOOST_TEST(a.read(0ms)->_version == 10U);
    BOOST_TEST((r._asked == std::vector<std::string>{"kd-3:6379"}));
}
