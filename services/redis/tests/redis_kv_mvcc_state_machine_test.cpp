// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

/// @file redis_kv_mvcc_state_machine_test.cpp
/// @brief The multi-version Redis KV (task 11 of
///        `.kiro/specs/multi-raft-transactions/`, Requirements 8.1 and 8.6).
///
/// Version reads, versioned deletes and expiry, garbage collection keeping
/// the newest version at or below the safe point, the snapshot round trip,
/// and the split/absorb law. The randomized cases check every read against a
/// plain model: a list of `(ts, key, value-or-deletion)` writes.

#define BOOST_TEST_MODULE redis_kv_mvcc_state_machine_test
#include <boost/test/unit_test.hpp>

#include <kythira/redis/redis_kv_mvcc_state_machine.hpp>

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <map>
#include <memory>
#include <optional>
#include <random>
#include <utility>
#include <string>
#include <vector>

using namespace kythira;

BOOST_TEST_DONT_PRINT_LOG_VALUE(std::optional<std::uint64_t>)

namespace {

using sm_type = redis_kv_mvcc_state_machine<std::uint64_t>;

auto bytes_of(const std::string& s) -> std::vector<std::byte> {
    std::vector<std::byte> out(s.size());
    for (std::size_t i = 0; i < s.size(); ++i) {
        out[i] = static_cast<std::byte>(s[i]);
    }
    return out;
}

auto set_cmd(const std::string& k, const std::string& v, std::uint64_t exp = 0) {
    return encode_redis_kv_command(redis_kv_set_command{k, bytes_of(v), exp});
}

auto del_cmd(const std::string& k) {
    return encode_redis_kv_command(redis_kv_del_command{k});
}

auto text(const sm_type::entry_handle& h) -> std::string {
    if (!h) {
        return "<none>";
    }
    return std::string(reinterpret_cast<const char*>(h->_value.data()),
                       h->_value.size());  // NOLINT
}

auto at(const sm_type& sm, const std::string& k, std::uint64_t ts) -> std::string {
    return text(sm.read_at(k, ts));
}

/// The model: every write, in apply order.
struct model_write {
    std::uint64_t _ts;
    std::string _key;
    std::optional<std::string> _value;
};

auto model_read(const std::vector<model_write>& writes, const std::string& key, std::uint64_t ts)
    -> std::string {
    std::optional<std::uint64_t> best_ts;
    std::string out = "<none>";
    for (const auto& w : writes) {
        if (w._key != key || w._ts > ts) {
            continue;
        }
        if (!best_ts || w._ts >= *best_ts) {
            best_ts = w._ts;
            out = w._value.value_or("<none>");
        }
    }
    return out;
}

/// Random writes at increasing timestamps over a small key space, applied to
/// `sm` and recorded in the model. A delete of an absent key is not
/// recorded, since it writes no version.
auto random_history(sm_type& sm, std::mt19937& rng, int n) -> std::vector<model_write> {
    std::vector<model_write> writes;
    std::uniform_int_distribution<int> key(0, 7);
    std::uniform_int_distribution<int> op(0, 3);
    std::uniform_int_distribution<int> step(1, 3);
    std::uint64_t ts = 10;
    for (int i = 0; i < n; ++i) {
        ts += static_cast<std::uint64_t>(step(rng));
        const auto k = "k" + std::to_string(key(rng));
        if (op(rng) == 0) {
            if (sm.lookup(k)) {
                writes.push_back({ts, k, std::nullopt});
            }
            sm.apply_at(del_cmd(k), ts);
        } else {
            const auto v = "v" + std::to_string(i);
            writes.push_back({ts, k, v});
            sm.apply_at(set_cmd(k, v), ts);
        }
    }
    return writes;
}

}  // namespace

BOOST_AUTO_TEST_SUITE(redis_kv_mvcc)

BOOST_AUTO_TEST_CASE(reads_see_the_newest_version_at_or_below_their_timestamp,
                     *boost::unit_test::timeout(10)) {
    sm_type sm;
    sm.apply_at(set_cmd("a", "one"), 10);
    sm.apply_at(set_cmd("a", "two"), 20);
    sm.apply_at(del_cmd("a"), 30);
    sm.apply_at(set_cmd("a", "four"), 40);

    BOOST_TEST(at(sm, "a", 9) == "<none>");
    BOOST_TEST(at(sm, "a", 10) == "one");
    BOOST_TEST(at(sm, "a", 19) == "one");
    BOOST_TEST(at(sm, "a", 20) == "two");
    BOOST_TEST(at(sm, "a", 30) == "<none>");
    BOOST_TEST(at(sm, "a", 39) == "<none>");
    BOOST_TEST(at(sm, "a", 1000) == "four");
    BOOST_TEST(text(sm.lookup("a")) == "four");
    BOOST_TEST(sm.latest_commit_ts("a") == std::optional<std::uint64_t>(40));
    BOOST_TEST(!sm.latest_commit_ts("b").has_value());
    BOOST_TEST(sm.version_count() == 4U);
    BOOST_TEST(sm.max_commit_ts() == 40U);
}

BOOST_AUTO_TEST_CASE(a_deletion_is_a_version, *boost::unit_test::timeout(10)) {
    sm_type sm;
    // Deleting an absent key writes nothing and changes nothing.
    BOOST_TEST((sm.apply_at(del_cmd("a"), 5) == std::vector<std::byte>{std::byte{0}}));
    BOOST_TEST(!sm.latest_commit_ts("a").has_value());

    sm.apply_at(set_cmd("a", "x"), 10);
    BOOST_TEST((sm.apply_at(del_cmd("a"), 20) == std::vector<std::byte>{std::byte{1}}));
    BOOST_TEST(sm.latest_commit_ts("a") == std::optional<std::uint64_t>(20));
    BOOST_TEST(!sm.lookup("a"));
    BOOST_TEST(sm.approximate_key_count() == 0U);
    // The old value is still there for a snapshot below the deletion.
    BOOST_TEST(at(sm, "a", 15) == "x");
}

BOOST_AUTO_TEST_CASE(a_write_at_an_existing_timestamp_replaces_it, *boost::unit_test::timeout(10)) {
    sm_type sm;
    sm.apply_at(set_cmd("a", "x"), 10);
    sm.apply_at(set_cmd("a", "y"), 10);
    BOOST_TEST(sm.version_count() == 1U);
    BOOST_TEST(at(sm, "a", 10) == "y");
    BOOST_TEST(sm.approximate_size_bytes() == 2U);  // "a" + "y"
}

BOOST_AUTO_TEST_CASE(versions_out_of_order_are_placed_by_timestamp,
                     *boost::unit_test::timeout(10)) {
    sm_type sm;
    sm.apply_at(set_cmd("a", "late"), 30);
    sm.apply_at(set_cmd("a", "early"), 10);
    BOOST_TEST(at(sm, "a", 20) == "early");
    BOOST_TEST(at(sm, "a", 30) == "late");
    BOOST_TEST(sm.latest_commit_ts("a") == std::optional<std::uint64_t>(30));
    BOOST_TEST(sm.max_commit_ts() == 30U);
}

// `apply` without a timestamp lands at the newest one applied.
BOOST_AUTO_TEST_CASE(plain_apply_lands_at_the_newest_timestamp, *boost::unit_test::timeout(10)) {
    sm_type sm;
    sm.apply(set_cmd("a", "zero"), 1);
    BOOST_TEST(sm.latest_commit_ts("a") == std::optional<std::uint64_t>(0));
    sm.apply_at(set_cmd("b", "x"), 50, 2);
    BOOST_TEST(sm.last_applied_index() == 2U);
    sm.apply(set_cmd("a", "fifty"), 3);
    BOOST_TEST(sm.last_applied_index() == 3U);
    BOOST_TEST(sm.latest_commit_ts("a") == std::optional<std::uint64_t>(50));
    BOOST_TEST(at(sm, "a", 49) == "zero");
    BOOST_TEST(at(sm, "a", 50) == "fifty");
}

// Expiry is a versioned deletion at the sweep's timestamp.
BOOST_AUTO_TEST_CASE(a_sweep_deletes_at_its_timestamp_if_the_deadline_matches,
                     *boost::unit_test::timeout(10)) {
    sm_type sm;
    sm.apply_at(set_cmd("a", "x", 1000), 10);
    sm.apply_at(set_cmd("b", "y", 2000), 10);
    BOOST_TEST(sm.expiring_key_count() == 2U);
    const auto expired = sm.collect_expired(1500, 10);
    BOOST_REQUIRE(expired.size() == 1U);
    BOOST_TEST(expired[0]._key == "a");

    // "b" was rewritten with a new deadline after the sweep was built.
    sm.apply_at(set_cmd("b", "y2", 9000), 15);
    sm.apply_at(
        encode_redis_kv_command(redis_kv_sweep_command{{{"a", 1000}, {"b", 2000}, {"missing", 5}}}),
        20);
    BOOST_TEST(at(sm, "a", 20) == "<none>");
    BOOST_TEST(at(sm, "a", 19) == "x");
    BOOST_TEST(at(sm, "b", 20) == "y2");
    BOOST_TEST(sm.expiring_key_count() == 1U);
}

BOOST_AUTO_TEST_CASE(evict_writes_deletions, *boost::unit_test::timeout(10)) {
    sm_type sm;
    sm.apply_at(set_cmd("a", "x"), 10);
    sm.apply_at(set_cmd("b", "y"), 10);
    sm.apply_at(encode_redis_kv_command(redis_kv_evict_command{{"a", "zz"}}), 20);
    BOOST_TEST(!sm.lookup("a"));
    BOOST_TEST(text(sm.lookup("b")) == "y");
    BOOST_TEST(at(sm, "a", 10) == "x");
}

// Requirement 8.6: the newest version at or below the safe point is kept.
BOOST_AUTO_TEST_CASE(garbage_collection_keeps_the_newest_at_or_below_the_safe_point,
                     *boost::unit_test::timeout(10)) {
    sm_type sm;
    sm.apply_at(set_cmd("a", "one"), 10);
    sm.apply_at(set_cmd("a", "two"), 20);
    sm.apply_at(set_cmd("a", "three"), 30);
    sm.apply_at(set_cmd("gone", "x"), 10);
    sm.apply_at(del_cmd("gone"), 20);
    sm.apply_at(set_cmd("back", "x"), 10);
    sm.apply_at(del_cmd("back"), 20);
    sm.apply_at(set_cmd("back", "y"), 30);

    const auto dropped = sm.collect_garbage(25);
    // a: "one" goes. gone: "x" and its deletion go. back: "x" goes; the
    // deletion at 20 stays, since "y" is newer than the safe point.
    BOOST_TEST(dropped == 4U);
    BOOST_TEST(sm.versions_of("a").size() == 2U);
    BOOST_TEST(at(sm, "a", 25) == "two");
    BOOST_TEST(at(sm, "a", 30) == "three");
    BOOST_TEST(sm.versions_of("gone").empty());
    BOOST_TEST(!sm.latest_commit_ts("gone").has_value());
    BOOST_TEST(sm.versions_of("back").size() == 2U);
    BOOST_TEST(at(sm, "back", 25) == "<none>");
    BOOST_TEST(at(sm, "back", 30) == "y");

    // Idempotent, and the counters match a rebuilt copy.
    BOOST_TEST(sm.collect_garbage(25) == 0U);
    sm_type copy;
    copy.restore_from_snapshot(sm.get_state(), 0);
    BOOST_TEST(copy.approximate_size_bytes() == sm.approximate_size_bytes());
    BOOST_TEST(copy.version_count() == sm.version_count());
    BOOST_TEST(copy.approximate_key_count() == sm.approximate_key_count());
}

// Every read against the model, before and after garbage collection.
BOOST_AUTO_TEST_CASE(reads_match_the_model_and_gc_keeps_reads_above_the_safe_point,
                     *boost::unit_test::timeout(30)) {
    for (unsigned seed = 1; seed <= 25; ++seed) {
        std::mt19937 rng(seed);
        sm_type sm;
        const auto writes = random_history(sm, rng, 200);
        const auto max_ts = writes.empty() ? 0 : writes.back()._ts + 5;
        for (std::uint64_t ts = 0; ts <= max_ts; ++ts) {
            for (int k = 0; k < 8; ++k) {
                const auto key = "k" + std::to_string(k);
                BOOST_TEST_CONTEXT("seed " << seed << " key " << key << " ts " << ts) {
                    BOOST_TEST(at(sm, key, ts) == model_read(writes, key, ts));
                }
            }
        }

        const std::uint64_t safe_point = max_ts / 2;
        const auto before = sm.version_count();
        const auto dropped = sm.collect_garbage(safe_point);
        BOOST_TEST(sm.version_count() == before - dropped);
        for (std::uint64_t ts = safe_point; ts <= max_ts; ++ts) {
            for (int k = 0; k < 8; ++k) {
                const auto key = "k" + std::to_string(k);
                BOOST_TEST_CONTEXT("after gc, seed " << seed << " key " << key << " ts " << ts) {
                    BOOST_TEST(at(sm, key, ts) == model_read(writes, key, ts));
                }
            }
        }
        // At most one version per key at or below the safe point survives.
        for (int k = 0; k < 8; ++k) {
            std::size_t old = 0;
            for (const auto& v : sm.versions_of("k" + std::to_string(k))) {
                old += v._commit_ts <= safe_point ? 1 : 0;
            }
            BOOST_TEST(old <= 1U);
        }
    }
}

BOOST_AUTO_TEST_CASE(snapshot_round_trip_keeps_every_version, *boost::unit_test::timeout(10)) {
    std::mt19937 rng(7);
    sm_type sm;
    (void)random_history(sm, rng, 100);
    sm.apply_at(set_cmd("exp", "x", 12345), sm.max_commit_ts() + 1);

    sm_type copy;
    copy.restore_from_snapshot(sm.get_state(), 99);
    BOOST_TEST(copy.get_state() == sm.get_state());
    BOOST_TEST(copy.last_applied_index() == 99U);
    BOOST_TEST(copy.max_commit_ts() == sm.max_commit_ts());
    BOOST_TEST(copy.approximate_size_bytes() == sm.approximate_size_bytes());
    BOOST_TEST(copy.approximate_key_count() == sm.approximate_key_count());
    BOOST_TEST(copy.expiring_key_count() == sm.expiring_key_count());
    BOOST_TEST(copy.version_count() == sm.version_count());
    BOOST_TEST(copy.lookup("exp")->_expire_at_ms == 12345U);
}

// The split/absorb law: absorbing every child of a split rebuilds the
// parent exactly, versions and newest timestamp included.
BOOST_AUTO_TEST_CASE(split_then_absorb_is_the_identity, *boost::unit_test::timeout(30)) {
    for (unsigned seed = 1; seed <= 20; ++seed) {
        std::mt19937 rng(seed);
        sm_type sm;
        (void)random_history(sm, rng, 120);
        std::vector<std::string> cuts{"k2", "k5"};
        if (seed % 2 == 0) {
            cuts = {"k6", "k1", "k6"};  // unsorted with a duplicate
        }
        const auto children = sm.split_state(cuts);
        BOOST_REQUIRE(children.size() == 3U);

        sm_type rebuilt;
        rebuilt.restore_from_snapshot(children.front(), 0);
        for (std::size_t i = 1; i < children.size(); ++i) {
            rebuilt.absorb(children[i], shard_range<std::string>{});
        }
        BOOST_TEST_CONTEXT("seed " << seed) {
            BOOST_TEST(rebuilt.get_state() == sm.get_state());
            BOOST_TEST(rebuilt.version_count() == sm.version_count());
            BOOST_TEST(rebuilt.approximate_size_bytes() == sm.approximate_size_bytes());
            BOOST_TEST(rebuilt.approximate_key_count() == sm.approximate_key_count());
        }

        // Each child holds only its own range's keys, with every version.
        sm_type left;
        left.restore_from_snapshot(children.front(), 0);
        left.for_each_key([&](const std::string& key, const redis_kv_value_entry&) {
            BOOST_TEST(key < (seed % 2 == 0 ? std::string{"k1"} : std::string{"k2"}));
        });
        BOOST_TEST(left.max_commit_ts() == sm.max_commit_ts());
    }
}

BOOST_AUTO_TEST_CASE(suggest_split_keys_never_returns_the_first_key,
                     *boost::unit_test::timeout(10)) {
    sm_type sm;
    for (int i = 0; i < 10; ++i) {
        sm.apply_at(set_cmd("key" + std::to_string(i), "v"), 10 + static_cast<std::uint64_t>(i));
    }
    const auto keys = sm.suggest_split_keys(3);
    BOOST_TEST(!keys.empty());
    for (const auto& k : keys) {
        BOOST_TEST(k != "key0");
    }
    BOOST_TEST(sm.can_split_at("anything"));
}

BOOST_AUTO_TEST_CASE(rejects_corrupt_snapshots, *boost::unit_test::timeout(10)) {
    sm_type sm;
    sm.apply_at(set_cmd("a", "x"), 10);
    sm.apply_at(set_cmd("a", "y"), 20);
    auto blob = sm.get_state();

    sm_type other;
    auto truncated = blob;
    truncated.pop_back();
    BOOST_CHECK_THROW(other.restore_from_snapshot(truncated, 0), redis_kv_codec_error);
    auto trailing = blob;
    trailing.push_back(std::byte{0});
    BOOST_CHECK_THROW(other.restore_from_snapshot(trailing, 0), redis_kv_codec_error);

    // Versions must be strictly newest first. Swap the two timestamps: the
    // first version's is at byte 8 + 4 + 4 + 1 + 4, the second follows its
    // 9-byte header and 8 + 4 + 1 bytes of value.
    auto bad = blob;
    const std::size_t first = 8 + 4 + 4 + 1 + 4;
    const std::size_t second = first + 8 + 1 + 8 + 4 + 1;
    for (std::size_t i = 0; i < 8; ++i) {
        std::swap(bad[first + i], bad[second + i]);
    }
    BOOST_CHECK_THROW(other.restore_from_snapshot(bad, 0), redis_kv_codec_error);
}

BOOST_AUTO_TEST_SUITE_END()

// ---- typed values (redis-general-data-types task 11) -----------------------

namespace {

using mem_type = redis_kv_state_machine<std::uint64_t>;

const std::string k_max_bytes = "1000000";
const std::string k_max_count = "100000";

auto gate_cmd() -> std::vector<std::byte> {
    return encode_redis_kv_command(redis_kv_format_gate_command{"", 3});
}

auto exec_cmd(redis_command_id id, std::vector<std::string> args, std::uint64_t now = 1000)
    -> std::vector<std::byte> {
    redis_kv_exec_command c;
    // The record's first key: XREADGROUP's follow the group and consumer.
    const auto keys = kythira::redis_exec_keys(id, args);
    c._key = keys.empty() ? std::string{} : keys.front();
    c._command_id = static_cast<std::uint16_t>(id);
    c._now_ms = now;
    c._args = std::move(args);
    return encode_redis_kv_command(c);
}

/// A value's type, deadline and elements.
auto describe(const sm_type::entry_handle& h) -> std::string {
    if (!h) {
        return "<none>";
    }
    std::string out = std::string(redis_value_type_name(redis_entry_type(*h))) + "@" +
                      std::to_string(h->_expire_at_ms) + ":";
    switch (redis_entry_type(*h)) {
        case redis_value_type::string:
            out += text(h);
            break;
        case redis_value_type::hash:
            h->_hash->for_each([&](const std::string& f, const std::string& v) {
                out += f + "=" + v;
                if (const auto at = h->_hash->deadline(f); at != 0) {
                    out += "@" + std::to_string(at);
                }
                out += ",";
            });
            break;
        case redis_value_type::set:
            h->_set->for_each([&](const std::string& m) { out += m + ","; });
            break;
        case redis_value_type::list:
            h->_list->visit(0, h->_list->size() - 1, [&](std::size_t, const std::string& v) {
                out += v + ",";
                return true;
            });
            break;
        case redis_value_type::zset:
            h->_zset->for_each([&](const redis_zset_entry& z) {
                out += z._member + "=" + redis_double_text(z._score) + ",";
            });
            break;
        case redis_value_type::stream:
            for (const auto& c : h->_stream->chunks()) {
                for (const auto& x : *c) {
                    out += x._id.text() + "@" + std::to_string(x._ordinal) + ",";
                }
                out += "|";
            }
            out += h->_stream->meta()._last_id.text();
            // Consumer groups (task 40).
            for (const auto& [name, g] : h->_stream->groups()) {
                out +=
                    "{" + name + ":" + g->_last_id.text() + "/" + std::to_string(g->_entries_read);
                for (const auto& [consumer, k] : g->_consumers) {
                    out += "|" + consumer + "@" + std::to_string(k._seen_time) + "/" +
                           std::to_string(k._active_time);
                }
                for (const auto& [id, nack] : g->_pel) {
                    out += "|" + id.text() + ">" + nack._consumer + "@" +
                           std::to_string(nack._delivery_time) + "x" +
                           std::to_string(nack._delivery_count);
                }
                out += "}";
            }
            break;
        case redis_value_type::json:
            out += redis_json::to_text(*h->_json);
            break;
        case redis_value_type::bloom: {
            // The chain's binary form, in hex: its header and every bit.
            static constexpr char k_hex[] = "0123456789abcdef";
            for (const char c : h->_bloom->encode()) {
                out.push_back(k_hex[(static_cast<unsigned char>(c) >> 4U) & 15U]);
                out.push_back(k_hex[static_cast<unsigned char>(c) & 15U]);
            }
            break;
        }
        case redis_value_type::cuckoo: {
            static constexpr char k_hex[] = "0123456789abcdef";
            for (const char c : h->_cuckoo->encode()) {
                out.push_back(k_hex[(static_cast<unsigned char>(c) >> 4U) & 15U]);
                out.push_back(k_hex[static_cast<unsigned char>(c) & 15U]);
            }
            break;
        }
    }
    return out;
}

auto random_typed(std::mt19937_64& rng, std::uint64_t now) -> std::vector<std::byte> {
    const std::vector<std::string> keys{"a", "b", "c", "d"};
    auto pick = [&] { return keys[rng() % keys.size()]; };
    auto item = [&] { return std::string(1, static_cast<char>('a' + rng() % 8)); };
    switch (rng() % 12) {
        case 0:
            return exec_cmd(redis_command_id::set, {pick(), item()}, now);
        case 1:
        case 2: {
            const auto k = pick();
            const auto f = item();
            return exec_cmd(redis_command_id::hset, {k, k_max_bytes, k_max_count, f, item()}, now);
        }
        case 3: {
            const auto k = pick();
            return exec_cmd(redis_command_id::hdel, {k, item()}, now);
        }
        case 4: {
            const auto k = pick();
            return exec_cmd(redis_command_id::sadd, {k, k_max_bytes, k_max_count, item()}, now);
        }
        case 5: {
            const auto k = pick();
            return exec_cmd(redis_command_id::srem, {k, item()}, now);
        }
        case 6: {
            const auto k = pick();
            return exec_cmd(redis_command_id::rpush, {k, k_max_bytes, k_max_count, item()}, now);
        }
        case 7: {
            const auto k = pick();
            return exec_cmd(redis_command_id::lpop, {k, "0", "1"}, now);
        }
        case 8: {
            const auto src = pick();
            const auto dst = pick();
            return exec_cmd(redis_command_id::rename, {src, dst}, now);
        }
        case 9: {
            const auto k = pick();
            return exec_cmd(redis_command_id::pexpireat, {k, std::to_string(now + rng() % 20)},
                            now);
        }
        case 10: {
            const auto k = pick();
            const auto dst = pick();
            return exec_cmd(redis_command_id::smove, {k, dst, k_max_bytes, k_max_count, item()},
                            now);
        }
        default:
            return del_cmd(pick());
    }
}

}  // namespace

BOOST_AUTO_TEST_SUITE(redis_kv_mvcc_typed)

// The newest versions follow the single-version store exactly, and every
// older version stays readable at its own timestamp.
BOOST_AUTO_TEST_CASE(typed_writes_match_the_single_version_store_at_every_timestamp,
                     *boost::unit_test::timeout(60)) {
    for (std::uint64_t seed = 1; seed <= 20; ++seed) {
        std::mt19937_64 rng(seed);
        sm_type sm;
        mem_type mem;
        (void)sm.apply_at(gate_cmd(), 1, 1);
        (void)mem.apply(gate_cmd(), 1);
        std::map<std::uint64_t, std::map<std::string, std::string>> seen;  // ts -> key -> value
        std::uint64_t now = 1000;
        for (std::uint64_t i = 2; i < 300; ++i) {
            now += rng() % 3;
            const auto cmd = random_typed(rng, now);
            const std::uint64_t ts = i * 10;
            BOOST_REQUIRE_MESSAGE(sm.apply_at(cmd, ts, i) == mem.apply(cmd, i),
                                  "reply differs at seed " << seed << " step " << i);
            for (const auto* k : {"a", "b", "c", "d"}) {
                seen[ts][k] = describe(mem.lookup(k));
                BOOST_REQUIRE_EQUAL(describe(sm.lookup(k)), seen[ts][k]);
            }
            BOOST_REQUIRE_EQUAL(sm.approximate_key_count(), mem.approximate_key_count());
            BOOST_REQUIRE_EQUAL(sm.expiring_key_count(), mem.expiring_key_count());
        }
        for (const auto& [ts, keys] : seen) {
            for (const auto& [k, v] : keys) {
                BOOST_REQUIRE_EQUAL(describe(sm.read_at(k, ts)), v);
            }
        }
        BOOST_REQUIRE_EQUAL(sm.applied_time_ms(), mem.applied_time_ms());

        // A snapshot and a split keep every version, the level and the time.
        sm_type restored;
        restored.restore_from_snapshot(sm.get_state(), 300);
        BOOST_REQUIRE(restored.get_state() == sm.get_state());
        BOOST_REQUIRE_EQUAL(restored.format_level(), 3U);
        const auto parts = sm.split_state({"c"});
        sm_type lower;
        lower.restore_from_snapshot(parts[0], 300);
        lower.absorb(parts[1], shard_range<std::string>{});
        BOOST_REQUIRE(lower.get_state() == sm.get_state());
        for (const auto& [ts, keys] : seen) {
            for (const auto& [k, v] : keys) {
                BOOST_REQUIRE_EQUAL(describe(restored.read_at(k, ts)), v);
            }
        }
    }
}

// Streams (task 39) at every timestamp, through a snapshot whose shared
// chunks keep each version's chunking (the approximate trims depend on it).
BOOST_AUTO_TEST_CASE(stream_versions_match_the_single_version_store,
                     *boost::unit_test::timeout(60)) {
    if constexpr (k_redis_format_level < k_redis_stream_level) {
        BOOST_TEST_MESSAGE("this build stops below level 9");
        return;
    }
    // The highest level this build has, with consumer groups from level 10.
    const bool groups = k_redis_format_level >= k_redis_stream_group_level;
    const auto level_gate =
        encode_redis_kv_command(redis_kv_format_gate_command{"", k_redis_format_level});
    for (std::uint64_t seed = 1; seed <= 10; ++seed) {
        std::mt19937_64 rng(seed);
        sm_type sm;
        mem_type mem;
        (void)sm.apply_at(gate_cmd(), 1, 1);
        (void)mem.apply(gate_cmd(), 1);
        (void)sm.apply_at(level_gate, 2, 2);
        (void)mem.apply(level_gate, 2);
        std::map<std::uint64_t, std::map<std::string, std::string>> seen;
        std::uint64_t now = 1000;
        for (std::uint64_t i = 3; i < 400; ++i) {
            now += rng() % 3;
            const std::string k = rng() % 2 == 0 ? "a" : "b";
            std::vector<std::byte> cmd;
            switch (rng() % (groups ? 10 : 6)) {
                case 6:
                    cmd = exec_cmd(
                        redis_command_id::xgroup,
                        {k, "CREATE", "g", "0-0", "1", "-1", k_max_bytes, k_max_count, ""}, now);
                    break;
                case 7:
                    cmd = exec_cmd(redis_command_id::xreadgroup,
                                   {"g", rng() % 2 == 0 ? "x" : "y", "0", "2", k_max_bytes,
                                    k_max_count, "1", k, ">"},
                                   now);
                    break;
                case 8:
                    cmd = exec_cmd(redis_command_id::xautoclaim,
                                   {k, "g", "z", k_max_bytes, k_max_count, "5", "0-0", "2", "0"},
                                   now);
                    break;
                case 9:
                    cmd = exec_cmd(redis_command_id::xack,
                                   {k, "g", "", std::to_string(now - rng() % 40) + "-0"}, now);
                    break;
                case 0:
                    cmd = exec_cmd(redis_command_id::xdel,
                                   {k, std::to_string(now - rng() % 40) + "-0"}, now);
                    break;
                case 1:
                    cmd = exec_cmd(
                        redis_command_id::xtrim,
                        {k, "maxlen", std::to_string(rng() % 200), rng() % 2 == 0 ? "=" : "~0"},
                        now);
                    break;
                default:
                    cmd = exec_cmd(redis_command_id::xadd,
                                   {k, k_max_bytes, k_max_count, "0", "*", "none", "0", "=", "f",
                                    std::to_string(i)},
                                   now);
                    break;
            }
            const std::uint64_t ts = i * 10;
            BOOST_REQUIRE_MESSAGE(sm.apply_at(cmd, ts, i) == mem.apply(cmd, i),
                                  "reply differs at seed " << seed << " step " << i);
            for (const auto* key : {"a", "b"}) {
                seen[ts][key] = describe(mem.lookup(key));
                BOOST_REQUIRE_EQUAL(describe(sm.lookup(key)), seen[ts][key]);
            }
        }
        sm_type restored;
        restored.restore_from_snapshot(sm.get_state(), 400);
        BOOST_REQUIRE(restored.get_state() == sm.get_state());
        for (const auto& [ts, keys] : seen) {
            for (const auto& [key, v] : keys) {
                BOOST_REQUIRE_EQUAL(describe(restored.read_at(key, ts)), v);
            }
        }
    }
}

/// A random JSON write (task 49) as the front end logs it: `JSON.SET`,
/// `JSON.DEL`, `JSON.MSET` and `DEL`, through a few paths and documents.
auto random_json_args(std::mt19937_64& rng, const std::vector<std::string>& keys)
    -> std::pair<redis_command_id, std::vector<std::string>> {
    static const std::vector<std::string> paths{"$",    "$",   "$.a", "$.b[0]",
                                                "$..a", "$.*", ".c",  "$.b[*].a"};
    static const std::vector<std::string> docs{R"({"a":1,"b":[{"a":"x"},2]})",
                                               R"([1,{"a":[true,null]}])",
                                               R"({"c":{"a":2.5}})",
                                               "7",
                                               R"("s")",
                                               R"({"a":{"a":{"a":-1}},"b":[]})"};
    const auto key = [&] { return keys[rng() % keys.size()]; };
    const auto path = [&] { return paths[rng() % paths.size()]; };
    const auto doc = [&] { return docs[rng() % docs.size()]; };
    switch (rng() % 6) {
        case 0:
        case 1:
        case 2: {
            static const std::vector<std::string> conds{"-", "-", "NX", "XX"};
            return {redis_command_id::json_set,
                    {key(), "100000", path(), doc(), conds[rng() % conds.size()]}};
        }
        case 3:
            return {rng() % 2 == 0 ? redis_command_id::json_del : redis_command_id::json_forget,
                    {key(), path()}};
        case 4:
            return {redis_command_id::json_mset,
                    {"100000", key(), path(), doc(), key(), path(), doc()}};
        default:
            return {redis_command_id::del, {key()}};
    }
}

// JSON documents (task 49) at every timestamp, through a snapshot: each
// version is written whole.
BOOST_AUTO_TEST_CASE(json_versions_match_the_single_version_store, *boost::unit_test::timeout(60)) {
    if constexpr (k_redis_format_level < k_redis_json_level) {
        BOOST_TEST_MESSAGE("this build stops below level 16");
        return;
    }
    const auto level_gate =
        encode_redis_kv_command(redis_kv_format_gate_command{"", k_redis_format_level});
    const std::vector<std::string> keys{"a", "b"};
    for (std::uint64_t seed = 1; seed <= 10; ++seed) {
        std::mt19937_64 rng(seed);
        sm_type sm;
        mem_type mem;
        (void)sm.apply_at(gate_cmd(), 1, 1);
        (void)mem.apply(gate_cmd(), 1);
        (void)sm.apply_at(level_gate, 2, 2);
        (void)mem.apply(level_gate, 2);
        std::map<std::uint64_t, std::map<std::string, std::string>> seen;
        std::uint64_t now = 1000;
        for (std::uint64_t i = 3; i < 400; ++i) {
            now += rng() % 3;
            auto [id, args] = random_json_args(rng, keys);
            const auto cmd = exec_cmd(id, args, now);
            const std::uint64_t ts = i * 10;
            BOOST_REQUIRE_MESSAGE(sm.apply_at(cmd, ts, i) == mem.apply(cmd, i),
                                  "reply differs at seed " << seed << " step " << i);
            for (const auto& key : keys) {
                seen[ts][key] = describe(mem.lookup(key));
                BOOST_REQUIRE_EQUAL(describe(sm.lookup(key)), seen[ts][key]);
            }
        }
        sm_type restored;
        restored.restore_from_snapshot(sm.get_state(), 400);
        BOOST_REQUIRE(restored.get_state() == sm.get_state());
        for (const auto& [ts, at] : seen) {
            for (const auto& [key, v] : at) {
                BOOST_REQUIRE_EQUAL(describe(restored.read_at(key, ts)), v);
            }
        }
    }
}

// Bloom filters (task 50) at every timestamp, through a snapshot: each
// version is written whole, and versions share the pages an add left.
BOOST_AUTO_TEST_CASE(bloom_versions_match_the_single_version_store,
                     *boost::unit_test::timeout(60)) {
    if constexpr (k_redis_format_level < k_redis_probabilistic_level) {
        BOOST_TEST_MESSAGE("this build stops below level 17");
        return;
    }
    const auto level_gate =
        encode_redis_kv_command(redis_kv_format_gate_command{"", k_redis_format_level});
    const std::vector<std::string> keys{"a", "b"};
    for (std::uint64_t seed = 1; seed <= 10; ++seed) {
        std::mt19937_64 rng(seed);
        sm_type sm;
        mem_type mem;
        (void)sm.apply_at(gate_cmd(), 1, 1);
        (void)mem.apply(gate_cmd(), 1);
        (void)sm.apply_at(level_gate, 2, 2);
        (void)mem.apply(level_gate, 2);
        std::map<std::uint64_t, std::map<std::string, std::string>> seen;
        std::uint64_t now = 1000;
        for (std::uint64_t i = 3; i < 300; ++i) {
            now += rng() % 3;
            const auto& key = keys[rng() % keys.size()];
            const auto item = "i" + std::to_string(rng() % 60);
            std::vector<std::byte> cmd;
            switch (rng() % 6) {
                case 0:
                    cmd = exec_cmd(redis_command_id::bf_reserve,
                                   {key, "100000", "0.05", std::to_string(1 + rng() % 5)}, now);
                    break;
                case 5:
                    cmd = exec_cmd(redis_command_id::del, {key}, now);
                    break;
                default:
                    cmd =
                        exec_cmd(redis_command_id::bf_madd, {key, "100000", item, item + "x"}, now);
                    break;
            }
            const std::uint64_t ts = i * 10;
            BOOST_REQUIRE_MESSAGE(sm.apply_at(cmd, ts, i) == mem.apply(cmd, i),
                                  "reply differs at seed " << seed << " step " << i);
            for (const auto& k : keys) {
                seen[ts][k] = describe(mem.lookup(k));
                BOOST_REQUIRE_EQUAL(describe(sm.lookup(k)), seen[ts][k]);
            }
        }
        sm_type restored;
        restored.restore_from_snapshot(sm.get_state(), 300);
        BOOST_REQUIRE(restored.get_state() == sm.get_state());
        for (const auto& [ts, at] : seen) {
            for (const auto& [k, v] : at) {
                BOOST_REQUIRE_EQUAL(describe(restored.read_at(k, ts)), v);
            }
        }
    }
}

BOOST_AUTO_TEST_CASE(cuckoo_versions_match_the_single_version_store,
                     *boost::unit_test::timeout(60)) {
    if constexpr (k_redis_format_level < k_redis_probabilistic_level) {
        BOOST_TEST_MESSAGE("this build stops below level 17");
        return;
    }
    const auto level_gate =
        encode_redis_kv_command(redis_kv_format_gate_command{"", k_redis_format_level});
    const std::vector<std::string> keys{"a", "b"};
    for (std::uint64_t seed = 1; seed <= 10; ++seed) {
        std::mt19937_64 rng(seed);
        sm_type sm;
        mem_type mem;
        (void)sm.apply_at(gate_cmd(), 1, 1);
        (void)mem.apply(gate_cmd(), 1);
        (void)sm.apply_at(level_gate, 2, 2);
        (void)mem.apply(level_gate, 2);
        std::map<std::uint64_t, std::map<std::string, std::string>> seen;
        std::uint64_t now = 1000;
        for (std::uint64_t i = 3; i < 300; ++i) {
            now += rng() % 3;
            const auto& key = keys[rng() % keys.size()];
            const auto item = "i" + std::to_string(rng() % 60);
            std::vector<std::byte> cmd;
            switch (rng() % 7) {
                case 0:
                    cmd = exec_cmd(redis_command_id::cf_reserve,
                                   {key, "100000", std::to_string(2 + rng() % 5), "BUCKETSIZE", "1",
                                    "EXPANSION", "2"},
                                   now);
                    break;
                case 1:
                case 2:
                    cmd = exec_cmd(redis_command_id::cf_del, {key, "100000", item}, now);
                    break;
                case 6:
                    cmd = exec_cmd(redis_command_id::del, {key}, now);
                    break;
                default:
                    cmd = exec_cmd(redis_command_id::cf_insert,
                                   {key, "100000", "ITEMS", item, item + "x"}, now);
                    break;
            }
            const std::uint64_t ts = i * 10;
            BOOST_REQUIRE_MESSAGE(sm.apply_at(cmd, ts, i) == mem.apply(cmd, i),
                                  "reply differs at seed " << seed << " step " << i);
            for (const auto& k : keys) {
                seen[ts][k] = describe(mem.lookup(k));
                BOOST_REQUIRE_EQUAL(describe(sm.lookup(k)), seen[ts][k]);
            }
        }
        sm_type restored;
        restored.restore_from_snapshot(sm.get_state(), 300);
        BOOST_REQUIRE(restored.get_state() == sm.get_state());
        for (const auto& [ts, at] : seen) {
            for (const auto& [k, v] : at) {
                BOOST_REQUIRE_EQUAL(describe(restored.read_at(k, ts)), v);
            }
        }
    }
}

// Hash field deadlines (task 42) at every timestamp, through a snapshot: a
// hash with deadlines is written whole at the shared-chunk level too.
BOOST_AUTO_TEST_CASE(hash_field_deadlines_match_the_single_version_store,
                     *boost::unit_test::timeout(60)) {
    if constexpr (k_redis_format_level < k_redis_hash_ttl_level) {
        BOOST_TEST_MESSAGE("this build stops below level 13");
        return;
    }
    const auto level_gate =
        encode_redis_kv_command(redis_kv_format_gate_command{"", k_redis_format_level});
    std::size_t with_deadlines = 0;
    std::size_t sweeps = 0;
    for (std::uint64_t seed = 1; seed <= 10; ++seed) {
        std::mt19937_64 rng(seed);
        sm_type sm;
        mem_type mem;
        (void)sm.apply_at(gate_cmd(), 1, 1);
        (void)mem.apply(gate_cmd(), 1);
        (void)sm.apply_at(level_gate, 2, 2);
        (void)mem.apply(level_gate, 2);
        std::map<std::uint64_t, std::map<std::string, std::string>> seen;
        std::uint64_t now = 1000;
        for (std::uint64_t i = 3; i < 400; ++i) {
            now += rng() % 4;
            const std::string k = rng() % 2 == 0 ? "a" : "b";
            const auto f = std::string(1, static_cast<char>('a' + rng() % 6));
            std::vector<std::byte> cmd;
            if (i % 7 == 0) {
                // The leader's field sweep, collected from both stores.
                const auto swept = mem.collect_expired_fields(now, 1);
                BOOST_REQUIRE_EQUAL(sm.collect_expired_fields(now, 1).size(), swept.size());
                if (!swept.empty()) {
                    cmd = exec_cmd(
                        redis_command_id::kythira_hexpired,
                        {swept[0]._key, std::to_string(swept[0]._deadline), swept[0]._field}, now);
                    ++sweeps;
                }
            }
            switch (cmd.empty() ? rng() % 7 : 7) {
                case 7:
                    break;
                case 5:
                    cmd = exec_cmd(
                        redis_command_id::hsetex,
                        {k, k_max_bytes, k_max_count, "PXAT", std::to_string(now - 3 + rng() % 100),
                         "FIELDS", "1", f, std::to_string(i)},
                        now);
                    break;
                case 6:
                    cmd = exec_cmd(redis_command_id::hgetdel, {k, "FIELDS", "1", f}, now);
                    break;
                case 0:
                    cmd =
                        exec_cmd(redis_command_id::hpexpireat,
                                 {k, std::to_string(now - 3 + rng() % 100), "FIELDS", "1", f}, now);
                    break;
                case 1:
                    cmd = exec_cmd(redis_command_id::hpersist, {k, "FIELDS", "1", f}, now);
                    break;
                case 2:
                    cmd = exec_cmd(redis_command_id::hdel, {k, f}, now);
                    break;
                default:
                    cmd = exec_cmd(redis_command_id::hset,
                                   {k, k_max_bytes, k_max_count, f, std::to_string(i)}, now);
                    break;
            }
            const std::uint64_t ts = i * 10;
            BOOST_REQUIRE_MESSAGE(sm.apply_at(cmd, ts, i) == mem.apply(cmd, i),
                                  "reply differs at seed " << seed << " step " << i);
            for (const auto* key : {"a", "b"}) {
                seen[ts][key] = describe(mem.lookup(key));
                if (seen[ts][key].find('@', 7) != std::string::npos) {
                    ++with_deadlines;
                }
                BOOST_REQUIRE_EQUAL(describe(sm.lookup(key)), seen[ts][key]);
            }
        }
        sm_type restored;
        restored.restore_from_snapshot(sm.get_state(), 400);
        BOOST_REQUIRE(restored.get_state() == sm.get_state());
        for (const auto& [ts, keys] : seen) {
            for (const auto& [key, v] : keys) {
                BOOST_REQUIRE_EQUAL(describe(restored.read_at(key, ts)), v);
            }
        }
    }
    BOOST_TEST(with_deadlines > 500U);
    BOOST_TEST(sweeps > 10U);
}

// One element write makes a version that shares every untouched chunk with
// the one before it; garbage collection frees the chunks only the dropped
// version held (Requirement 13.5).
BOOST_AUTO_TEST_CASE(versions_share_chunks_and_gc_frees_the_unshared_ones,
                     *boost::unit_test::timeout(30)) {
    sm_type sm;
    (void)sm.apply_at(gate_cmd(), 1, 1);
    std::vector<std::string> args{"h", k_max_bytes, k_max_count};
    for (int i = 0; i < 1000; ++i) {
        char field[8];
        std::snprintf(field, sizeof field, "f%04d", i);
        args.emplace_back(field);
        args.emplace_back("v");
    }
    (void)sm.apply_at(exec_cmd(redis_command_id::hset, args), 10, 2);
    (void)sm.apply_at(
        exec_cmd(redis_command_id::hset, {"h", k_max_bytes, k_max_count, "f0500", "w"}), 20, 3);
    std::weak_ptr<const redis_hash::chunk> replaced;
    std::weak_ptr<const redis_hash::chunk> kept;
    {
        // A copy of the version list holds references; it goes out of scope
        // before the collection.
        const auto versions = sm.versions_of("h");
        BOOST_REQUIRE_EQUAL(versions.size(), 2U);
        const auto& newer = versions[0]._entry->_hash->chunks();
        const auto& older = versions[1]._entry->_hash->chunks();
        BOOST_REQUIRE_EQUAL(newer.size(), older.size());
        std::size_t shared = 0;
        for (std::size_t i = 0; i < newer.size(); ++i) {
            if (newer[i] == older[i]) {
                ++shared;
            } else {
                replaced = older[i];
            }
        }
        BOOST_TEST(shared == newer.size() - 1);
        kept = newer.front();
    }
    BOOST_TEST(*sm.read_at("h", 15)->_hash->find("f0500") == "v");
    BOOST_TEST(*sm.read_at("h", 25)->_hash->find("f0500") == "w");
    BOOST_REQUIRE(!replaced.expired());
    BOOST_TEST(sm.collect_garbage(20) == 1U);
    BOOST_TEST(replaced.expired());  // only the old version held it
    BOOST_TEST(!kept.expired());
    BOOST_TEST(sm.version_count() == 1U);
}

// The eviction budget's measure: a list pushed to at a new timestamp each
// time keeps every version until collection, so the version bytes grow with
// the square of its length while the live bytes grow with its length. A
// shard of hot lists under snapshot isolation measured past the gigabyte
// budget this way, and its leader evicted them (migration paths case
// layers_split_and_merge_under_replication_both_ways, December 27, 2026).
BOOST_AUTO_TEST_CASE(live_bytes_count_each_key_once, *boost::unit_test::timeout(30)) {
    sm_type sm;
    (void)sm.apply_at(gate_cmd(), 1, 1);
    const std::string element(100, 'e');
    for (int i = 0; i < 200; ++i) {
        (void)sm.apply_at(
            exec_cmd(redis_command_id::rpush, {"l", k_max_bytes, k_max_count, element}),
            10 + static_cast<std::uint64_t>(i), 2 + static_cast<std::uint64_t>(i));
    }
    (void)sm.apply_at(set_cmd("s", "value"), 300, 300);
    const auto list_bytes = sm.lookup("l")->_list->bytes();
    BOOST_TEST(list_bytes == 200U * (element.size() + k_redis_element_overhead));
    const auto live = std::string("l").size() + list_bytes + std::string("s").size() + 5;
    BOOST_TEST(sm.live_size_bytes() == live);
    BOOST_TEST(sm.version_count() == 201U);
    BOOST_TEST(sm.approximate_size_bytes() > 50 * live);

    // A snapshot and a split with an absorb rebuild the same count.
    sm_type copy;
    copy.restore_from_snapshot(sm.get_state(), 400);
    BOOST_TEST(copy.live_size_bytes() == live);
    const auto parts = sm.split_state({"m"});
    BOOST_REQUIRE_EQUAL(parts.size(), 2U);
    sm_type merged;
    merged.restore_from_snapshot(parts[0], 400);
    merged.absorb(parts[1], shard_range<std::string>{});
    BOOST_TEST(merged.live_size_bytes() == live);

    // Collection leaves the newest values alone, and so the count.
    (void)sm.collect_garbage(300);
    BOOST_TEST(sm.version_count() == 2U);
    BOOST_TEST(sm.live_size_bytes() == live);
    BOOST_TEST(sm.approximate_size_bytes() == live);

    // A deletion takes the key out at once; collecting its versions later
    // changes nothing more.
    (void)sm.apply_at(del_cmd("l"), 400, 401);
    BOOST_TEST(sm.live_size_bytes() == std::string("s").size() + 5);
    (void)sm.collect_garbage(400);
    BOOST_TEST(sm.live_size_bytes() == std::string("s").size() + 5);
    // An overwrite counts the new value only.
    (void)sm.apply_at(set_cmd("s", "longer value"), 500, 501);
    BOOST_TEST(sm.live_size_bytes() == std::string("s").size() + 12);
}

// The old versions of a hot list share every chunk their writes did not
// touch, so `version_bytes` grows by a chunk and the chunk vector per push,
// not by the list: what collection would really free, which the leader
// compares with its version budget to collect early.
BOOST_AUTO_TEST_CASE(version_bytes_count_only_what_old_versions_hold_alone,
                     *boost::unit_test::timeout(30)) {
    sm_type sm;
    (void)sm.apply_at(gate_cmd(), 1, 1);
    const std::string element(100, 'e');
    for (int i = 0; i < 1000; ++i) {
        (void)sm.apply_at(
            exec_cmd(redis_command_id::rpush, {"l", k_max_bytes, k_max_count, element}),
            10 + static_cast<std::uint64_t>(i), 2 + static_cast<std::uint64_t>(i));
    }
    // 999 old versions, each holding at most one chunk of its own (128
    // elements), its chunk vector (chunks hold at least 64 elements after a
    // split) and its version record.
    const std::size_t per_version_cap =
        sizeof(sm_type::version) +
        k_redis_chunk_entries * (element.size() + k_redis_element_overhead) +
        (1000 / 64 + 2) * sizeof(std::shared_ptr<const void>);
    BOOST_TEST_MESSAGE("version bytes " << sm.version_bytes() << ", every body counted "
                                        << sm.approximate_size_bytes() - sm.live_size_bytes());
    BOOST_TEST(sm.version_bytes() > 0U);
    BOOST_TEST(sm.version_bytes() <= 999U * per_version_cap);
    // Counting each old version's whole body is several times more.
    BOOST_TEST(sm.version_bytes() < (sm.approximate_size_bytes() - sm.live_size_bytes()) / 3);

    (void)sm.collect_garbage(5000);
    BOOST_TEST(sm.version_bytes() == 0U);
    BOOST_TEST(sm.version_count() == 1U);
}

BOOST_AUTO_TEST_CASE(version_bytes_follow_inserts_restores_and_collection,
                     *boost::unit_test::timeout(30)) {
    sm_type sm;
    // A plain string's old versions hold their whole value.
    (void)sm.apply_at(set_cmd("s", "aaaa"), 300, 300);
    BOOST_TEST(sm.version_bytes() == 0U);
    (void)sm.apply_at(set_cmd("s", "bbbbbbbb"), 301, 301);
    BOOST_TEST(sm.version_bytes() == sizeof(sm_type::version) + 4);
    // A deletion makes the newest value an old version too.
    (void)sm.apply_at(del_cmd("s"), 302, 302);
    BOOST_TEST(sm.version_bytes() == 2 * sizeof(sm_type::version) + 4 + 8);

    // An insert below the newest version (a commit timestamp that lands
    // late) recounts both of its neighbours.
    (void)sm.apply_at(set_cmd("t", "new"), 400, 400);
    (void)sm.apply_at(set_cmd("t", "older"), 390, 401);
    (void)sm.apply_at(set_cmd("t", "middle!"), 395, 402);
    const auto incremental = sm.version_bytes();
    BOOST_TEST(incremental == 4 * sizeof(sm_type::version) + 4 + 8 + 5 + 7);

    // A restore, and a split with an absorb, rebuild the same count.
    sm_type copy;
    copy.restore_from_snapshot(sm.get_state(), 500);
    BOOST_TEST(copy.version_bytes() == incremental);
    const auto parts = sm.split_state({"m"});
    BOOST_REQUIRE_EQUAL(parts.size(), 2U);
    sm_type merged;
    merged.restore_from_snapshot(parts[0], 500);
    merged.absorb(parts[1], shard_range<std::string>{});
    BOOST_TEST(merged.version_bytes() == incremental);

    // Collection frees exactly what it counted.
    (void)sm.collect_garbage(1000);
    BOOST_TEST(sm.version_bytes() == 0U);
    BOOST_TEST(sm.version_count() == 1U);
}

auto shared_gate_cmd() -> std::vector<std::byte> {
    return encode_redis_kv_command(redis_kv_format_gate_command{"", k_redis_shared_versions_level});
}

/// A hot list: `n` pushes, each a version at its own timestamp, at `level`.
auto hot_list(std::uint16_t level, int n) -> sm_type {
    sm_type sm;
    (void)sm.apply_at(encode_redis_kv_command(redis_kv_format_gate_command{"", level}), 1, 1);
    const std::string element(100, 'e');
    for (int i = 0; i < n; ++i) {
        (void)sm.apply_at(
            exec_cmd(redis_command_id::rpush, {"l", k_max_bytes, k_max_count, element}),
            10 + static_cast<std::uint64_t>(i), 2 + static_cast<std::uint64_t>(i));
    }
    return sm;
}

/// How many chunks each pair of neighbouring versions of list `key` shares.
auto sharing_of(const sm_type& sm, const std::string& key) -> std::vector<std::size_t> {
    const auto versions = sm.versions_of(key);
    std::vector<std::size_t> out;
    for (std::size_t i = 1; i < versions.size(); ++i) {
        const auto& newer = versions[i - 1]._entry->_list->chunks();
        const auto& older = versions[i]._entry->_list->chunks();
        out.push_back(static_cast<std::size_t>(std::ranges::count_if(
            older, [&](const auto& c) { return std::ranges::find(newer, c) != newer.end(); })));
    }
    return out;
}

// From format level 7 a snapshot writes each chunk once per key, so a hot
// list's blob grows with its writes instead of writes times its length, and
// the versions a replica restores share chunks as the leader's do.
BOOST_AUTO_TEST_CASE(level_7_blobs_share_chunks_between_versions, *boost::unit_test::timeout(60)) {
    if constexpr (k_redis_format_level < k_redis_shared_versions_level) {
        BOOST_TEST_MESSAGE("this build stops below level 7");
        return;
    }
    const auto old_format = hot_list(k_redis_fence_level, 1000);
    auto sm = hot_list(k_redis_shared_versions_level, 1000);
    const auto whole = old_format.get_state();
    const auto blob = sm.get_state();
    BOOST_TEST_MESSAGE("level 6 blob " << whole.size() << " bytes, level 7 blob " << blob.size());
    BOOST_TEST(blob.size() * 4 < whole.size());

    // A restore keeps the sharing, so it counts what the source counts, and
    // writes the same blob again.
    sm_type copy;
    copy.restore_from_snapshot(blob, 2000);
    BOOST_TEST(copy.version_count() == sm.version_count());
    BOOST_TEST(copy.version_bytes() == sm.version_bytes());
    BOOST_TEST((sharing_of(copy, "l") == sharing_of(sm, "l")));
    BOOST_TEST((copy.get_state() == blob));
    for (std::uint64_t ts : {10U, 400U, 1009U}) {
        BOOST_TEST(copy.read_at("l", ts)->_list->size() == sm.read_at("l", ts)->_list->size());
    }
    // A level 6 blob restores whole versions, as before.
    sm_type from_whole;
    from_whole.restore_from_snapshot(whole, 2000);
    const auto none = sharing_of(from_whole, "l");
    BOOST_TEST(std::ranges::count(none, std::size_t{0}) ==
               static_cast<std::ptrdiff_t>(none.size()));
    BOOST_TEST(from_whole.version_bytes() > 4 * sm.version_bytes());

    // Split and absorb keep it too.
    const auto parts = sm.split_state({"m"});
    BOOST_REQUIRE_EQUAL(parts.size(), 2U);
    sm_type merged;
    merged.restore_from_snapshot(parts[1], 2000);
    merged.absorb(parts[0], shard_range<std::string>{});
    BOOST_TEST(merged.version_bytes() == sm.version_bytes());
    BOOST_TEST((sharing_of(merged, "l") == sharing_of(sm, "l")));

    // Hashes and sets, and a key that changes kind, round trip too.
    sm_type mixed;
    (void)mixed.apply_at(shared_gate_cmd(), 1, 1);
    std::uint64_t ts = 10;
    const auto apply = [&](const std::vector<std::byte>& cmd) {
        ++ts;
        (void)mixed.apply_at(cmd, ts, ts);
    };
    for (int i = 0; i < 300; ++i) {
        const auto f = std::to_string(1000 + i);
        apply(exec_cmd(redis_command_id::hset, {"h", k_max_bytes, k_max_count, f, "v"}));
        apply(exec_cmd(redis_command_id::sadd, {"s", k_max_bytes, k_max_count, f}));
    }
    apply(del_cmd("s"));
    apply(exec_cmd(redis_command_id::rpush, {"s", k_max_bytes, k_max_count, "x"}));
    sm_type mixed_copy;
    mixed_copy.restore_from_snapshot(mixed.get_state(), ts);
    BOOST_TEST((mixed_copy.get_state() == mixed.get_state()));
    BOOST_TEST(mixed_copy.version_bytes() == mixed.version_bytes());
    BOOST_TEST(mixed_copy.read_at("h", 200)->_hash->size() ==
               mixed.read_at("h", 200)->_hash->size());
    BOOST_TEST(mixed_copy.read_at("s", 200)->_set->size() == mixed.read_at("s", 200)->_set->size());
    BOOST_TEST(mixed_copy.lookup("s")->_list->size() == 1U);
}

// A shared-chunk blob is checked as strictly as a whole one: a reference
// must name a chunk already read for the same key and of the same kind, and
// the chunks must make a valid collection.
BOOST_AUTO_TEST_CASE(level_7_blobs_refuse_bad_chunk_references, *boost::unit_test::timeout(30)) {
    if constexpr (k_redis_format_level < k_redis_shared_versions_level) {
        BOOST_TEST_MESSAGE("this build stops below level 7");
        return;
    }
    using redis_kv_detail::put_string;
    using redis_kv_detail::put_u16;
    using redis_kv_detail::put_u32;
    using redis_kv_detail::put_u64;
    // A level 7 blob holding one key with the given versions' bytes.
    const auto blob_of = [](std::uint32_t versions, const std::vector<std::byte>& body) {
        std::vector<std::byte> out;
        put_string(out, "KMV3");
        put_u16(out, k_redis_shared_versions_level);
        put_u64(out, 0);
        redis_stream_fences{}.encode(out);
        put_u64(out, 100);
        put_u32(out, 1);
        put_u32(out, 1);
        put_string(out, "k");
        put_u32(out, versions);
        out.insert(out.end(), body.begin(), body.end());
        return out;
    };
    const auto version_head = [](std::vector<std::byte>& out, std::uint64_t ts, redis_value_type t,
                                 std::byte kind = std::byte{3}) {
        put_u64(out, ts);
        out.push_back(kind);
        put_u64(out, 0);
        out.push_back(static_cast<std::byte>(t));
    };
    const auto text = [](std::vector<std::byte>& out, const std::string& s) {
        put_u32(out, static_cast<std::uint32_t>(s.size()));
        put_string(out, s);
    };

    // Good: two list versions, the older reusing the newer's chunk.
    std::vector<std::byte> good;
    version_head(good, 20, redis_value_type::list);
    put_u32(good, 2);
    put_u32(good, 0);
    put_u32(good, 1);
    text(good, "a");
    put_u32(good, 0);
    put_u32(good, 1);
    text(good, "b");
    version_head(good, 10, redis_value_type::list);
    put_u32(good, 1);
    put_u32(good, 1);
    sm_type ok;
    ok.restore_from_snapshot(blob_of(2, good), 1);
    BOOST_TEST(ok.read_at("k", 10)->_list->size() == 1U);
    BOOST_TEST(ok.read_at("k", 20)->_list->size() == 2U);
    BOOST_TEST(ok.versions_of("k")[0]._entry->_list->chunks()[0] ==
               ok.versions_of("k")[1]._entry->_list->chunks()[0]);

    // A reference to a chunk not read yet.
    std::vector<std::byte> ahead;
    version_head(ahead, 20, redis_value_type::list);
    put_u32(ahead, 1);
    put_u32(ahead, 1);
    sm_type a;
    BOOST_CHECK_THROW(a.restore_from_snapshot(blob_of(1, ahead), 1), redis_kv_codec_error);

    // A hash version reusing a list's chunk.
    std::vector<std::byte> kinds;
    version_head(kinds, 20, redis_value_type::list);
    put_u32(kinds, 1);
    put_u32(kinds, 0);
    put_u32(kinds, 1);
    text(kinds, "a");
    version_head(kinds, 10, redis_value_type::hash);
    put_u32(kinds, 1);
    put_u32(kinds, 1);
    sm_type b;
    BOOST_CHECK_THROW(b.restore_from_snapshot(blob_of(2, kinds), 1), redis_kv_codec_error);

    // A set whose chunks are out of order across the boundary.
    std::vector<std::byte> order;
    version_head(order, 20, redis_value_type::set);
    put_u32(order, 2);
    put_u32(order, 0);
    put_u32(order, 1);
    text(order, "b");
    put_u32(order, 0);
    put_u32(order, 1);
    text(order, "a");
    sm_type c;
    BOOST_CHECK_THROW(c.restore_from_snapshot(blob_of(1, order), 1), redis_kv_codec_error);

    // An empty chunk, and a chunk count past the end.
    std::vector<std::byte> empty;
    version_head(empty, 20, redis_value_type::list);
    put_u32(empty, 1);
    put_u32(empty, 0);
    put_u32(empty, 0);
    sm_type d;
    BOOST_CHECK_THROW(d.restore_from_snapshot(blob_of(1, empty), 1), redis_kv_codec_error);
    std::vector<std::byte> count;
    version_head(count, 20, redis_value_type::list);
    put_u32(count, 1000000);
    sm_type e;
    BOOST_CHECK_THROW(e.restore_from_snapshot(blob_of(1, count), 1), redis_kv_codec_error);

    // Version kind 3 in a level 6 blob.
    auto low = blob_of(2, good);
    low[5] = std::byte{k_redis_fence_level};
    sm_type f;
    BOOST_CHECK_THROW(f.restore_from_snapshot(low, 1), redis_kv_codec_error);
}

BOOST_AUTO_TEST_CASE(a_typed_blob_needs_its_marker, *boost::unit_test::timeout(10)) {
    sm_type sm;
    (void)sm.apply_at(set_cmd("s", "v"), 5, 1);
    const auto before_gate = sm.get_state();
    (void)sm.apply_at(gate_cmd(), 6, 2);
    (void)sm.apply_at(exec_cmd(redis_command_id::sadd, {"t", k_max_bytes, k_max_count, "m"}), 7, 3);
    const auto blob = sm.get_state();
    BOOST_TEST(std::string(reinterpret_cast<const char*>(blob.data()), 4) == "KMV3");
    // Before any gate the blob is the earlier format, byte for byte.
    sm_type plain;
    (void)plain.apply_at(set_cmd("s", "v"), 5, 1);
    BOOST_TEST((plain.get_state() == before_gate));
    // A newer level halts the restore.
    auto newer = blob;
    newer[4] = std::byte{0};
    newer[5] = std::byte{k_redis_format_level + 1};
    sm_type other;
    BOOST_CHECK_THROW(other.restore_from_snapshot(newer, 3), redis_format_too_new);
}

BOOST_AUTO_TEST_SUITE_END()
