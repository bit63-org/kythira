// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

/// @file redis_key_writer_unit_test.cpp
/// @brief The migration key writer, its `KYTHIRA.LOAD` record and job state
///        (.kiro/specs/redis-migration-tooling/ task 2; Requirements 1.2-1.4,
///        3.3-3.5, 11.3, 12.1-12.3).
///
/// - `KYTHIRA.LOAD` through the memory store's `apply()`: install, replace or
///   leave a live key, the immutable-value rule, deadlines in the past, and a
///   malformed record changing nothing;
/// - the key writer over a map sink: batching by group and by size,
///   database mapping, prefixes, expired keys, refusals by reason,
///   `ON-CONFLICT`, `strict`, dry runs, and checkpoints that never pass an
///   unacknowledged key;
/// - job records: the codec round trip and truncation, claims, fenced
///   leases, pause/resume/cancel with and without a worker.

#define BOOST_TEST_MODULE redis_key_writer_unit_test
#include <boost/test/unit_test.hpp>

#include <kythira/redis/redis_key_writer.hpp>
#include <kythira/redis/redis_kv_state_machine.hpp>
#include <kythira/redis/redis_load_exec.hpp>
#include <kythira/redis/redis_migration_job.hpp>

#include <cstdint>
#include <map>
#include <random>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace {

using namespace kythira;
using sm_type = redis_kv_state_machine<std::uint64_t>;

struct fixture {
    sm_type sm;
    std::uint64_t index = 0;

    fixture() {
        (void)sm.apply(encode_redis_kv_command(redis_kv_format_gate_command{"", 3}), ++index);
    }

    auto exec(redis_command_id id, std::vector<std::string> args, std::uint64_t now = 1000,
              std::uint8_t policy = 0, std::vector<std::byte> mutable_keys = {}) -> redis_reply {
        redis_kv_exec_command c;
        const auto keys = redis_exec_keys(id, args);
        c._key = keys.empty() ? std::string{} : keys.front();
        c._command_id = static_cast<std::uint16_t>(id);
        c._now_ms = now;
        c._policy = policy;
        c._mutable_keys = std::move(mutable_keys);
        c._args = std::move(args);
        return decode_redis_reply(sm.apply(encode_redis_kv_command(c), ++index));
    }

    auto load(redis_load_mode mode, const std::vector<redis_load_item>& items,
              std::uint64_t now = 1000, std::uint8_t policy = 0,
              std::vector<std::byte> mutable_keys = {}) -> redis_reply {
        return exec(redis_command_id::kythira_load, make_redis_load_args(mode, items), now, policy,
                    std::move(mutable_keys));
    }

    auto get(const std::string& key, std::uint64_t now = 1000) -> redis_reply {
        return sm.evaluate_read(redis_command_id::get, key, {}, now);
    }
};

auto item(std::string key, std::string value, std::uint64_t expire = 0) -> redis_load_item {
    return {std::move(key), expire, "string", {std::move(value)}};
}

const auto ok = redis_reply::simple("OK");
const auto expired = redis_reply::simple("EXPIRED");
const auto busy = redis_reply::error("BUSYKEY Target key name already exists.");

}  // namespace

// ---------------------------------------------------------------------------
// KYTHIRA.LOAD
// ---------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(load_installs_every_key_and_answers_each) {
    fixture f;
    const auto r = f.load(redis_load_mode::replace, {item("a", "1"),
                                                     {"h", 0, "hash", {"f1", "v1", "f2", "v2"}},
                                                     {"s", 0, "set", {"m1", "m2"}},
                                                     {"l", 0, "list", {"z", "a"}},
                                                     item("gone", "x", 999)});
    BOOST_TEST((r == redis_reply::array({ok, ok, ok, ok, expired})));
    BOOST_TEST((f.get("a") == redis_reply::bulk("1")));
    BOOST_TEST((f.sm.evaluate_read(redis_command_id::hget, "h", std::vector<std::string>{"f2"},
                                   1000) == redis_reply::bulk("v2")));
    BOOST_TEST(
        (f.sm.evaluate_read(redis_command_id::scard, "s", {}, 1000) == redis_reply::integer(2)));
    BOOST_TEST((f.sm.evaluate_read(redis_command_id::lindex, "l", std::vector<std::string>{"0"},
                                   1000) == redis_reply::bulk("z")));
    BOOST_TEST((f.get("gone") == redis_reply::null()));
}

BOOST_AUTO_TEST_CASE(load_replace_skip_and_expired_against_live_keys) {
    fixture f;
    BOOST_TEST((f.load(redis_load_mode::replace, {item("k", "old"), item("e", "old")}) ==
                redis_reply::array({ok, ok})));
    // Skip leaves a live key and says so; an absent key is still written.
    BOOST_TEST((f.load(redis_load_mode::skip, {item("k", "new"), item("n", "new")}) ==
                redis_reply::array({busy, ok})));
    BOOST_TEST((f.get("k") == redis_reply::bulk("old")));
    // Replace overwrites; a past deadline under replace removes the key.
    BOOST_TEST((f.load(redis_load_mode::replace, {item("k", "new"), item("e", "x", 10)}) ==
                redis_reply::array({ok, expired})));
    BOOST_TEST((f.get("k") == redis_reply::bulk("new")));
    BOOST_TEST((f.get("e") == redis_reply::null()));
    // A past deadline under skip leaves the key alone.
    BOOST_TEST((f.load(redis_load_mode::skip, {item("k", "x", 10)}) == redis_reply::array({busy})));
    // A key that has expired is not live: skip writes over it.
    BOOST_TEST(
        (f.load(redis_load_mode::replace, {item("t", "old", 1500)}) == redis_reply::array({ok})));
    BOOST_TEST(
        (f.load(redis_load_mode::skip, {item("t", "new")}, 2000) == redis_reply::array({ok})));
    BOOST_TEST((f.get("t", 2000) == redis_reply::bulk("new")));
    // Deadlines are absolute.
    BOOST_TEST(
        (f.load(redis_load_mode::replace, {item("d", "v", 5000)}) == redis_reply::array({ok})));
    BOOST_TEST((f.sm.evaluate_read(redis_command_id::pexpiretime, "d", {}, 1000) ==
                redis_reply::integer(5000)));
}

BOOST_AUTO_TEST_CASE(load_keeps_the_immutable_value_rule_per_key) {
    fixture f;
    BOOST_TEST((f.load(redis_load_mode::replace, {item("a", "1"), item("b", "1")}) ==
                redis_reply::array({ok, ok})));
    const auto conflict = redis_reply::error("ERR value conflict for an existing key");
    // Bit 1 set: only "b" (and the new "c", which nothing holds) may change.
    const auto r =
        f.load(redis_load_mode::replace, {item("a", "2"), item("b", "2"), item("c", "2")}, 1000,
               redis_kv_exec_policy::immutable_rule, {std::byte{0x02}});
    BOOST_TEST((r == redis_reply::array({conflict, ok, ok})));
    BOOST_TEST((f.get("a") == redis_reply::bulk("1")));
    BOOST_TEST((f.get("b") == redis_reply::bulk("2")));
    BOOST_TEST((f.get("c") == redis_reply::bulk("2")));
}

BOOST_AUTO_TEST_CASE(a_malformed_load_record_changes_nothing) {
    fixture f;
    const auto malformed = redis_reply::error("ERR malformed KYTHIRA.LOAD record");
    // The second key's hash is odd: the first must not be installed either.
    auto args =
        make_redis_load_args(redis_load_mode::replace, {item("a", "1"), {"h", 0, "hash", {"f1"}}});
    BOOST_TEST((f.exec(redis_command_id::kythira_load, args) == malformed));
    BOOST_TEST((f.get("a") == redis_reply::null()));
    for (const auto& bad : std::vector<std::vector<std::string>>{
             {"X", "a", "0", "string", "1", "v"},
             {"R", "a", "0", "string", "2", "v"},
             {"R", "a", "zero", "string", "1", "v"},
             {"R", "a", "0", "string", "1", "v", "b"},
             {"R", "s", "0", "set", "2", "b", "a"},
         }) {
        BOOST_TEST((f.exec(redis_command_id::kythira_load, bad) == malformed));
    }
    BOOST_TEST(redis_load_key_positions({"R", "a", "0", "string", "1", "v", "b", "0", "list",
                                         "0"}) == (std::vector<std::size_t>{1, 6}),
               boost::test_tools::per_element());
    BOOST_TEST(redis_load_key_positions({"R", "a", "0", "string", "5"}).empty());
}

// ---------------------------------------------------------------------------
// Key writer
// ---------------------------------------------------------------------------

namespace {

/// Routes keys by their first letter; applies batches to a fixture.
struct map_sink {
    fixture f;
    std::vector<std::pair<redis_load_mode, std::vector<std::string>>> batches;
    std::uint64_t now = 1000;
    bool fail_next = false;

    auto group_of(const std::string& key) -> std::optional<std::uint64_t> {
        if (key.empty() || key[0] == '!') {
            return std::nullopt;
        }
        return static_cast<std::uint64_t>(key[0] < 'n' ? 1 : 2);
    }
    auto write(redis_load_mode mode, std::vector<redis_load_item>& items)
        -> std::vector<redis_reply> {
        if (fail_next) {
            fail_next = false;
            throw std::runtime_error("ERR shard has no reachable leader, retry");
        }
        std::vector<std::string> keys;
        for (const auto& i : items) {
            keys.push_back(i._key);
        }
        batches.emplace_back(mode, keys);
        // As the gateway's migration sink: what the group's level cannot
        // hold is answered here and the rest is written.
        return redis_load_write_at_level(f.sm.format_level(), items,
                                         [&](const std::vector<redis_load_item>& batch) {
                                             return f.load(mode, batch, now)._elements;
                                         });
    }
};

auto str(std::string v) -> rdb_value {
    return rdb_value::make_string(std::move(v));
}

}  // namespace

BOOST_AUTO_TEST_CASE(writer_batches_per_group_and_flushes_at_the_limits) {
    map_sink sink;
    redis_key_writer_options opt;
    opt._batch_keys = 3;
    redis_key_writer w(sink, opt);
    std::vector<redis_key_writer_checkpoint> cps;
    w.on_checkpoint = [&](const auto& cp, const auto&) { cps.push_back(cp); };
    std::uint64_t pos = 10;
    for (const auto* k : {"a1", "z1", "a2", "z2", "a3", "a4", "z3"}) {
        w.add(0, k, str(k), 0, 1000, pos, pos + 10);
        pos += 10;
    }
    // Group 1 filled at a3 (positions 10, 30, 50); group 2 at z3 (20, 40, 70).
    BOOST_TEST_REQUIRE(sink.batches.size() == 2U);
    BOOST_TEST((sink.batches[0].second == std::vector<std::string>{"a1", "a2", "a3"}));
    BOOST_TEST((sink.batches[1].second == std::vector<std::string>{"z1", "z2", "z3"}));
    // After the first flush, z1 (position 20) is still buffered: the
    // checkpoint stays before it. After the second only a4 (60) is.
    BOOST_TEST_REQUIRE(cps.size() >= 2U);
    BOOST_TEST(cps[0]._position == 20U);
    BOOST_TEST(cps.back()._position == 60U);
    w.finish();
    BOOST_TEST(w.checkpoint()._position == 80U);
    BOOST_TEST(w.counts()._written == 7U);
    BOOST_TEST(w.counts()._batches == 3U);
    BOOST_TEST((sink.f.get("a4") == redis_reply::bulk("a4")));

    // The byte limit flushes too.
    map_sink sink2;
    redis_key_writer_options big;
    big._batch_bytes = 100;
    redis_key_writer w2(sink2, big);
    w2.add(0, "a", str(std::string(150, 'x')), 0, 1000, 0, 1);
    BOOST_TEST(sink2.batches.size() == 1U);
}

BOOST_AUTO_TEST_CASE(writer_transactional_batches_cross_groups) {
    map_sink sink;
    redis_key_writer_options opt;
    opt._transactional = true;
    opt._batch_keys = 4;
    redis_key_writer w(sink, opt);
    for (const auto* k : {"a", "z", "b", "y"}) {
        w.add(0, k, str(k), 0, 1000, 0, 1);
    }
    BOOST_TEST_REQUIRE(sink.batches.size() == 1U);
    BOOST_TEST((sink.batches[0].second == std::vector<std::string>{"a", "z", "b", "y"}));
}

BOOST_AUTO_TEST_CASE(writer_maps_databases_renames_prefixes_and_skips_expired) {
    map_sink sink;
    redis_key_writer_options opt;
    opt._databases = {{3, 0}};
    opt._prefix = std::make_pair(std::string("old:"), std::string("new:"));
    redis_key_writer w(sink, opt);
    w.add(3, "old:k", str("v"), 0, 1000, 0, 1);
    w.add(0, "a", str("v"), 0, 1000, 1, 2);  // db 0 has no mapping
    w.add(3, "b", str("v"), 900, 1000, 2, 3);
    w.finish();
    BOOST_TEST((sink.f.get("new:k") == redis_reply::bulk("v")));
    BOOST_TEST((sink.f.get("b") == redis_reply::null()));
    BOOST_TEST(w.counts()._written == 1U);
    BOOST_TEST(w.counts()._expired == 1U);
    BOOST_TEST(w.counts()._refused == 1U);
    BOOST_TEST_REQUIRE(w.refusals().size() == 1U);
    BOOST_TEST(w.refusals()[0]._key == "a");
    BOOST_TEST(w.refusals()[0]._reason == "database");
    BOOST_TEST(w.counts()._by_db_type.at("0:string") == 1U);

    // Without a mapping, only database 0 exists.
    map_sink sink2;
    redis_key_writer w2(sink2, {});
    w2.add(1, "a", str("v"), 0, 1000, 0, 1);
    BOOST_TEST(w2.counts()._refused_by_reason.at("database") == 1U);
}

BOOST_AUTO_TEST_CASE(writer_refuses_what_the_target_cannot_hold_and_goes_on) {
    map_sink sink;
    redis_key_writer_options opt;
    opt._max_value_bytes = 4;
    opt._max_collection_elements = 2;
    redis_key_writer w(sink, opt);
    w.add(0, "big", str("12345"), 0, 1000, 0, 1);
    w.add(0, "many", rdb_value::make_set({"a", "b", "c"}), 0, 1000, 1, 2);
    w.add(0, "ttl", rdb_value::make_hash({{"f", "v", 5000}}), 0, 1000, 2, 3);
    w.add(0, "!nowhere", str("v"), 0, 1000, 3, 4);
    w.add(0, "fine", str("v"), 0, 1000, 4, 5);
    w.finish();
    BOOST_TEST(w.counts()._refused == 4U);
    BOOST_TEST(w.counts()._refused_by_reason.at("too_large") == 2U);
    BOOST_TEST(w.counts()._refused_by_reason.at("unsupported") == 1U);
    BOOST_TEST(w.counts()._refused_by_reason.at("unrouted") == 1U);
    BOOST_TEST(w.counts()._written == 1U);
    BOOST_TEST((sink.f.get("fine") == redis_reply::bulk("v")));
}

BOOST_AUTO_TEST_CASE(writer_carries_hash_field_deadlines_at_their_level) {
    map_sink sink;
    (void)sink.f.sm.apply(
        encode_redis_kv_command(redis_kv_format_gate_command{"", k_redis_hash_ttl_level}),
        ++sink.f.index);
    redis_key_writer w(sink, {});
    // A field already past its deadline is dropped; a hash left with none
    // counts as expired.
    w.add(0, "ttl", rdb_value::make_hash({{"f", "v", 5000}, {"old", "x", 500}, {"p", "w", 0}}), 0,
          1000, 0, 1);
    w.add(0, "gone", rdb_value::make_hash({{"f", "v", 900}}), 0, 1000, 1, 2);
    w.finish();
    BOOST_TEST(w.counts()._written == 1U);
    BOOST_TEST(w.counts()._expired == 1U);
    BOOST_TEST(w.counts()._refused == 0U);
    BOOST_TEST((sink.f.sm.evaluate_read(redis_command_id::hlen, "ttl", {}, 1000) ==
                redis_reply::integer(2)));
    BOOST_TEST((sink.f.sm.evaluate_read(redis_command_id::hpexpiretime, "ttl",
                                        std::vector<std::string>{"FIELDS", "2", "f", "p"}, 1000) ==
                redis_reply::array({redis_reply::integer(5000), redis_reply::integer(-1)})));
    BOOST_TEST((sink.f.get("gone") == redis_reply::null()));
}

BOOST_AUTO_TEST_CASE(writer_refuses_keys_the_operator_may_not_write_and_rejected_keys) {
    map_sink sink;
    redis_key_writer_options opt;
    opt._key_check = [](const std::string& key) -> std::optional<std::string> {
        if (key.starts_with("secret")) {
            return "NOPERM No permissions to access a key";
        }
        return std::nullopt;
    };
    redis_key_writer w(sink, opt);
    w.add(0, "secret:1", str("v"), 0, 1000, 0, 1);
    w.reject(0, "zs", redis_refusal::unsupported, "sorted sets are not supported", 2);
    w.add(0, "open", str("v"), 0, 1000, 2, 3);
    w.finish();
    BOOST_TEST(w.counts()._refused_by_reason.at("acl") == 1U);
    BOOST_TEST(w.counts()._refused_by_reason.at("unsupported") == 1U);
    BOOST_TEST(w.counts()._seen == 3U);
    BOOST_TEST(w.counts()._written == 1U);
    BOOST_TEST((sink.f.get("secret:1") == redis_reply::null()));
    BOOST_TEST(w.checkpoint()._position == 3U);
}

BOOST_AUTO_TEST_CASE(writer_on_conflict_and_strict) {
    // skip: counted, not refused.
    {
        map_sink sink;
        (void)sink.f.load(redis_load_mode::replace, {item("a", "old")});
        redis_key_writer_options opt;
        opt._on_conflict = redis_on_conflict::skip;
        redis_key_writer w(sink, opt);
        w.add(0, "a", str("new"), 0, 1000, 0, 1);
        w.add(0, "b", str("new"), 0, 1000, 1, 2);
        w.finish();
        BOOST_TEST(w.counts()._skipped_existing == 1U);
        BOOST_TEST(w.counts()._written == 1U);
        BOOST_TEST(w.counts()._refused == 0U);
        BOOST_TEST((sink.f.get("a") == redis_reply::bulk("old")));
        BOOST_TEST((sink.batches[0].first == redis_load_mode::skip));
    }
    // fail: a refusal that stops the writer.
    {
        map_sink sink;
        (void)sink.f.load(redis_load_mode::replace, {item("a", "old")});
        redis_key_writer_options opt;
        opt._on_conflict = redis_on_conflict::fail;
        redis_key_writer w(sink, opt);
        w.add(0, "a", str("new"), 0, 1000, 0, 1);
        BOOST_CHECK_THROW(w.finish(), redis_key_writer_stopped);
        BOOST_TEST(w.stopped());
        BOOST_TEST(w.refusals().at(0)._reason == "exists");
        BOOST_CHECK_THROW(w.add(0, "b", str("v"), 0, 1000, 1, 2), redis_key_writer_stopped);
    }
    // strict: the first refusal of any kind stops it.
    {
        map_sink sink;
        redis_key_writer_options opt;
        opt._strict = true;
        redis_key_writer w(sink, opt);
        w.add(0, "a", str("v"), 0, 1000, 0, 1);
        BOOST_CHECK_THROW(w.add(5, "b", str("v"), 0, 1000, 1, 2), redis_key_writer_stopped);
        // The refused key's position is not passed: a restart sees it again.
        BOOST_TEST(w.checkpoint()._position <= 1U);
    }
}

BOOST_AUTO_TEST_CASE(writer_dry_run_counts_without_writing) {
    map_sink sink;
    redis_key_writer_options opt;
    opt._dry_run = true;
    redis_key_writer w(sink, opt);
    int checkpoints = 0;
    w.on_checkpoint = [&](const auto&, const auto&) { ++checkpoints; };
    w.add(0, "a", str("v"), 0, 1000, 0, 1);
    w.add(0, "h", rdb_value::make_hash({{"f", "v", 0}}), 0, 1000, 1, 2);
    w.add(2, "x", str("v"), 0, 1000, 2, 3);
    w.finish();
    BOOST_TEST(sink.batches.empty());
    BOOST_TEST(checkpoints == 0);
    BOOST_TEST(w.counts()._by_db_type.at("0:string") == 1U);
    BOOST_TEST(w.counts()._by_db_type.at("0:hash") == 1U);
    BOOST_TEST(w.counts()._refused == 1U);
}

BOOST_AUTO_TEST_CASE(a_failed_batch_stops_before_its_keys) {
    map_sink sink;
    redis_key_writer_options opt;
    opt._batch_keys = 2;
    redis_key_writer w(sink, opt);
    w.add(0, "a", str("1"), 0, 1000, 0, 10);
    w.add(0, "b", str("2"), 0, 1000, 10, 20);  // flushed
    BOOST_TEST(w.checkpoint()._position == 20U);
    w.add(0, "c", str("3"), 0, 1000, 20, 30);
    sink.fail_next = true;
    BOOST_CHECK_THROW(w.add(0, "d", str("4"), 0, 1000, 30, 40), redis_key_writer_stopped);
    BOOST_TEST(w.checkpoint()._position == 20U);
    BOOST_TEST(w.checkpoint()._last_key == "b");
}

BOOST_AUTO_TEST_CASE(a_random_import_resumed_at_each_checkpoint_ends_the_same) {
    // Requirement 1.4: crash at a random batch, resume from the checkpoint,
    // and the target ends equal to an uninterrupted run.
    std::mt19937_64 rng(2);
    std::vector<std::pair<std::string, std::string>> src;
    for (int i = 0; i < 200; ++i) {
        src.emplace_back("k" + std::to_string(rng() % 120), std::to_string(rng()));
    }
    auto run = [&](map_sink& sink, std::size_t from,
                   std::optional<int> fail_at) -> std::optional<std::uint64_t> {
        redis_key_writer_options opt;
        opt._batch_keys = 7;
        redis_key_writer w(sink, opt);
        int batch = 0;
        try {
            for (std::size_t i = from; i < src.size(); ++i) {
                if (fail_at && sink.batches.size() == static_cast<std::size_t>(*fail_at) &&
                    batch++ == 0) {
                    sink.fail_next = true;
                }
                w.add(0, src[i].first, str(src[i].second), 0, 1000, i, i + 1);
            }
            w.finish();
        } catch (const redis_key_writer_stopped&) {
            return w.checkpoint()._position;
        }
        return std::nullopt;
    };
    map_sink whole;
    BOOST_TEST(!run(whole, 0, std::nullopt));
    for (int fail_at = 0; fail_at < 25; fail_at += 3) {
        map_sink sink;
        auto cp = run(sink, 0, fail_at);
        BOOST_TEST_REQUIRE(cp.has_value());
        BOOST_TEST(!run(sink, *cp, std::nullopt));
        for (const auto& [k, v] : src) {
            BOOST_TEST((sink.f.get(k) == whole.f.get(k)), k);
        }
    }
}

// ---------------------------------------------------------------------------
// Jobs
// ---------------------------------------------------------------------------

namespace {

auto sample_job() -> redis_migration_job {
    redis_migration_job j;
    j._id = "imp-1";
    j._kind = redis_migration_kind::rdb_import;
    j._source = "s3://bucket/dump.rdb";
    j._destination = "db 0";
    j._credentials_ref = "secret:aws-import";
    j._options = {{"on-conflict", "skip"}, {"prefix", "a: b:"}};
    j._operator = "ops";
    j._position = 4096;
    j._db = 2;
    j._last_key = "user:9";
    j._counts = {{"written", 10}, {"refused.too_large", 1}};
    j._refusals = {"0 big too_large over the limit"};
    j._lease = {"gw-1", 3, 99};
    return j;
}

}  // namespace

BOOST_AUTO_TEST_CASE(job_records_round_trip_and_refuse_damage) {
    const auto j = sample_job();
    const auto bytes = encode_redis_migration_job(j);
    BOOST_TEST((decode_redis_migration_job(bytes) == j));
    for (std::size_t cut = 0; cut < bytes.size(); ++cut) {
        BOOST_CHECK_THROW((void)decode_redis_migration_job(bytes.substr(0, cut)),
                          redis_migration_decode_error);
    }
    BOOST_CHECK_THROW((void)decode_redis_migration_job(bytes + "x"), redis_migration_decode_error);
    // Random damage never crashes and never decodes to a different record
    // silently passing the length checks into a huge allocation.
    std::mt19937_64 rng(7);
    for (int i = 0; i < 5000; ++i) {
        auto b = bytes;
        b[rng() % b.size()] = static_cast<char>(rng());
        try {
            (void)decode_redis_migration_job(b);
        } catch (const redis_migration_decode_error&) {
        }
    }
}

BOOST_AUTO_TEST_CASE(claims_are_fenced_by_epoch) {
    redis_migration_memory_store store;
    auto j = sample_job();
    BOOST_TEST(redis_migration_create(store, j, 100));
    BOOST_TEST(!redis_migration_create(store, j, 100));  // id taken

    auto a = redis_migration_claim(store, "imp-1", "gw-a", 100, 50);
    BOOST_TEST_REQUIRE(a.has_value());
    BOOST_TEST(a->_lease._epoch == 1U);
    BOOST_TEST((a->_state == redis_migration_state::running));
    // Held: another worker cannot claim it until the lease expires.
    BOOST_TEST(!redis_migration_claim(store, "imp-1", "gw-b", 120, 50).has_value());
    // The holder records progress and renews.
    BOOST_TEST((redis_migration_record(store, "imp-1", 1, 140, 50, [](redis_migration_job& r) {
                    r._position = 10;
                }) == redis_migration_signal::carry_on));
    BOOST_TEST(!redis_migration_claim(store, "imp-1", "gw-b", 170, 50).has_value());
    // gw-a goes silent; at 191 the lease (renewed to 190) has expired.
    auto b = redis_migration_claim(store, "imp-1", "gw-b", 191, 50);
    BOOST_TEST_REQUIRE(b.has_value());
    BOOST_TEST(b->_lease._epoch == 2U);
    BOOST_TEST(b->_position == 10U);  // resumes from the checkpoint
    // gw-a wakes up: its writes are refused.
    BOOST_CHECK_THROW(redis_migration_record(store, "imp-1", 1, 200, 50,
                                             [](redis_migration_job& r) { r._position = 99; }),
                      redis_migration_lease_lost);
    BOOST_CHECK_THROW(redis_migration_finish(store, "imp-1", 1, 200, std::nullopt),
                      redis_migration_lease_lost);
    BOOST_TEST(store.get("imp-1")->_job._position == 10U);
    redis_migration_finish(store, "imp-1", 2, 210, std::nullopt);
    BOOST_TEST((store.get("imp-1")->_job._state == redis_migration_state::done));
    BOOST_TEST(!redis_migration_claim(store, "imp-1", "gw-c", 300, 50).has_value());
}

BOOST_AUTO_TEST_CASE(pause_resume_cancel_with_and_without_a_worker) {
    redis_migration_memory_store store;
    BOOST_TEST(redis_migration_create(store, sample_job(), 0));
    // No worker: pause moves at once.
    auto r = redis_migration_apply_control(store, "imp-1", redis_migration_control::pause, 1);
    BOOST_TEST(r._error.empty());
    BOOST_TEST(r._moved);
    BOOST_TEST((r._job->_state == redis_migration_state::paused));
    BOOST_TEST(!redis_migration_claim(store, "imp-1", "gw", 2, 50).has_value());
    r = redis_migration_apply_control(store, "imp-1", redis_migration_control::resume, 3);
    BOOST_TEST((r._job->_state == redis_migration_state::pending));
    BOOST_TEST(!redis_migration_apply_control(store, "imp-1", redis_migration_control::resume, 3)
                    ._error.empty());

    // A worker holds it: pause is a request the worker honours.
    auto c = redis_migration_claim(store, "imp-1", "gw", 10, 50);
    BOOST_TEST_REQUIRE(c.has_value());
    r = redis_migration_apply_control(store, "imp-1", redis_migration_control::pause, 11);
    BOOST_TEST(!r._moved);
    BOOST_TEST(r._job->_pause_requested);
    BOOST_TEST((redis_migration_record(store, "imp-1", c->_lease._epoch, 12, 50,
                                       [](redis_migration_job& j) { j._position = 5; }) ==
                redis_migration_signal::pause));
    auto now = store.get("imp-1")->_job;
    BOOST_TEST((now._state == redis_migration_state::paused));
    BOOST_TEST(now._lease._owner.empty());
    BOOST_TEST(now._position == 5U);

    // Resume, claim, cancel: the worker sees it and the job is cancelled.
    (void)redis_migration_apply_control(store, "imp-1", redis_migration_control::resume, 20);
    c = redis_migration_claim(store, "imp-1", "gw", 21, 50);
    BOOST_TEST_REQUIRE(c.has_value());
    r = redis_migration_apply_control(store, "imp-1", redis_migration_control::cancel, 22);
    BOOST_TEST(r._job->_cancel_requested);
    BOOST_TEST(
        (redis_migration_record(store, "imp-1", c->_lease._epoch, 23, 50,
                                [](redis_migration_job&) {}) == redis_migration_signal::cancel));
    BOOST_TEST((store.get("imp-1")->_job._state == redis_migration_state::cancelled));
    r = redis_migration_apply_control(store, "imp-1", redis_migration_control::pause, 24);
    BOOST_TEST(r._error == "ERR migration job 'imp-1' is already cancelled");
    BOOST_TEST(
        redis_migration_apply_control(store, "nope", redis_migration_control::cancel, 1)._error ==
        "ERR no such migration job 'nope'");

    // A worker that died with a cancel pending: the next claim cancels.
    auto j2 = sample_job();
    j2._id = "imp-2";
    BOOST_TEST(redis_migration_create(store, j2, 0));
    c = redis_migration_claim(store, "imp-2", "gw", 0, 50);
    (void)redis_migration_apply_control(store, "imp-2", redis_migration_control::cancel, 10);
    BOOST_TEST(!redis_migration_claim(store, "imp-2", "gw2", 100, 50).has_value());
    BOOST_TEST((store.get("imp-2")->_job._state == redis_migration_state::cancelled));

    // Release hands a job back with its checkpoint.
    auto j3 = sample_job();
    j3._id = "imp-3";
    BOOST_TEST(redis_migration_create(store, j3, 0));
    c = redis_migration_claim(store, "imp-3", "gw", 0, 50);
    redis_migration_release(store, "imp-3", c->_lease._epoch, 1);
    auto again = redis_migration_claim(store, "imp-3", "gw2", 2, 50);
    BOOST_TEST_REQUIRE(again.has_value());
    BOOST_TEST(again->_position == 4096U);
}
