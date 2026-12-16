// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

/// @file redis_change_feed_unit_test.cpp
/// @brief The change feed (.kiro/specs/redis-migration-tooling/ task 6,
///        Requirements 6.2, 6.5 and 6.7): the effects each store records
///        through its apply tap, the ring's backlog and resets, and the
///        RESP a replica receives.

#define BOOST_TEST_MODULE redis_change_feed_unit_test
#include <boost/test/unit_test.hpp>

#include <kythira/redis/persistent_kv_state_machine.hpp>
#include <kythira/redis/redis_change_feed.hpp>
#include <kythira/redis/redis_kv_mvcc_state_machine.hpp>
#include <kythira/redis/redis_kv_state_machine.hpp>
#include <kythira/redis/resp_protocol.hpp>
#include <raft/memory_kv_engine.hpp>

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

using namespace kythira;

namespace {

const std::string k_max_bytes = "1000000";
const std::string k_max_count = "1000";

auto bytes_of(const std::string& s) -> std::vector<std::byte> {
    std::vector<std::byte> out(s.size());
    for (std::size_t i = 0; i < s.size(); ++i) {
        out[i] = static_cast<std::byte>(s[i]);
    }
    return out;
}

auto exec_cmd(redis_command_id id, std::vector<std::string> args, std::uint64_t now = 1000)
    -> std::vector<std::byte> {
    redis_kv_exec_command c;
    c._key = args.empty() ? "" : args[0];
    c._command_id = static_cast<std::uint16_t>(id);
    c._now_ms = now;
    c._args = std::move(args);
    return encode_redis_kv_command(c);
}

auto hset(const std::string& key, std::vector<std::string> pairs) -> std::vector<std::byte> {
    std::vector<std::string> args{key, k_max_bytes, k_max_count};
    args.insert(args.end(), pairs.begin(), pairs.end());
    return exec_cmd(redis_command_id::hset, std::move(args));
}

auto sadd(const std::string& key, std::vector<std::string> members) -> std::vector<std::byte> {
    std::vector<std::string> args{key, k_max_bytes, k_max_count};
    args.insert(args.end(), members.begin(), members.end());
    return exec_cmd(redis_command_id::sadd, std::move(args));
}

auto gate() -> std::vector<std::byte> {
    return encode_redis_kv_command(redis_kv_format_gate_command{"", k_redis_format_level});
}

/// The RESP of every block after `after`, in order.
auto stream_after(const redis_change_feed& feed, std::uint64_t after) -> std::string {
    std::string out;
    for (const auto& b : feed.read_after(after, SIZE_MAX)._blocks) {
        redis_feed_render(b, rdb_format{rdb_magic::redis, 11}, out);
    }
    return out;
}

/// Each command of a RESP stream as its argv.
auto commands_of(const std::string& resp) -> std::vector<std::vector<std::string>> {
    resp_parser p;
    std::vector<std::vector<std::string>> out;
    for (auto& cmd : p.consume(std::string_view(resp))) {
        out.push_back(std::move(cmd._argv));
    }
    return out;
}

using argv = std::vector<std::string>;

template<typename SM> struct tapped {
    SM sm;
    std::shared_ptr<redis_change_feed> feed;
    std::uint64_t index = 0;

    tapped() { install(); }

    template<typename... A> explicit tapped(A&&... a) : sm(std::forward<A>(a)...) {}

    auto install(std::size_t backlog = 1U << 20U) -> void {
        feed = std::make_shared<redis_change_feed>(backlog, index);
        sm.set_apply_tap(std::make_shared<redis_feed_tap>(feed));
    }

    auto apply(const std::vector<std::byte>& record) -> std::uint64_t {
        (void)sm.apply(record, ++index);
        return index;
    }
};

using kv = tapped<redis_kv_state_machine<std::uint64_t>>;

}  // namespace

BOOST_AUTO_TEST_CASE(a_store_without_a_tap_applies_as_before, *boost::unit_test::timeout(10)) {
    redis_kv_state_machine<std::uint64_t> sm;
    BOOST_CHECK(sm.apply_tap() == nullptr);
    (void)sm.apply(encode_redis_kv_command(redis_kv_set_command{"k", bytes_of("v"), 0}), 1);
    BOOST_CHECK(sm.lookup("k") != nullptr);
}

BOOST_AUTO_TEST_CASE(strings_arrive_as_absolute_sets_and_deletes, *boost::unit_test::timeout(10)) {
    kv t;
    const auto first =
        t.apply(encode_redis_kv_command(redis_kv_set_command{"k", bytes_of("v1"), 0}));
    t.apply(encode_redis_kv_command(redis_kv_set_command{"k", bytes_of("v2"), 9000}));
    // A delete of a key that is not there changes nothing: no effect.
    t.apply(encode_redis_kv_command(redis_kv_del_command{"missing"}));
    t.apply(encode_redis_kv_command(redis_kv_del_command{"k"}));

    const auto cmds = commands_of(stream_after(*t.feed, first - 1));
    BOOST_REQUIRE_EQUAL(cmds.size(), 3U);
    BOOST_CHECK((cmds[0] == argv{"SET", "k", "v1"}));
    BOOST_CHECK((cmds[1] == argv{"SET", "k", "v2", "PXAT", "9000"}));
    BOOST_CHECK((cmds[2] == argv{"DEL", "k"}));
    BOOST_CHECK_EQUAL(t.feed->applied(), t.index);
    BOOST_CHECK_EQUAL(t.feed->block_count(), 3U);
}

BOOST_AUTO_TEST_CASE(typed_writes_send_the_value_they_produced, *boost::unit_test::timeout(10)) {
    kv t;
    t.apply(gate());
    t.apply(exec_cmd(redis_command_id::set, {"s", "Hello", "PXAT", "10500"}));
    t.apply(exec_cmd(redis_command_id::append, {"s", " world", k_max_bytes}));
    t.apply(sadd("members", {"a", "b"}));
    const auto cmds = commands_of(stream_after(*t.feed, 0));
    BOOST_REQUIRE_EQUAL(cmds.size(), 3U);
    BOOST_CHECK((cmds[0] == argv{"SET", "s", "Hello", "PXAT", "10500"}));
    BOOST_CHECK((cmds[1] == argv{"SET", "s", "Hello world", "PXAT", "10500"}));
    // A set is sent whole: RESTORE with a DUMP payload the replica checks.
    BOOST_REQUIRE_EQUAL(cmds[2].size(), 5U);
    BOOST_CHECK_EQUAL(cmds[2][0], "RESTORE");
    BOOST_CHECK_EQUAL(cmds[2][1], "members");
    BOOST_CHECK_EQUAL(cmds[2][2], "0");
    BOOST_CHECK_EQUAL(cmds[2][4], "REPLACE");
    const auto value = rdb_restore_value(cmds[2][3]);
    BOOST_CHECK(value == redis_rdb_value_of(*t.sm.lookup("members"), {}));
}

BOOST_AUTO_TEST_CASE(hash_field_writes_send_the_fields, *boost::unit_test::timeout(10)) {
    kv t;
    t.apply(gate());
    const auto created = t.apply(hset("h", {"a", "1", "b", "2"}));
    const auto added = t.apply(hset("h", {"c", "3"}));
    t.apply(exec_cmd(redis_command_id::hdel, {"h", "a", "zz"}));
    t.apply(exec_cmd(redis_command_id::hincrby, {"h", k_max_bytes, k_max_count, "b", "5"}));
    t.apply(exec_cmd(redis_command_id::hdel, {"h", "b", "c"}));

    auto cmds = commands_of(stream_after(*t.feed, created - 1));
    BOOST_REQUIRE_EQUAL(cmds.size(), 5U);
    // A new hash has no fields to add to: it is restored whole.
    BOOST_CHECK_EQUAL(cmds[0][0], "RESTORE");
    BOOST_CHECK((cmds[1] == argv{"HSET", "h", "c", "3"}));
    // Fields named but not there before or after are left out of nothing:
    // HDEL of a missing field is harmless on the replica.
    BOOST_CHECK((cmds[2] == argv{"HDEL", "h", "a", "zz"}));
    BOOST_CHECK((cmds[3] == argv{"HSET", "h", "b", "7"}));
    // The last fields went, and the key with them.
    BOOST_CHECK((cmds[4] == argv{"DEL", "h"}));
    BOOST_CHECK(t.feed->read_after(added, SIZE_MAX)._blocks.front()._index == added + 1);
}

BOOST_AUTO_TEST_CASE(a_write_of_several_keys_is_one_multi_block, *boost::unit_test::timeout(10)) {
    kv t;
    t.apply(gate());
    t.apply(exec_cmd(redis_command_id::set, {"from", "v"}));
    const auto renamed = t.apply(exec_cmd(redis_command_id::rename, {"from", "to"}));
    const auto read = t.feed->read_after(renamed - 1, SIZE_MAX);
    BOOST_REQUIRE_EQUAL(read._blocks.size(), 1U);
    BOOST_CHECK_EQUAL(read._blocks[0]._effects.size(), 2U);
    const auto cmds = commands_of(stream_after(*t.feed, renamed - 1));
    BOOST_REQUIRE_EQUAL(cmds.size(), 4U);
    BOOST_CHECK((cmds[0] == argv{"MULTI"}));
    BOOST_CHECK((cmds[1] == argv{"DEL", "from"}));
    BOOST_CHECK((cmds[2] == argv{"SET", "to", "v"}));
    BOOST_CHECK((cmds[3] == argv{"EXEC"}));
}

BOOST_AUTO_TEST_CASE(sweeps_evictions_and_range_deletes_arrive_as_deletes,
                     *boost::unit_test::timeout(10)) {
    kv t;
    t.apply(gate());
    t.apply(exec_cmd(redis_command_id::set, {"a1", "x", "PXAT", "5000"}));
    t.apply(exec_cmd(redis_command_id::set, {"a2", "x"}));
    t.apply(exec_cmd(redis_command_id::set, {"b1", "x"}));
    t.apply(exec_cmd(redis_command_id::set, {"b2", "x"}));
    t.apply(exec_cmd(redis_command_id::set, {"c1", "x"}));
    const auto before = t.index;
    // The sweep names a deadline the key no longer has for "a2": kept.
    t.apply(encode_redis_kv_command(redis_kv_sweep_command{{{"a1", 5000}, {"a2", 77}}}));
    t.apply(encode_redis_kv_command(redis_kv_evict_command{{"c1"}}));
    // At most one key of [b, c) per entry, as the record caps it.
    t.apply(encode_redis_kv_command(redis_kv_range_delete_command{"b", "b", "c", 1}));
    t.apply(encode_redis_kv_command(redis_kv_range_delete_command{"b", "b", "c", 1}));

    const auto cmds = commands_of(stream_after(*t.feed, before));
    BOOST_REQUIRE_EQUAL(cmds.size(), 4U);
    BOOST_CHECK((cmds[0] == argv{"DEL", "a1"}));
    BOOST_CHECK((cmds[1] == argv{"DEL", "c1"}));
    BOOST_CHECK((cmds[2] == argv{"DEL", "b1"}));
    BOOST_CHECK((cmds[3] == argv{"DEL", "b2"}));
    BOOST_CHECK(t.sm.lookup("a2") != nullptr);
}

BOOST_AUTO_TEST_CASE(scripts_send_every_key_they_changed, *boost::unit_test::timeout(10)) {
    if constexpr (!k_redis_has_scripting) {
        return;
    } else {
        kv t;
        t.apply(gate());
        redis_kv_script_command c;
        c._key = "x";
        c._now_ms = 1000;
        c._seed = 42;
        c._instruction_budget = k_redis_script_instruction_budget;
        c._memory_cap = k_redis_script_memory_cap;
        c._max_value_bytes = 1U << 20U;
        c._max_collection_bytes = 1U << 20U;
        c._max_collection_elements = 1000;
        c._body = "redis.call('SET', KEYS[1], 'one'); redis.call('SET', KEYS[2], 'two')";
        c._keys = {"x", "y"};
        const auto at = t.apply(encode_redis_kv_command(c));
        const auto cmds = commands_of(stream_after(*t.feed, at - 1));
        BOOST_REQUIRE_EQUAL(cmds.size(), 4U);
        BOOST_CHECK((cmds[1] == argv{"SET", "x", "one"}));
        BOOST_CHECK((cmds[2] == argv{"SET", "y", "two"}));
    }
}

BOOST_AUTO_TEST_CASE(the_backlog_bound_drops_the_oldest_blocks, *boost::unit_test::timeout(10)) {
    kv t;
    t.install(600);
    for (int i = 0; i < 20; ++i) {
        t.apply(encode_redis_kv_command(
            redis_kv_set_command{"k" + std::to_string(i), bytes_of(std::string(40, 'v')), 0}));
    }
    BOOST_CHECK_LE(t.feed->bytes(), 600U);
    BOOST_CHECK_GT(t.feed->base(), 0U);
    // A reader behind the backlog has lost effects; one inside it has not.
    BOOST_CHECK(t.feed->read_after(0, SIZE_MAX)._lost);
    const auto inside = t.feed->read_after(t.feed->base(), SIZE_MAX);
    BOOST_CHECK(!inside._lost);
    BOOST_CHECK_EQUAL(inside._blocks.back()._index, t.index);
    // A paged read stops at whole blocks and says how far it got.
    const auto page = t.feed->read_after(t.feed->base(), 1);
    BOOST_REQUIRE_EQUAL(page._blocks.size(), 1U);
    BOOST_CHECK_EQUAL(page._applied, page._blocks[0]._index);
}

BOOST_AUTO_TEST_CASE(a_snapshot_install_resets_the_feed, *boost::unit_test::timeout(10)) {
    kv t;
    t.apply(encode_redis_kv_command(redis_kv_set_command{"k", bytes_of("v"), 0}));
    const auto seen = t.index;
    redis_kv_state_machine<std::uint64_t> other;
    (void)other.apply(encode_redis_kv_command(redis_kv_set_command{"o", bytes_of("w"), 0}), 40);
    t.sm.restore_from_snapshot(other.get_state(), 40);
    t.index = 40;
    BOOST_CHECK_EQUAL(t.feed->resets(), 1U);
    BOOST_CHECK(t.feed->read_after(seen, SIZE_MAX)._lost);
    t.apply(encode_redis_kv_command(redis_kv_del_command{"o"}));
    const auto cmds = commands_of(stream_after(*t.feed, 40));
    BOOST_REQUIRE_EQUAL(cmds.size(), 1U);
    BOOST_CHECK((cmds[0] == argv{"DEL", "o"}));
}

BOOST_AUTO_TEST_CASE(a_failed_apply_records_nothing, *boost::unit_test::timeout(10)) {
    kv t;
    std::vector<std::byte> garbage{std::byte{0x01}, std::byte{0x01}};
    BOOST_CHECK_THROW((void)t.sm.apply(garbage, 1), std::exception);
    t.index = 1;
    t.apply(encode_redis_kv_command(redis_kv_set_command{"k", bytes_of("v"), 0}));
    // A record the tap could not read either resets the feed at its index:
    // a consumer from before it starts again.
    BOOST_CHECK(t.feed->read_after(0, SIZE_MAX)._lost);
    const auto cmds = commands_of(stream_after(*t.feed, 1));
    BOOST_REQUIRE_EQUAL(cmds.size(), 1U);
}

BOOST_AUTO_TEST_CASE(the_signal_wakes_a_waiting_consumer, *boost::unit_test::timeout(10)) {
    auto signal = std::make_shared<redis_feed_signal>();
    redis_change_feed feed(1U << 20U, 0, signal);
    const auto seen = signal->generation();
    feed.append(1, {}, 0);
    BOOST_CHECK_NE(signal->wait(seen, std::chrono::milliseconds{1000}), seen);
}

BOOST_AUTO_TEST_CASE(the_multi_version_store_feeds_the_same_effects,
                     *boost::unit_test::timeout(10)) {
    tapped<redis_kv_mvcc_state_machine<std::uint64_t>> t;
    t.apply(gate());
    t.apply(hset("h", {"a", "1"}));
    t.apply(hset("h", {"b", "2"}));
    t.apply(exec_cmd(redis_command_id::del, {"h"}));
    // A transaction's commit applies through apply_at with its index.
    (void)t.sm.apply_at(exec_cmd(redis_command_id::set, {"x", "1"}), 50, ++t.index);
    const auto cmds = commands_of(stream_after(*t.feed, 1));
    BOOST_REQUIRE_EQUAL(cmds.size(), 4U);
    BOOST_CHECK_EQUAL(cmds[0][0], "RESTORE");
    BOOST_CHECK((cmds[1] == argv{"HSET", "h", "b", "2"}));
    BOOST_CHECK((cmds[2] == argv{"DEL", "h"}));
    BOOST_CHECK((cmds[3] == argv{"SET", "x", "1"}));
}

BOOST_AUTO_TEST_CASE(the_engine_store_feeds_the_same_effects, *boost::unit_test::timeout(10)) {
    memory_kv_engine engine;
    tapped<persistent_kv_state_machine<memory_kv_engine>> t("feed/");
    t.sm.open(engine, key_range{"", std::nullopt});
    t.install();
    t.apply(gate());
    t.apply(hset("h", {"a", "1"}));
    t.apply(hset("h", {"b", "2"}));
    t.apply(encode_redis_kv_command(redis_kv_set_command{"s", bytes_of("v"), 7000}));
    // Two writes staged for one index, as a transaction's commit does.
    write_batch batch;
    (void)t.sm.stage(encode_redis_kv_command(redis_kv_del_command{"s"}), batch);
    (void)t.sm.stage(exec_cmd(redis_command_id::hdel, {"h", "a"}), batch);
    t.sm.commit_staged(batch, ++t.index);
    const auto cmds = commands_of(stream_after(*t.feed, 1));
    BOOST_REQUIRE_EQUAL(cmds.size(), 7U);
    BOOST_CHECK_EQUAL(cmds[0][0], "RESTORE");
    // The engine store decodes a fresh entry per lookup, so an unchanged
    // value is not told apart by identity; the field delta still applies.
    BOOST_CHECK((cmds[1] == argv{"HSET", "h", "b", "2"}));
    BOOST_CHECK((cmds[2] == argv{"SET", "s", "v", "PXAT", "7000"}));
    BOOST_CHECK((cmds[3] == argv{"MULTI"}));
    BOOST_CHECK((cmds[4] == argv{"DEL", "s"}));
    BOOST_CHECK((cmds[5] == argv{"HDEL", "h", "a"}));
    BOOST_CHECK((cmds[6] == argv{"EXEC"}));
}
