// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

/// @file redis_format_gate_unit_test.cpp
/// @brief The format gate in the stores (.kiro/specs/redis-general-data-types/
///        task 2, Requirement 14.3-14.5).
///
/// - a gate raises a memory-store group's level, one way, and survives a
///   snapshot and a split;
/// - a typed record before the gate changes nothing and says so;
/// - a record or gate above this binary's level, or a snapshot from a newer
///   level, throws `redis_format_too_new` (the Raft core then halts the
///   group's apply) instead of being skipped;
/// - the engine and multi-version stores, which read no format-0x03 record
///   yet, refuse every one rather than skipping it.

#define BOOST_TEST_MODULE redis_format_gate_unit_test
#include <boost/test/unit_test.hpp>

#include <kythira/redis/persistent_kv_state_machine.hpp>
#include <kythira/redis/redis_format_level.hpp>
#include <kythira/redis/redis_kv_mvcc_state_machine.hpp>
#include <kythira/redis/redis_kv_state_machine.hpp>
#include <raft/memory_kv_engine.hpp>

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace {

using namespace kythira;
using mem_sm = redis_kv_state_machine<std::uint64_t>;

auto gate(std::uint16_t level, std::string key = "a") -> std::vector<std::byte> {
    return encode_redis_kv_command(redis_kv_format_gate_command{std::move(key), level});
}

auto exec_record() -> std::vector<std::byte> {
    return encode_redis_kv_command(redis_kv_exec_command{
        "k", static_cast<std::uint16_t>(redis_command_id::set), 1000, 0, {"k", "v"}, {}});
}

auto set_record(const std::string& key) -> std::vector<std::byte> {
    return encode_redis_kv_command(redis_kv_set_command{key, {std::byte{'v'}}, 0});
}

auto status_of(const std::vector<std::byte>& result) -> redis_v3_apply_status {
    BOOST_REQUIRE_EQUAL(result.size(), 1U);
    return static_cast<redis_v3_apply_status>(result[0]);
}

}  // namespace

BOOST_AUTO_TEST_CASE(record_levels_follow_the_version_byte) {
    BOOST_CHECK_EQUAL(redis_record_level({}), 0U);
    BOOST_CHECK_EQUAL(redis_record_level(set_record("k")), k_redis_base_format_level);
    BOOST_CHECK_EQUAL(redis_record_level(gate(3)), 3U);
    const std::vector<std::byte> script{std::byte{0x05}, std::byte{0x0C}};
    BOOST_CHECK_EQUAL(redis_record_level(script), 5U);
    // A build without Lua stops at level 4, so the script record is too new.
    if (k_redis_has_scripting) {
        BOOST_CHECK_NO_THROW(require_redis_record_level(script));
    } else {
        BOOST_CHECK_THROW(require_redis_record_level(script), redis_format_too_new);
    }
    // The stream fence (level 6) stops at level 4 with the scripts.
    const std::vector<std::byte> fence{std::byte{0x06}, std::byte{0x08}};
    BOOST_CHECK_EQUAL(redis_record_level(fence), 6U);
    if (k_redis_has_scripting) {
        BOOST_CHECK_NO_THROW(require_redis_record_level(fence));
    } else {
        BOOST_CHECK_THROW(require_redis_record_level(fence), redis_format_too_new);
    }
    const std::vector<std::byte> future{std::byte{0x07}, std::byte{0x08}};
    BOOST_CHECK_EQUAL(redis_record_level(future), 7U);
    BOOST_CHECK_NO_THROW(require_redis_record_level(gate(3)));
    BOOST_CHECK_THROW(require_redis_record_level(future), redis_format_too_new);
    try {
        require_redis_record_level(future);
    } catch (const redis_format_too_new& e) {
        BOOST_CHECK_EQUAL(e.needed(), 7U);
        BOOST_CHECK(std::string(e.what()).find("needs Redis format level 7") != std::string::npos);
    }
}

BOOST_AUTO_TEST_CASE(a_gate_raises_the_level_one_way, *boost::unit_test::timeout(10)) {
    mem_sm sm;
    BOOST_CHECK_EQUAL(sm.format_level(), 0U);
    BOOST_CHECK(status_of(sm.apply(exec_record(), 1)) ==
                redis_v3_apply_status::refused_before_gate);
    // A gate below the first gated level asks for nothing.
    BOOST_CHECK(status_of(sm.apply(gate(2), 2)) == redis_v3_apply_status::unchanged);
    BOOST_CHECK_EQUAL(sm.format_level(), 0U);
    BOOST_CHECK(status_of(sm.apply(gate(3), 3)) == redis_v3_apply_status::changed);
    BOOST_CHECK_EQUAL(sm.format_level(), 3U);
    BOOST_CHECK(status_of(sm.apply(gate(3), 4)) == redis_v3_apply_status::unchanged);
    BOOST_CHECK_EQUAL(sm.last_applied_index(), 4U);
    // After the gate a typed record is the store's to apply (task 3 on):
    // the result is the command's reply, not a status.
    BOOST_CHECK(decode_redis_reply(sm.apply(exec_record(), 5)) == redis_reply::simple("OK"));
    // The old records still apply after it.
    (void)sm.apply(set_record("k"), 6);
    BOOST_CHECK(sm.lookup("k") != nullptr);
}

BOOST_AUTO_TEST_CASE(the_level_survives_a_snapshot_and_a_split, *boost::unit_test::timeout(10)) {
    mem_sm sm;
    (void)sm.apply(set_record("a"), 1);
    (void)sm.apply(set_record("q"), 2);
    (void)sm.apply(gate(3), 3);

    mem_sm restored;
    restored.restore_from_snapshot(sm.get_state(), 3);
    BOOST_CHECK_EQUAL(restored.format_level(), 3U);

    // The child a split makes inherits the gate.
    const auto parts = sm.split_state({"m"});
    BOOST_REQUIRE_EQUAL(parts.size(), 2U);
    for (const auto& part : parts) {
        mem_sm child;
        child.restore_from_snapshot(part, 3);
        BOOST_CHECK_EQUAL(child.format_level(), 3U);
        BOOST_CHECK(decode_redis_reply(child.apply(exec_record(), 4)) == redis_reply::simple("OK"));
    }
}

BOOST_AUTO_TEST_CASE(newer_records_and_snapshots_stop_the_group, *boost::unit_test::timeout(10)) {
    mem_sm sm;
    // A gate naming a level this binary does not have.
    BOOST_CHECK_THROW((void)sm.apply(gate(k_redis_format_level + 1), 1), redis_format_too_new);
    BOOST_CHECK_EQUAL(sm.format_level(), 0U);
    // A record whose version byte is from a newer format.
    auto future = exec_record();
    future[0] = std::byte{k_redis_format_level + 1};
    BOOST_CHECK_THROW((void)sm.apply(future, 2), redis_format_too_new);
    // A snapshot written at a newer level.
    (void)sm.apply(gate(3), 3);
    auto blob = sm.get_state();
    // marker (4 bytes), then u16 BE level
    blob[4] = std::byte{0};
    blob[5] = std::byte{k_redis_format_level + 1};
    mem_sm other;
    BOOST_CHECK_THROW(other.restore_from_snapshot(blob, 3), redis_format_too_new);
}

// The multi-version store reads format 0x03 since task 11: a typed record
// before its gate is refused, the gate applies, and a newer record halts.
BOOST_AUTO_TEST_CASE(the_mvcc_store_passes_the_gate_and_refuses_newer_records,
                     *boost::unit_test::timeout(10)) {
    auto future = exec_record();
    future[0] = std::byte{k_redis_format_level + 1};

    redis_kv_mvcc_state_machine<std::uint64_t> mvcc;
    BOOST_CHECK(status_of(mvcc.apply(exec_record(), 1)) ==
                redis_v3_apply_status::refused_before_gate);
    BOOST_CHECK(status_of(mvcc.apply(gate(3), 2)) == redis_v3_apply_status::changed);
    BOOST_CHECK_EQUAL(mvcc.format_level(), 3U);
    BOOST_CHECK(decode_redis_reply(mvcc.apply(exec_record(), 3)) == redis_reply::simple("OK"));
    BOOST_CHECK(mvcc.lookup("k") != nullptr);
    BOOST_CHECK_THROW((void)mvcc.apply(future, 4), redis_format_too_new);
}

// The engine store reads format 0x03 since task 10: the gate applies, and a
// newer record still halts.
BOOST_AUTO_TEST_CASE(the_engine_store_passes_the_gate_and_refuses_newer_records,
                     *boost::unit_test::timeout(10)) {
    auto future = exec_record();
    future[0] = std::byte{k_redis_format_level + 1};
    memory_kv_engine engine;
    persistent_kv_state_machine<memory_kv_engine> engine_sm("ns/");
    engine_sm.open(engine, key_range{.start = "", .end = std::nullopt});
    BOOST_CHECK(engine_sm.apply(gate(3), 1) ==
                redis_v3_apply_result(redis_v3_apply_status::changed));
    BOOST_CHECK_EQUAL(engine_sm.format_level(), 3U);
    BOOST_CHECK_THROW((void)engine_sm.apply(future, 2), redis_format_too_new);
    BOOST_CHECK_EQUAL(engine_sm.applied_index(), 1U);
}

namespace {

auto maxmemory_record(std::uint64_t budget) -> std::vector<std::byte> {
    return encode_redis_kv_command(
        redis_kv_exec_command{"",
                              static_cast<std::uint16_t>(redis_command_id::kythira_maxmemory),
                              1000,
                              0,
                              {std::to_string(budget)},
                              {}});
}

auto del_record(const std::string& key) -> std::vector<std::byte> {
    return encode_redis_kv_command(redis_kv_del_command{key});
}

auto exec_set(const std::string& key) -> std::vector<std::byte> {
    return encode_redis_kv_command(redis_kv_exec_command{
        key, static_cast<std::uint16_t>(redis_command_id::set), 1000, 0, {key, "v"}, {}});
}

/// The noeviction budget (task 47) in one store: refused before level 14,
/// then held against growing records only. `apply(record)` applies at the
/// next index.
template<typename Store, typename Apply>
auto check_noeviction_budget(Store& sm, Apply apply) -> void {
    BOOST_CHECK(status_of(apply(gate(3))) == redis_v3_apply_status::changed);
    BOOST_CHECK(status_of(apply(maxmemory_record(1))) ==
                redis_v3_apply_status::refused_before_gate);
    BOOST_CHECK(status_of(apply(gate(k_redis_memory_level))) == redis_v3_apply_status::changed);
    BOOST_CHECK(status_of(apply(maxmemory_record(1))) == redis_v3_apply_status::changed);
    BOOST_CHECK(status_of(apply(maxmemory_record(1))) == redis_v3_apply_status::unchanged);
    BOOST_CHECK_EQUAL(sm.oom_budget(), 1U);
    // Under the budget a write lands; past it, growing records change
    // nothing, and say so.
    BOOST_CHECK(apply(set_record("a")) == std::vector<std::byte>{std::byte{1}});
    BOOST_CHECK(sm.oom_used_bytes() > 1U);
    BOOST_CHECK(apply(set_record("b")) == std::vector<std::byte>{k_redis_oom_result});
    BOOST_CHECK(!sm.lookup("b"));
    BOOST_CHECK(decode_redis_reply(apply(exec_set("c"))) ==
                redis_reply::error(std::string(k_redis_oom_error)));
    BOOST_CHECK(!sm.lookup("c"));
    // A delete frees memory, so it is never refused.
    BOOST_CHECK(apply(del_record("a")) == std::vector<std::byte>{std::byte{1}});
    BOOST_CHECK(!sm.lookup("a"));
    BOOST_CHECK(apply(set_record("a")) == std::vector<std::byte>{std::byte{1}});
    // Budget 0 is none.
    BOOST_CHECK(status_of(apply(maxmemory_record(0))) == redis_v3_apply_status::changed);
    BOOST_CHECK(apply(set_record("b")) == std::vector<std::byte>{std::byte{1}});
    BOOST_CHECK(status_of(apply(maxmemory_record(2))) == redis_v3_apply_status::changed);
}

}  // namespace

BOOST_AUTO_TEST_CASE(a_noeviction_budget_refuses_growing_writes_in_the_memory_store,
                     *boost::unit_test::timeout(10)) {
    if constexpr (k_redis_format_level < k_redis_memory_level) {
        return;
    }
    mem_sm sm;
    std::uint64_t index = 0;
    check_noeviction_budget(sm, [&](const auto& r) { return sm.apply(r, ++index); });
    // The budget is group state: a snapshot and each split child keep it.
    mem_sm restored;
    restored.restore_from_snapshot(sm.get_state(), index);
    BOOST_CHECK_EQUAL(restored.oom_budget(), 2U);
    BOOST_CHECK(restored.apply(set_record("c"), index + 1) ==
                std::vector<std::byte>{k_redis_oom_result});
    for (const auto& part : sm.split_state({"aa"})) {
        mem_sm child;
        child.restore_from_snapshot(part, index);
        BOOST_CHECK_EQUAL(child.oom_budget(), 2U);
    }
}

BOOST_AUTO_TEST_CASE(a_noeviction_budget_refuses_growing_writes_in_the_mvcc_store,
                     *boost::unit_test::timeout(10)) {
    if constexpr (k_redis_format_level < k_redis_memory_level) {
        return;
    }
    redis_kv_mvcc_state_machine<std::uint64_t> sm;
    std::uint64_t index = 0;
    check_noeviction_budget(sm, [&](const auto& r) { return sm.apply(r, ++index); });
    redis_kv_mvcc_state_machine<std::uint64_t> restored;
    restored.restore_from_snapshot(sm.get_state(), index);
    BOOST_CHECK_EQUAL(restored.oom_budget(), 2U);
    BOOST_CHECK(restored.apply(set_record("c"), index + 1) ==
                std::vector<std::byte>{k_redis_oom_result});
}

BOOST_AUTO_TEST_CASE(a_noeviction_budget_refuses_growing_writes_in_the_engine_store,
                     *boost::unit_test::timeout(10)) {
    if constexpr (k_redis_format_level < k_redis_memory_level) {
        return;
    }
    memory_kv_engine engine;
    const key_range everything{.start = "", .end = std::nullopt};
    std::uint64_t index = 0;
    {
        persistent_kv_state_machine<memory_kv_engine> sm("ns/");
        sm.open(engine, everything);
        check_noeviction_budget(sm, [&](const auto& r) { return sm.apply(r, ++index); });
    }
    // A restart reads the budget back from the meta record.
    persistent_kv_state_machine<memory_kv_engine> reopened("ns/");
    reopened.open(engine, everything);
    BOOST_CHECK_EQUAL(reopened.oom_budget(), 2U);
    BOOST_CHECK(reopened.apply(set_record("c"), index + 1) ==
                std::vector<std::byte>{k_redis_oom_result});
}
