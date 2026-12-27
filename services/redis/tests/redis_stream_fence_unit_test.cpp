// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

/// Stream fences (redis_stream_fence.hpp): the record codec, a group's
/// positions, and each store applying a fenced command once, through
/// snapshots, splits and merges. A build without Lua stops at level 4 and
/// never applies a fence, so the store cases are skipped there.

#define BOOST_TEST_MODULE redis_stream_fence_unit_test
#include <boost/test/unit_test.hpp>

#include <kythira/redis/persistent_kv_state_machine.hpp>
#include <kythira/redis/redis_command_ids.hpp>
#include <kythira/redis/redis_format_level.hpp>
#include <kythira/redis/redis_kv_mvcc_state_machine.hpp>
#include <kythira/redis/redis_kv_state_machine.hpp>
#include <kythira/redis/redis_reply.hpp>
#include <kythira/redis/redis_stream_fence.hpp>
#include <raft/memory_kv_engine.hpp>

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace {

using namespace kythira;

auto gate(std::uint16_t level) -> std::vector<std::byte> {
    return encode_redis_kv_command(redis_kv_format_gate_command{"", level});
}

/// `RPUSH key value` as a format-0x03 exec record.
auto rpush(const std::string& key, const std::string& value) -> std::vector<std::byte> {
    redis_kv_exec_command c;
    c._key = key;
    c._command_id = static_cast<std::uint16_t>(redis_command_id::rpush);
    c._now_ms = 1000;
    c._args = {key, "1000000", "100000", value};
    return encode_redis_kv_command(c);
}

auto fenced(std::uint64_t position, const std::vector<std::byte>& inner,
            const std::string& stream = "job-1:abc") -> std::vector<std::byte> {
    return encode_redis_fenced(redis_stream_fence{stream, position}, inner);
}

auto reply_of(const std::vector<std::byte>& result) -> redis_reply {
    return decode_redis_reply(result);
}

const auto k_ok = redis_reply::simple("OK");

auto length(std::int64_t n) -> redis_reply {
    return redis_reply::integer(n);
}

}  // namespace

BOOST_AUTO_TEST_CASE(a_fenced_record_round_trips, *boost::unit_test::timeout(30)) {
    const auto inner = rpush("l", "a");
    const auto f = fenced(42, inner);
    BOOST_CHECK(is_redis_fenced_record(f));
    BOOST_CHECK(!is_redis_fenced_record(inner));
    BOOST_CHECK_EQUAL(redis_record_level(f), k_redis_fence_level);
    const auto d = decode_redis_fenced(f);
    BOOST_CHECK_EQUAL(d._fence._stream, "job-1:abc");
    BOOST_CHECK_EQUAL(d._fence._position, 42U);
    BOOST_CHECK(std::vector<std::byte>(d._inner.begin(), d._inner.end()) == inner);
    BOOST_CHECK(redis_unfenced(f).size() == inner.size());
    BOOST_CHECK(redis_unfenced(inner).data() == inner.data());
    // The key and opcode helpers see the record inside.
    BOOST_CHECK_EQUAL(redis_kv_command_key(f), "l");
    BOOST_CHECK(peek_redis_kv_opcode(f) == redis_kv_opcode::exec);
}

BOOST_AUTO_TEST_CASE(a_malformed_fence_is_refused, *boost::unit_test::timeout(30)) {
    const auto inner = rpush("l", "a");
    BOOST_CHECK_THROW((void)encode_redis_fenced({"", 1}, inner), redis_kv_codec_error);
    BOOST_CHECK_THROW((void)encode_redis_fenced({std::string(1025, 'x'), 1}, inner),
                      redis_kv_codec_error);
    BOOST_CHECK_THROW((void)encode_redis_fenced({"s", 1}, {}), redis_kv_codec_error);
    BOOST_CHECK_THROW((void)encode_redis_fenced({"s", 1}, fenced(1, inner)), redis_kv_codec_error);
    const auto f = fenced(7, inner);
    // Every truncation short of a whole inner record fails to decode.
    for (std::size_t n = 0; n < f.size() - inner.size() + 1; ++n) {
        const std::vector<std::byte> cut(f.begin(), f.begin() + static_cast<std::ptrdiff_t>(n));
        BOOST_CHECK_THROW((void)decode_redis_fenced(cut), redis_kv_codec_error);
    }
    // A fence inside a fence, written by hand.
    auto nested = f;
    nested.resize(f.size() - inner.size());
    const auto again = fenced(8, inner);
    nested.insert(nested.end(), again.begin(), again.end());
    BOOST_CHECK_THROW((void)decode_redis_fenced(nested), redis_kv_codec_error);
}

BOOST_AUTO_TEST_CASE(positions_admit_each_command_once, *boost::unit_test::timeout(30)) {
    redis_stream_fences f;
    BOOST_CHECK(f.admit({"a", 10}));
    BOOST_CHECK(!f.admit({"a", 10}));
    BOOST_CHECK(!f.admit({"a", 9}));
    BOOST_CHECK(f.admit({"a", 11}));
    BOOST_CHECK(f.admit({"b", 1}));
    BOOST_CHECK_EQUAL(f.position("a").value_or(0), 11U);
    BOOST_CHECK(!f.position("c").has_value());

    std::vector<std::byte> bytes;
    f.encode(bytes);
    redis_kv_detail::reader in(bytes);
    const auto back = redis_stream_fences::decode(in);
    BOOST_CHECK(back == f);
    BOOST_CHECK_EQUAL(in.remaining(), 0U);

    redis_stream_fences other;
    (void)other.admit({"a", 5});
    (void)other.admit({"b", 9});
    (void)other.admit({"c", 3});
    f.merge(other);
    BOOST_CHECK_EQUAL(f.position("a").value_or(0), 11U);
    BOOST_CHECK_EQUAL(f.position("b").value_or(0), 9U);
    BOOST_CHECK_EQUAL(f.position("c").value_or(0), 3U);
    BOOST_CHECK(!f.admit({"b", 9}));
}

BOOST_AUTO_TEST_CASE(a_full_table_drops_the_stream_admitted_longest_ago,
                     *boost::unit_test::timeout(30)) {
    redis_stream_fences f;
    for (std::size_t i = 0; i < k_redis_stream_fence_capacity; ++i) {
        BOOST_CHECK(f.admit({"s" + std::to_string(i), 1}));
    }
    BOOST_CHECK(f.admit({"s0", 2}));  // s0 is now the newest
    BOOST_CHECK(f.admit({"new", 1}));
    BOOST_CHECK_EQUAL(f.size(), k_redis_stream_fence_capacity);
    BOOST_CHECK(f.position("s0").has_value());
    BOOST_CHECK(!f.position("s1").has_value());
}

BOOST_AUTO_TEST_CASE(a_bad_table_is_refused, *boost::unit_test::timeout(30)) {
    redis_stream_fences f;
    (void)f.admit({"a", 1});
    std::vector<std::byte> bytes;
    f.encode(bytes);
    for (std::size_t n = 0; n < bytes.size(); ++n) {
        redis_kv_detail::reader in(std::span<const std::byte>(bytes).first(n));
        BOOST_CHECK_THROW((void)redis_stream_fences::decode(in), redis_kv_codec_error);
    }
    // A name twice.
    std::vector<std::byte> twice;
    redis_kv_detail::put_u64(twice, 2);
    redis_kv_detail::put_u32(twice, 2);
    for (int i = 0; i < 2; ++i) {
        redis_kv_detail::put_lp_string(twice, "a");
        redis_kv_detail::put_u64(twice, 1);
        redis_kv_detail::put_u64(twice, 1);
    }
    redis_kv_detail::reader in(twice);
    BOOST_CHECK_THROW((void)redis_stream_fences::decode(in), redis_kv_codec_error);
}

// ── the stores ───────────────────────────────────────────────────────────────

BOOST_AUTO_TEST_CASE(the_memory_store_applies_a_fenced_command_once,
                     *boost::unit_test::timeout(30)) {
    if constexpr (k_redis_format_level < k_redis_fence_level) {
        return;
    }
    redis_kv_state_machine<std::uint64_t> sm;
    std::uint64_t i = 0;
    (void)sm.apply(gate(k_redis_fence_level), ++i);
    BOOST_CHECK(reply_of(sm.apply(fenced(1, rpush("l", "a")), ++i)) == length(1));
    // A retry's copy, and a late copy of the same command.
    BOOST_CHECK(reply_of(sm.apply(fenced(1, rpush("l", "a")), ++i)) == k_ok);
    BOOST_CHECK(reply_of(sm.apply(fenced(1, rpush("l", "a")), ++i)) == k_ok);
    BOOST_CHECK(reply_of(sm.apply(fenced(2, rpush("l", "b")), ++i)) == length(2));
    // Another stream has positions of its own; unfenced records apply.
    BOOST_CHECK(reply_of(sm.apply(fenced(1, rpush("l", "c"), "job-2:x"), ++i)) == length(3));
    BOOST_CHECK(reply_of(sm.apply(rpush("l", "d"), ++i)) == length(4));

    // A snapshot carries the positions.
    redis_kv_state_machine<std::uint64_t> copy;
    copy.restore_from_snapshot(sm.get_state(), i);
    BOOST_CHECK(reply_of(copy.apply(fenced(2, rpush("l", "b")), ++i)) == k_ok);
    BOOST_CHECK(reply_of(copy.apply(fenced(3, rpush("l", "e")), ++i)) == length(5));

    // Every child of a split keeps them, and a merge takes the higher.
    const auto parts = sm.split_state({"m"});
    BOOST_REQUIRE_EQUAL(parts.size(), 2U);
    redis_kv_state_machine<std::uint64_t> low;
    redis_kv_state_machine<std::uint64_t> high;
    low.restore_from_snapshot(parts[0], i);
    high.restore_from_snapshot(parts[1], i);
    BOOST_CHECK(reply_of(low.apply(fenced(2, rpush("l", "b")), ++i)) == k_ok);
    BOOST_CHECK(reply_of(high.apply(fenced(2, rpush("x", "b")), ++i)) == k_ok);
    BOOST_CHECK(reply_of(high.apply(fenced(9, rpush("x", "b")), ++i)) == length(1));
    low.absorb(high.get_state(), {});
    BOOST_CHECK(reply_of(low.apply(fenced(9, rpush("l", "z")), ++i)) == k_ok);
}

BOOST_AUTO_TEST_CASE(a_fence_before_its_gate_applies_unfenced, *boost::unit_test::timeout(30)) {
    if constexpr (k_redis_format_level < k_redis_fence_level) {
        return;
    }
    redis_kv_state_machine<std::uint64_t> sm;
    (void)sm.apply(gate(k_redis_typed_values_level), 1);
    BOOST_CHECK(reply_of(sm.apply(fenced(1, rpush("l", "a")), 2)) == length(1));
    BOOST_CHECK(reply_of(sm.apply(fenced(1, rpush("l", "a")), 3)) == length(2));
}

BOOST_AUTO_TEST_CASE(an_older_snapshot_still_loads, *boost::unit_test::timeout(30)) {
    if constexpr (k_redis_format_level < k_redis_fence_level) {
        return;
    }
    // A level-5 snapshot has no fence section.
    redis_kv_state_machine<std::uint64_t> old;
    (void)old.apply(gate(k_redis_scripts_level), 1);
    (void)old.apply(rpush("l", "a"), 2);
    redis_kv_state_machine<std::uint64_t> sm;
    sm.restore_from_snapshot(old.get_state(), 2);
    BOOST_CHECK_EQUAL(sm.format_level(), k_redis_scripts_level);
    (void)sm.apply(gate(k_redis_fence_level), 3);
    BOOST_CHECK(reply_of(sm.apply(fenced(1, rpush("l", "b")), 4)) == length(2));
    BOOST_CHECK(reply_of(sm.apply(fenced(1, rpush("l", "b")), 5)) == k_ok);

    redis_kv_mvcc_state_machine<std::uint64_t> mold;
    (void)mold.apply(gate(k_redis_scripts_level), 1);
    (void)mold.apply(rpush("l", "a"), 2);
    redis_kv_mvcc_state_machine<std::uint64_t> m;
    m.restore_from_snapshot(mold.get_state(), 2);
    BOOST_CHECK_EQUAL(m.format_level(), k_redis_scripts_level);
}

BOOST_AUTO_TEST_CASE(the_mvcc_store_applies_a_fenced_command_once, *boost::unit_test::timeout(30)) {
    if constexpr (k_redis_format_level < k_redis_fence_level) {
        return;
    }
    redis_kv_mvcc_state_machine<std::uint64_t> sm;
    std::uint64_t i = 0;
    (void)sm.apply(gate(k_redis_fence_level), ++i);
    BOOST_CHECK(reply_of(sm.apply(fenced(1, rpush("l", "a")), ++i)) == length(1));
    BOOST_CHECK(reply_of(sm.apply_at(fenced(1, rpush("l", "a")), 50, ++i)) == k_ok);
    BOOST_CHECK(reply_of(sm.apply(fenced(2, rpush("l", "b")), ++i)) == length(2));

    redis_kv_mvcc_state_machine<std::uint64_t> copy;
    copy.restore_from_snapshot(sm.get_state(), i);
    BOOST_CHECK(reply_of(copy.apply(fenced(2, rpush("l", "b")), ++i)) == k_ok);

    const auto parts = sm.split_state({"m"});
    BOOST_REQUIRE_EQUAL(parts.size(), 2U);
    redis_kv_mvcc_state_machine<std::uint64_t> high;
    high.restore_from_snapshot(parts[1], i);
    BOOST_CHECK(reply_of(high.apply(fenced(2, rpush("x", "b")), ++i)) == k_ok);
    BOOST_CHECK(reply_of(high.apply(fenced(7, rpush("x", "b")), ++i)) == length(1));
    copy.absorb(high.get_state(), {});
    BOOST_CHECK(reply_of(copy.apply(fenced(7, rpush("l", "z")), ++i)) == k_ok);
}

BOOST_AUTO_TEST_CASE(the_engine_store_applies_a_fenced_command_once,
                     *boost::unit_test::timeout(30)) {
    if constexpr (k_redis_format_level < k_redis_fence_level) {
        return;
    }
    memory_kv_engine engine;
    std::uint64_t i = 0;
    {
        persistent_kv_state_machine<memory_kv_engine> sm("ns/");
        sm.open(engine, key_range{.start = "", .end = std::nullopt});
        (void)sm.apply(gate(k_redis_fence_level), ++i);
        BOOST_CHECK(reply_of(sm.apply(fenced(1, rpush("l", "a")), ++i)) == length(1));
        BOOST_CHECK(reply_of(sm.apply(fenced(1, rpush("l", "a")), ++i)) == k_ok);
        BOOST_CHECK(reply_of(sm.apply(fenced(2, rpush("x", "a")), ++i)) == length(1));
    }
    // The positions are in the meta record: a reopened store keeps them.
    persistent_kv_state_machine<memory_kv_engine> sm("ns/");
    sm.open(engine, key_range{.start = "", .end = std::nullopt});
    BOOST_CHECK(reply_of(sm.apply(fenced(2, rpush("l", "b")), ++i)) == k_ok);
    BOOST_CHECK(reply_of(sm.apply(fenced(3, rpush("l", "b")), ++i)) == length(2));

    // A split gives both children every position; a merge keeps the higher.
    const auto children = sm.split_at({"m"});
    BOOST_REQUIRE_EQUAL(children.size(), 1U);
    persistent_kv_state_machine<memory_kv_engine> high("ns/");
    high.open(engine, children[0]);
    BOOST_CHECK(reply_of(high.apply(fenced(3, rpush("x", "b")), ++i)) == k_ok);
    BOOST_CHECK(reply_of(high.apply(fenced(8, rpush("x", "b")), ++i)) == length(2));
    BOOST_CHECK(reply_of(sm.apply(fenced(3, rpush("l", "c")), ++i)) == k_ok);
    sm.adopt(children[0]);
    BOOST_CHECK(reply_of(sm.apply(fenced(8, rpush("l", "c")), ++i)) == k_ok);
    BOOST_CHECK(reply_of(sm.apply(fenced(9, rpush("l", "c")), ++i)) == length(3));
}

BOOST_AUTO_TEST_CASE(a_level_5_meta_record_still_opens, *boost::unit_test::timeout(30)) {
    if constexpr (k_redis_format_level < k_redis_fence_level) {
        return;
    }
    memory_kv_engine engine;
    {
        persistent_kv_state_machine<memory_kv_engine> sm("ns/");
        sm.open(engine, key_range{.start = "", .end = std::nullopt});
        (void)sm.apply(gate(k_redis_scripts_level), 1);
        (void)sm.apply(rpush("l", "a"), 2);
    }
    persistent_kv_state_machine<memory_kv_engine> sm("ns/");
    sm.open(engine, key_range{.start = "", .end = std::nullopt});
    BOOST_CHECK_EQUAL(sm.format_level(), k_redis_scripts_level);
    (void)sm.apply(gate(k_redis_fence_level), 3);
    BOOST_CHECK(reply_of(sm.apply(fenced(1, rpush("l", "b")), 4)) == length(2));
    BOOST_CHECK(reply_of(sm.apply(fenced(1, rpush("l", "b")), 5)) == k_ok);
}
