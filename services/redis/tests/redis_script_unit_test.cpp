// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

/// @file redis_script_unit_test.cpp
/// @brief Single-shard scripts in the stores (.kiro/specs/redis-general-data-types/
///        task 26, Requirement 28): the `script` record's codec, the
///        shebang and SHA-1, and `apply()` running a script on every store
///        with `redis.call` on the appliers: the declared-key rule, what a
///        failed script keeps, determinism across replicas, and the
///        commands a script may not call.

#define BOOST_TEST_MODULE redis_script_unit_test
#include <boost/test/unit_test.hpp>

#include <kythira/redis/persistent_kv_state_machine.hpp>
#include <kythira/redis/redis_format_level.hpp>
#include <kythira/redis/redis_kv_mvcc_state_machine.hpp>
#include <kythira/redis/redis_kv_state_machine.hpp>
#include <kythira/redis/redis_script_exec.hpp>
#include <raft/memory_kv_engine.hpp>

#include <cstddef>
#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <variant>
#include <vector>

namespace {

using namespace kythira;
using mem_sm = redis_kv_state_machine<std::uint64_t>;

auto gate(std::uint16_t level) -> std::vector<std::byte> {
    return encode_redis_kv_command(redis_kv_format_gate_command{"a", level});
}

auto script(std::string body, std::vector<std::string> keys, std::vector<std::string> args = {},
            std::uint64_t now = 1'000'000) -> redis_kv_script_command {
    redis_kv_script_command c;
    c._key = keys.empty() ? std::string{} : keys.front();
    c._now_ms = now;
    c._seed = 42;
    c._instruction_budget = k_redis_script_instruction_budget;
    c._memory_cap = k_redis_script_memory_cap;
    c._max_value_bytes = 1 << 20;
    c._max_collection_bytes = 1 << 20;
    c._max_collection_elements = 1 << 16;
    c._body = std::move(body);
    c._keys = std::move(keys);
    c._args = std::move(args);
    return c;
}

auto status_of(const std::vector<std::byte>& result) -> redis_v3_apply_status {
    BOOST_REQUIRE_EQUAL(result.size(), 1U);
    return static_cast<redis_v3_apply_status>(result[0]);
}

/// A gated in-memory store and a way to run scripts on it.
struct mem {
    mem_sm sm;
    std::uint64_t index = 0;
    mem() { (void)sm.apply(gate(k_redis_format_level), ++index); }
    auto run(const redis_kv_script_command& c) -> redis_reply {
        return decode_redis_reply(sm.apply(encode_redis_kv_command(c), ++index));
    }
    auto run(std::string body, std::vector<std::string> keys, std::vector<std::string> args = {})
        -> redis_reply {
        return run(script(std::move(body), std::move(keys), std::move(args)));
    }
    auto get(const std::string& key) -> std::optional<std::string> {
        auto e = sm.lookup(key);
        if (!e) {
            return std::nullopt;
        }
        return std::string(reinterpret_cast<const char*>(e->_value.data()), e->_value.size());
    }
};

}  // namespace

BOOST_AUTO_TEST_CASE(the_script_record_round_trips) {
    auto c = script("return 1", {"a", "b"}, {"x", ""});
    c._policy = redis_kv_exec_policy::immutable_rule;
    c._mutable_keys = {std::byte{0x02}};
    const auto bytes = encode_redis_kv_command(c);
    BOOST_CHECK_EQUAL(static_cast<int>(bytes[0]), 0x05);
    BOOST_CHECK_EQUAL(static_cast<int>(bytes[1]), 0x0C);
    BOOST_CHECK(is_redis_kv_v3_record(bytes));
    BOOST_CHECK_EQUAL(redis_record_level(bytes), 5U);
    BOOST_CHECK_EQUAL(redis_kv_command_key(bytes), "a");
    BOOST_CHECK(peek_redis_kv_opcode(bytes) == redis_kv_opcode::script);
    const auto back = decode_redis_kv_v3_command(bytes);
    BOOST_REQUIRE(std::holds_alternative<redis_kv_script_command>(back));
    BOOST_CHECK(std::get<redis_kv_script_command>(back) == c);

    // Every truncation is refused, and so is the opcode under another
    // version, or another opcode under version 5.
    for (std::size_t n = 0; n < bytes.size(); ++n) {
        const std::vector<std::byte> cut(bytes.begin(), bytes.begin() + static_cast<long>(n));
        BOOST_CHECK_THROW((void)decode_redis_kv_v3_command(cut), redis_kv_codec_error);
    }
    auto wrong = bytes;
    wrong[0] = std::byte{0x03};
    BOOST_CHECK_THROW((void)decode_redis_kv_v3_command(wrong), redis_kv_codec_error);
    wrong = bytes;
    wrong[1] = std::byte{0x08};
    BOOST_CHECK_THROW((void)decode_redis_kv_v3_command(wrong), redis_kv_codec_error);
    c._policy = 0x80;
    BOOST_CHECK_THROW((void)encode_redis_kv_command(c), redis_kv_codec_error);
}

BOOST_AUTO_TEST_CASE(shebangs_and_sha1_follow_redis) {
    BOOST_CHECK_EQUAL(redis_script_sha1("return 1"), "e0e1f9fabfc9d4800c877a703b823ac0578ff8db");
    BOOST_CHECK_EQUAL(redis_script_sha1(""), "da39a3ee5e6b4b0d3255bfef95601890afd80709");

    auto plain = parse_redis_script_shebang("return 1");
    BOOST_REQUIRE(std::holds_alternative<redis_script_shebang>(plain));
    BOOST_CHECK(!std::get<redis_script_shebang>(plain)._present);
    BOOST_CHECK_EQUAL(std::get<redis_script_shebang>(plain)._body, "return 1");

    auto flagged = parse_redis_script_shebang("#!lua flags=no-writes,allow-stale\nreturn 1");
    BOOST_REQUIRE(std::holds_alternative<redis_script_shebang>(flagged));
    const auto& f = std::get<redis_script_shebang>(flagged);
    BOOST_CHECK(f._present && f._no_writes && f._allow_stale && !f._allow_oom);
    // The line break stays, so line numbers match the source.
    BOOST_CHECK_EQUAL(f._body, "\nreturn 1");

    auto bare = parse_redis_script_shebang("#!lua\nreturn 1");
    BOOST_REQUIRE(std::holds_alternative<redis_script_shebang>(bare));
    BOOST_CHECK(!std::get<redis_script_shebang>(bare)._no_writes);

    const auto error = [](std::string_view body) {
        auto r = parse_redis_script_shebang(body);
        return std::holds_alternative<std::string>(r) ? std::get<std::string>(r) : std::string{};
    };
    BOOST_CHECK_EQUAL(error("#!lua"), "ERR Invalid script shebang");
    BOOST_CHECK_EQUAL(error("#!python\n"), "ERR Unexpected engine in script shebang: python");
    BOOST_CHECK_EQUAL(error("#!lua flags=fast\n"), "ERR Unexpected flag in script shebang: fast");
    BOOST_CHECK_EQUAL(error("#!lua name=x\n"), "ERR Unknown lua shebang option: name=x");
}

#if defined(KYTHIRA_REDIS_SCRIPTING) && KYTHIRA_REDIS_SCRIPTING

BOOST_AUTO_TEST_CASE(a_script_is_refused_before_its_gate, *boost::unit_test::timeout(30)) {
    mem_sm sm;
    const auto record = encode_redis_kv_command(script("return 1", {"k"}));
    BOOST_CHECK(status_of(sm.apply(record, 1)) == redis_v3_apply_status::refused_before_gate);
    (void)sm.apply(gate(k_redis_typed_values_level), 2);
    BOOST_CHECK(status_of(sm.apply(record, 3)) == redis_v3_apply_status::refused_before_gate);
    (void)sm.apply(gate(k_redis_scripts_level), 4);
    BOOST_CHECK(decode_redis_reply(sm.apply(record, 5)) == redis_reply::integer(1));
}

// A script record needs only level 5, so the commands whose values need
// more refuse inside it until the group has that level: sorted sets and
// geo 8, streams 9. Without this a script could write a value an older
// replica of the group cannot apply or snapshot.
BOOST_AUTO_TEST_CASE(typed_commands_need_their_level_inside_a_script,
                     *boost::unit_test::timeout(30)) {
    if constexpr (k_redis_format_level < k_redis_stream_level) {
        return;
    }
    mem_sm sm;
    std::uint64_t index = 0;
    const auto run = [&](std::string body) {
        return decode_redis_reply(
            sm.apply(encode_redis_kv_command(script(std::move(body), {"k"})), ++index));
    };
    const auto refusal = redis_reply::error(std::string(k_redis_format_gate_error));
    (void)sm.apply(gate(k_redis_typed_values_level), ++index);
    (void)sm.apply(gate(k_redis_scripts_level), ++index);
    BOOST_CHECK(run("return redis.pcall('ZADD', KEYS[1], 1, 'm')") == refusal);
    BOOST_CHECK(run("return redis.pcall('GEOADD', KEYS[1], 1, 1, 'm')") == refusal);
    BOOST_CHECK(run("return redis.pcall('XADD', KEYS[1], '1-1', 'f', 'v')") == refusal);
    BOOST_CHECK(run("return redis.call('EXISTS', KEYS[1])") == redis_reply::integer(0));
    (void)sm.apply(gate(k_redis_zset_level), ++index);
    BOOST_CHECK(run("return redis.pcall('ZADD', KEYS[1], 1, 'm')") == redis_reply::integer(1));
    BOOST_CHECK(run("return redis.pcall('XLEN', 'k')") == refusal);
    (void)sm.apply(gate(k_redis_stream_level), ++index);
    BOOST_CHECK(run("return redis.pcall('XADD', 'x', '1-1', 'f', 'v')").is_error());
    BOOST_CHECK(run("return redis.pcall('XLEN', KEYS[1])")._text.starts_with("WRONGTYPE"));
    // The bit commands (task 41) at 11, reads and writes alike.
    if constexpr (k_redis_format_level >= k_redis_bits_level) {
        const auto run_b = [&](std::string body) {
            return decode_redis_reply(
                sm.apply(encode_redis_kv_command(script(std::move(body), {"b"})), ++index));
        };
        BOOST_CHECK(run_b("return redis.pcall('SETBIT', KEYS[1], 1, 1)") == refusal);
        BOOST_CHECK(run_b("return redis.pcall('GETBIT', KEYS[1], 1)") == refusal);
        BOOST_CHECK(run_b("return redis.pcall('PFADD', KEYS[1], 'x')") == refusal);
        BOOST_CHECK(run_b("return redis.pcall('PFCOUNT', KEYS[1])") == refusal);
        (void)sm.apply(gate(k_redis_bits_level), ++index);
        BOOST_CHECK(run_b("return redis.pcall('SETBIT', KEYS[1], 1, 1)") ==
                    redis_reply::integer(0));
        BOOST_CHECK(run_b("return redis.pcall('BITCOUNT', KEYS[1])") == redis_reply::integer(1));
        BOOST_CHECK(run_b("return redis.pcall('PFCOUNT', KEYS[1])")
                        ._text.starts_with("WRONGTYPE Key is not a valid HyperLogLog"));
        BOOST_CHECK(run("return redis.pcall('GETBIT', KEYS[1], 0)")._text.starts_with("WRONGTYPE"));
    }
}

// LCS and SUBSTR (task 42) read in scripts, as GET and GETRANGE do.
BOOST_AUTO_TEST_CASE(lcs_and_substr_in_a_script, *boost::unit_test::timeout(30)) {
    mem m;
    BOOST_CHECK(m.run("redis.call('SET', KEYS[1], 'ohmytext') "
                      "redis.call('SET', KEYS[2], 'mynewtext') "
                      "return redis.call('LCS', KEYS[1], KEYS[2])",
                      {"a", "b"}) == redis_reply::bulk("mytext"));
    BOOST_CHECK(m.run("return redis.call('LCS', KEYS[1], KEYS[2], 'LEN')", {"a", "b"}) ==
                redis_reply::integer(6));
    BOOST_CHECK(m.run("return redis.call('SUBSTR', KEYS[1], 2, -1)", {"a"}) ==
                redis_reply::bulk("mytext"));
    BOOST_CHECK(m.run("redis.call('RPUSH', KEYS[2], 'x') "
                      "return redis.pcall('LCS', KEYS[1], KEYS[2])",
                      {"a", "l"}) ==
                redis_reply::error("ERR The specified keys must contain string values"));
}

BOOST_AUTO_TEST_CASE(sort_in_a_script, *boost::unit_test::timeout(30)) {
    mem m;
    const auto bulks = [](std::vector<std::string> items) {
        std::vector<redis_reply> out;
        for (auto& i : items) {
            out.push_back(redis_reply::bulk(std::move(i)));
        }
        return redis_reply::array(std::move(out));
    };
    BOOST_CHECK(m.run("redis.call('RPUSH', KEYS[1], '3', '1', '2') "
                      "return redis.call('SORT', KEYS[1])",
                      {"l"}) == bulks({"1", "2", "3"}));
    BOOST_CHECK(m.run("return redis.call('SORT_RO', KEYS[1], 'DESC', 'LIMIT', 0, 2)", {"l"}) ==
                bulks({"3", "2"}));
    // A set under a constant BY is sorted, as Redis sorts it in a script.
    BOOST_CHECK(m.run("redis.call('SADD', KEYS[1], 'b', 'c', 'a') "
                      "return redis.call('SORT', KEYS[1], 'BY', 'nosort')",
                      {"s"}) == bulks({"a", "b", "c"}));
    BOOST_CHECK(m.run("return redis.call('SORT', KEYS[1], 'ALPHA', 'DESC', 'STORE', KEYS[2])",
                      {"s", "d"}) == redis_reply::integer(3));
    BOOST_CHECK(m.run("return redis.call('LRANGE', KEYS[1], 0, -1)", {"d"}) ==
                bulks({"c", "b", "a"}));
    // Patterns name keys the script did not declare.
    BOOST_CHECK(m.run("return redis.pcall('SORT', KEYS[1], 'BY', 'w_*')", {"l"}).is_error());
    BOOST_CHECK(m.run("return redis.pcall('SORT', KEYS[1], 'GET', 'w_*')", {"l"}).is_error());
    BOOST_CHECK(m.run("return redis.call('SORT', KEYS[1], 'GET', '#')", {"l"}) ==
                bulks({"1", "2", "3"}));
    BOOST_CHECK(
        m.run("redis.call('SET', KEYS[1], 'x') return redis.pcall('SORT', KEYS[1])", {"str"}) ==
        redis_reply::error("WRONGTYPE Operation against a key holding the wrong kind of value"));
}

BOOST_AUTO_TEST_CASE(hash_field_expiry_in_a_script, *boost::unit_test::timeout(30)) {
    mem m;
    const auto codes = [](std::vector<std::int64_t> items) {
        std::vector<redis_reply> out;
        for (const auto i : items) {
            out.push_back(redis_reply::integer(i));
        }
        return redis_reply::array(std::move(out));
    };
    BOOST_CHECK(m.run("redis.call('HSET', KEYS[1], 'f', '1', 'g', '2') "
                      "return redis.call('HPEXPIREAT', KEYS[1], 4000000000000, 'FIELDS', 2, "
                      "'f', 'x')",
                      {"h"}) == codes({1, -2}));
    BOOST_CHECK(m.run("return redis.call('HPEXPIRETIME', KEYS[1], 'FIELDS', 2, 'f', 'g')", {"h"}) ==
                codes({4000000000000, -1}));
    BOOST_CHECK(m.run("return redis.call('HPERSIST', KEYS[1], 'FIELDS', 1, 'f')", {"h"}) ==
                codes({1}));
    // A deadline already past deletes the field inside the script too.
    BOOST_CHECK(m.run("redis.call('HPEXPIREAT', KEYS[1], 1, 'FIELDS', 1, 'g') "
                      "return redis.call('HLEN', KEYS[1])",
                      {"h"}) == redis_reply::integer(1));
    BOOST_CHECK(
        m.run("return redis.pcall('HEXPIRE', KEYS[1], 10, 'FIELDS', 2, 'f')", {"h"}) ==
        redis_reply::error("ERR The `numfields` parameter must match the number of arguments"));
    // Redis 8's HSETEX, HGETEX and HGETDEL.
    BOOST_CHECK(m.run("return redis.call('HSETEX', KEYS[1], 'PXAT', 4000000000000, 'FIELDS', 1, "
                      "'n', 'v')",
                      {"h"}) == redis_reply::integer(1));
    BOOST_CHECK(m.run("return redis.call('HGETEX', KEYS[1], 'PERSIST', 'FIELDS', 2, 'n', 'x')",
                      {"h"}) == redis_reply::array({redis_reply::bulk("v"), redis_reply::null()}));
    BOOST_CHECK(m.run("return redis.call('HPEXPIRETIME', KEYS[1], 'FIELDS', 1, 'n')", {"h"}) ==
                codes({-1}));
    BOOST_CHECK(m.run("return redis.call('HGETDEL', KEYS[1], 'FIELDS', 1, 'n')", {"h"}) ==
                redis_reply::array({redis_reply::bulk("v")}));
    BOOST_CHECK(m.run("return redis.call('HLEN', KEYS[1])", {"h"}) == redis_reply::integer(1));
}

BOOST_AUTO_TEST_CASE(redis_call_runs_the_appliers, *boost::unit_test::timeout(30)) {
    mem m;
    BOOST_CHECK(m.run("return redis.call('SET', KEYS[1], ARGV[1])", {"k"}, {"v"}) ==
                redis_reply::simple("OK"));
    BOOST_CHECK_EQUAL(m.get("k").value_or(""), "v");
    BOOST_CHECK(m.run("return redis.call('GET', KEYS[1])", {"k"}) == redis_reply::bulk("v"));
    BOOST_CHECK(m.run("return redis.call('INCRBY', KEYS[1], 5)", {"n"}) == redis_reply::integer(5));
    // A table reply, a status reply and nil.
    BOOST_CHECK(m.run("redis.call('RPUSH', KEYS[1], 'a', 'b', 'c') "
                      "return redis.call('LRANGE', KEYS[1], 0, -1)",
                      {"l"}) == redis_reply::array({redis_reply::bulk("a"), redis_reply::bulk("b"),
                                                    redis_reply::bulk("c")}));
    BOOST_CHECK(m.run("return redis.call('GET', KEYS[1])", {"none"}) == redis_reply::null());
    // A map reply reaches the script flattened, as RESP2.
    (void)m.run("redis.call('HSET', KEYS[1], 'f', 'v')", {"h"});
    BOOST_CHECK(m.run("return redis.call('HGETALL', KEYS[1])", {"h"}) ==
                redis_reply::array({redis_reply::bulk("f"), redis_reply::bulk("v")}));
    // Relative TTLs become absolute at the record's command time.
    (void)m.run("redis.call('SET', KEYS[1], 'v', 'EX', 10)", {"t"});
    BOOST_REQUIRE(m.sm.lookup("t") != nullptr);
    BOOST_CHECK_EQUAL(m.sm.lookup("t")->_expire_at_ms, 1'000'000U + 10'000U);
    // Multi-key commands over declared keys.
    BOOST_CHECK(
        m.run("redis.call('MSET', KEYS[1], 'x', KEYS[2], 'y') "
              "return redis.call('MGET', KEYS[1], KEYS[2], KEYS[3])",
              {"a", "b", "c"}) ==
        redis_reply::array({redis_reply::bulk("x"), redis_reply::bulk("y"), redis_reply::null()}));
    BOOST_CHECK(m.run("return redis.call('EXISTS', KEYS[1], KEYS[2], KEYS[3])", {"a", "b", "c"}) ==
                redis_reply::integer(2));
    // A blocking command never blocks in a script.
    BOOST_CHECK(m.run("return redis.call('BLPOP', KEYS[1], KEYS[2], 0)", {"empty", "l"}) ==
                redis_reply::array({redis_reply::bulk("l"), redis_reply::bulk("a")}));
    BOOST_CHECK(m.run("return redis.call('BRPOP', KEYS[1], 0)", {"empty"}) == redis_reply::null());
}

BOOST_AUTO_TEST_CASE(keys_must_be_declared, *boost::unit_test::timeout(30)) {
    mem m;
    const auto r = m.run("return redis.call('SET', 'other', 'v')", {"k"});
    BOOST_REQUIRE(r.is_error());
    BOOST_CHECK(r._text.find("non local key") != std::string::npos);
    BOOST_CHECK(!m.get("other"));
    // pcall sees the error as a value.
    BOOST_CHECK(m.run("local r = redis.pcall('GET', 'other') return r['err']", {"k"}) ==
                redis_reply::bulk(std::string(k_redis_script_undeclared_key)));
}

BOOST_AUTO_TEST_CASE(commands_a_script_cannot_call, *boost::unit_test::timeout(30)) {
    mem m;
    const auto err = [&](const std::string& body) {
        auto r = m.run("return redis.pcall(" + body + ")['err']", {"k"});
        return r._text;
    };
    BOOST_CHECK_EQUAL(err("'NOSUCH'"), k_redis_script_unknown);
    BOOST_CHECK_EQUAL(err("'GET'"), k_redis_script_arity);
    BOOST_CHECK_EQUAL(err("'MULTI'"), k_redis_script_not_allowed);
    BOOST_CHECK_EQUAL(err("'KEYS', '*'"), k_redis_script_not_allowed);
    BOOST_CHECK_EQUAL(err("'INFO'"), k_redis_script_not_allowed);
    BOOST_CHECK(err("'SPOP', KEYS[1]").find("random") != std::string::npos);
    BOOST_CHECK(m.run("return redis.call('PING')", {}) == redis_reply::simple("PONG"));
    BOOST_CHECK(m.run("return redis.call('ECHO', 'hi')", {}) == redis_reply::bulk("hi"));
}

BOOST_AUTO_TEST_CASE(an_error_keeps_earlier_writes_and_a_limit_keeps_none,
                     *boost::unit_test::timeout(60)) {
    mem m;
    const auto r = m.run("redis.call('SET', KEYS[1], 'kept') error('boom')", {"k"});
    BOOST_CHECK(r.is_error());
    BOOST_CHECK_EQUAL(m.get("k").value_or(""), "kept");

    auto c = script("redis.call('SET', KEYS[1], 'lost') while true do end", {"j"});
    c._instruction_budget = 100'000;
    const auto stopped = m.run(c);
    BOOST_CHECK(stopped.is_error());
    BOOST_CHECK(!m.get("j"));

    // A script's own reads see its writes; an error reply it returns is
    // not a failure.
    BOOST_CHECK(m.run("redis.call('SET', KEYS[1], 'x') "
                      "return redis.error_reply(redis.call('GET', KEYS[1]))",
                      {"e"}) == redis_reply::error("x"));
    BOOST_CHECK_EQUAL(m.get("e").value_or(""), "x");
}

BOOST_AUTO_TEST_CASE(replicas_reach_the_same_state, *boost::unit_test::timeout(60)) {
    // math.random from the record's seed; every replica gets the same.
    const auto* const body =
        "for i = 1, 20 do redis.call('RPUSH', KEYS[1], math.random(1000000)) end "
        "redis.call('SET', KEYS[2], tostring(math.random()))"
        "return redis.call('LRANGE', KEYS[1], 0, 4)";
    mem a;
    mem b;
    const auto ra = a.run(body, {"l", "s"});
    const auto rb = b.run(body, {"l", "s"});
    BOOST_CHECK(ra == rb);
    BOOST_CHECK(a.sm.get_state() == b.sm.get_state());
    auto other = script(body, {"l2", "s2"});
    other._seed = 7;
    BOOST_CHECK(!(a.run(other) == ra));
}

BOOST_AUTO_TEST_CASE(every_store_applies_scripts_alike, *boost::unit_test::timeout(60)) {
    const auto c = script(
        "redis.call('SET', KEYS[1], ARGV[1]) redis.call('HSET', KEYS[2], 'f', ARGV[1]) "
        "redis.call('DEL', KEYS[3]) return {redis.call('GET', KEYS[1]), "
        "redis.call('HGET', KEYS[2], 'f'), redis.call('EXISTS', KEYS[3])}",
        {"s", "h", "gone"}, {"v"});
    const auto expected = redis_reply::array(
        {redis_reply::bulk("v"), redis_reply::bulk("v"), redis_reply::integer(0)});
    const auto bytes = encode_redis_kv_command(c);

    mem m;
    BOOST_CHECK(m.run(c) == expected);

    redis_kv_mvcc_state_machine<std::uint64_t> mvcc;
    (void)mvcc.apply(gate(k_redis_format_level), 1);
    BOOST_CHECK(decode_redis_reply(mvcc.apply(bytes, 2)) == expected);
    BOOST_CHECK(mvcc.lookup("s") != nullptr);

    memory_kv_engine engine;
    persistent_kv_state_machine<memory_kv_engine> engine_sm("ns/");
    engine_sm.open(engine, key_range{.start = "", .end = std::nullopt});
    (void)engine_sm.apply(gate(k_redis_format_level), 1);
    BOOST_CHECK(decode_redis_reply(engine_sm.apply(bytes, 2)) == expected);
    BOOST_CHECK(engine_sm.lookup("s") != nullptr);
}

BOOST_AUTO_TEST_CASE(the_immutable_rule_holds_inside_a_script, *boost::unit_test::timeout(30)) {
    mem m;
    (void)m.run("redis.call('SET', KEYS[1], 'a')", {"k"});
    auto c = script("return redis.call('SET', KEYS[1], 'b')", {"k"});
    c._policy = redis_kv_exec_policy::immutable_rule;
    const auto refused = m.run(c);
    BOOST_CHECK(refused.is_error());
    BOOST_CHECK(refused._text.find("value conflict") != std::string::npos);
    BOOST_CHECK_EQUAL(m.get("k").value_or(""), "a");
    c._mutable_keys = {std::byte{0x01}};
    BOOST_CHECK(m.run(c) == redis_reply::simple("OK"));
    BOOST_CHECK_EQUAL(m.get("k").value_or(""), "b");
}

BOOST_AUTO_TEST_CASE(a_read_only_runner_refuses_writes, *boost::unit_test::timeout(30)) {
    // The runner over any store with the appliers' interface.
    struct map_store {
        using entry = std::shared_ptr<const redis_kv_value_entry>;
        std::map<std::string, entry> keys;
        [[nodiscard]] auto find(const std::string& k) const -> entry {
            auto it = keys.find(k);
            return it == keys.end() ? nullptr : it->second;
        }
        auto put(const std::string& k, std::vector<std::byte> v, std::uint64_t at) -> void {
            auto e = std::make_shared<redis_kv_value_entry>();
            e->_value = std::move(v);
            e->_expire_at_ms = at;
            keys[k] = std::move(e);
        }
        auto put_entry(const std::string& k, entry e) -> void { keys[k] = std::move(e); }
        auto erase(const std::string& k) -> bool { return keys.erase(k) != 0; }
    } store;
    redis_script_env env;
    env._keys = {"k"};
    env._read_only = true;
    redis_script_runner<map_store> runner(store, env);
    const std::vector<std::string> set{"SET", "k", "v"};
    BOOST_CHECK(runner.call(set) == redis_reply::error(std::string(k_redis_script_read_only)));
    const std::vector<std::string> get{"GET", "k"};
    BOOST_CHECK(runner.call(get) == redis_reply::null());

    // An overlay holds writes until it commits.
    env._read_only = false;
    redis_script_overlay<map_store> overlay(store);
    redis_script_runner<redis_script_overlay<map_store>> writer(overlay, env);
    BOOST_CHECK(writer.call(set) == redis_reply::simple("OK"));
    BOOST_CHECK(store.keys.empty());
    BOOST_CHECK(writer.call(get) == redis_reply::bulk("v"));
    overlay.commit();
    BOOST_CHECK_EQUAL(store.keys.size(), 1U);
}

#endif
