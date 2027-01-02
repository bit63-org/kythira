// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

/// @file redis_zset_exec_unit_test.cpp
/// @brief Sorted sets in the memory store (.kiro/specs/redis-general-data-
///        types/ task 37, Requirement 38): every write as apply() decides
///        it, the reads and their argument checks, the -0 rule, snapshots,
///        the level-8 gate and two replicas agreeing on a random stream.
///
/// Each expected answer was taken from Redis 7.4 (redis:7.4 image) given
/// the same commands, in the order the cases run them.

#define BOOST_TEST_MODULE redis_zset_exec_unit_test
#include <boost/test/unit_test.hpp>

#include <kythira/redis/redis_double_text.hpp>
#include <kythira/redis/redis_kv_state_machine.hpp>
#include <kythira/redis/redis_zset_exec.hpp>

#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdint>
#include <limits>
#include <map>
#include <random>
#include <string>
#include <utility>
#include <variant>
#include <vector>

namespace {

using namespace kythira;
using sm_type = redis_kv_state_machine<std::uint64_t>;
using redis_zset_detail::score_arg;

const std::string k_max_bytes = "1000000";
const std::string k_max_count = "1000";

auto make_exec(redis_command_id id, std::vector<std::string> args, std::uint64_t now,
               std::uint8_t policy = 0, std::byte mutable_bits = std::byte{0})
    -> std::vector<std::byte> {
    redis_kv_exec_command c;
    c._key = args.empty() ? "" : args[0];
    c._command_id = static_cast<std::uint16_t>(id);
    c._now_ms = now;
    c._policy = policy;
    c._mutable_keys = {mutable_bits};
    c._args = std::move(args);
    return encode_redis_kv_command(c);
}

/// `ZADD`'s normal form: flags as bits, scores as their bits in hex.
auto zadd_args(const std::string& key, unsigned flags,
               const std::vector<std::pair<double, std::string>>& pairs)
    -> std::vector<std::string> {
    std::vector<std::string> args{key, k_max_bytes, k_max_count, std::to_string(flags)};
    for (const auto& [score, member] : pairs) {
        args.push_back(score_arg(score));
        args.push_back(member);
    }
    return args;
}

struct fixture {
    sm_type sm;
    std::uint64_t index = 0;

    fixture() {
        (void)sm.apply(encode_redis_kv_command(redis_kv_format_gate_command{"", 3}), ++index);
        (void)sm.apply(
            encode_redis_kv_command(redis_kv_format_gate_command{"", k_redis_zset_level}), ++index);
    }

    auto exec(redis_command_id id, std::vector<std::string> args, std::uint64_t now = 1000,
              std::uint8_t policy = 0, std::byte mutable_bits = std::byte{0}) -> redis_reply {
        return decode_redis_reply(
            sm.apply(make_exec(id, std::move(args), now, policy, mutable_bits), ++index));
    }

    auto zadd(const std::string& key, unsigned flags,
              const std::vector<std::pair<double, std::string>>& pairs) -> redis_reply {
        return exec(redis_command_id::zadd, zadd_args(key, flags, pairs));
    }

    auto zincrby(const std::string& key, double by, const std::string& member) -> redis_reply {
        return exec(redis_command_id::zincrby,
                    {key, k_max_bytes, k_max_count, score_arg(by), member});
    }

    auto read(redis_command_id id, const std::string& key, std::vector<std::string> args = {},
              std::uint64_t now = 1000) -> redis_reply {
        return sm.evaluate_read(id, key, args, now);
    }

    [[nodiscard]] auto recount() const -> std::size_t {
        sm_type copy;
        copy.restore_from_snapshot(sm.get_state(), 1);
        return copy.approximate_size_bytes();
    }
};

auto bulks(std::initializer_list<const char*> items) -> std::vector<redis_reply> {
    std::vector<redis_reply> out;
    for (const auto* i : items) {
        out.push_back(redis_reply::bulk(i));
    }
    return out;
}

auto score(const char* text) -> redis_reply {
    return redis_reply::double_value(text);
}

auto pair(const char* member, const char* s) -> redis_reply {
    return redis_reply::array({redis_reply::bulk(member), score(s)});
}

auto error(const char* text) -> redis_reply {
    return redis_reply::error(text);
}

constexpr unsigned k_nx = redis_zset_detail::k_nx;
constexpr unsigned k_xx = redis_zset_detail::k_xx;
constexpr unsigned k_gt = redis_zset_detail::k_gt;
constexpr unsigned k_lt = redis_zset_detail::k_lt;
constexpr unsigned k_ch = redis_zset_detail::k_ch;
constexpr unsigned k_incr = redis_zset_detail::k_incr;

}  // namespace

BOOST_FIXTURE_TEST_CASE(zadd_flags_and_increments, fixture) {
    BOOST_CHECK(zadd("z", 0, {{1, "a"}, {2, "b"}, {3, "c"}}) == redis_reply::integer(3));
    // XX CH: "a" changes, "d" is not added.
    BOOST_CHECK(zadd("z", k_xx | k_ch, {{5, "a"}, {1, "d"}}) == redis_reply::integer(1));
    BOOST_CHECK(zadd("z", k_nx, {{9, "a"}, {4, "d"}}) == redis_reply::integer(1));
    BOOST_CHECK(zadd("z", k_gt | k_ch, {{1, "b"}, {7, "c"}}) == redis_reply::integer(1));
    // An update without CH counts nothing.
    BOOST_CHECK(zadd("z", k_lt, {{0, "b"}}) == redis_reply::integer(0));
    BOOST_CHECK(zadd("z", k_incr, {{1.5, "a"}}) == score("6.5"));
    BOOST_CHECK(zadd("z", k_nx | k_incr, {{1, "a"}}) == redis_reply::null());
    BOOST_CHECK(zincrby("z", 2, "b") == score("2"));
    BOOST_CHECK(
        read(redis_command_id::zrange, "z", {"0", "-1", "WITHSCORES"}) ==
        redis_reply::array({pair("b", "2"), pair("d", "4"), pair("a", "6.5"), pair("c", "7")}));
    BOOST_CHECK(read(redis_command_id::zcard, "z") == redis_reply::integer(4));
    BOOST_CHECK(read(redis_command_id::type, "z") == redis_reply::simple("zset"));
    BOOST_CHECK(read(redis_command_id::object, "z", {"ENCODING"}) == redis_reply::bulk("listpack"));
    // XX on a missing key creates nothing.
    BOOST_CHECK(zadd("none", k_xx, {{1, "a"}}) == redis_reply::integer(0));
    BOOST_CHECK(zadd("none", k_xx | k_incr, {{1, "a"}}) == redis_reply::null());
    BOOST_CHECK(sm.lookup("none") == nullptr);
    // A later pair for the same member wins, and counts once.
    BOOST_CHECK(zadd("dup", 0, {{1, "m"}, {2, "m"}}) == redis_reply::integer(1));
    BOOST_CHECK(read(redis_command_id::zscore, "dup", {"m"}) == score("2"));

    BOOST_CHECK(zadd("n", 0, {{1, "a"}}) == redis_reply::integer(1));
    const double inf = std::numeric_limits<double>::infinity();
    BOOST_CHECK(zincrby("n", inf, "a") == score("inf"));
    BOOST_CHECK(zincrby("n", -inf, "a") == error("ERR resulting score is not a number (NaN)"));
    BOOST_CHECK(read(redis_command_id::zscore, "n", {"a"}) == score("inf"));
    BOOST_CHECK(zadd("n", 0, {{-inf, "b"}}) == redis_reply::integer(1));
    BOOST_CHECK(read(redis_command_id::zrange, "n", {"0", "-1", "WITHSCORES"}) ==
                redis_reply::array({pair("b", "-inf"), pair("a", "inf")}));
    BOOST_CHECK_EQUAL(sm.approximate_size_bytes(), recount());
}

BOOST_FIXTURE_TEST_CASE(ranges_ranks_and_counts, fixture) {
    BOOST_CHECK(zadd("z", 0, {{2, "b"}, {4, "d"}, {6.5, "a"}, {7, "c"}}) ==
                redis_reply::integer(4));
    BOOST_CHECK(read(redis_command_id::zrangebyscore, "z", {"(0", "+inf", "LIMIT", "1", "2"}) ==
                redis_reply::array(bulks({"d", "a"})));
    BOOST_CHECK(read(redis_command_id::zrevrangebyscore, "z",
                     {"+inf", "-inf", "WITHSCORES", "LIMIT", "0", "2"}) ==
                redis_reply::array({pair("c", "7"), pair("a", "6.5")}));
    BOOST_CHECK(read(redis_command_id::zrange, "z", {"(7", "0", "BYSCORE", "REV"}) ==
                redis_reply::array(bulks({"a", "d", "b"})));
    BOOST_CHECK(read(redis_command_id::zrevrange, "z", {"0", "1"}) ==
                redis_reply::array(bulks({"c", "a"})));
    BOOST_CHECK(read(redis_command_id::zrange, "z", {"-2", "100"}) ==
                redis_reply::array(bulks({"a", "c"})));
    BOOST_CHECK(read(redis_command_id::zrange, "z", {"3", "1"}) == redis_reply::array({}));
    BOOST_CHECK(read(redis_command_id::zcount, "z", {"(2", "7"}) == redis_reply::integer(3));
    BOOST_CHECK(read(redis_command_id::zrank, "z", {"c", "WITHSCORE"}) ==
                redis_reply::array({redis_reply::integer(3), score("7")}));
    BOOST_CHECK(read(redis_command_id::zrevrank, "z", {"c"}) == redis_reply::integer(0));
    BOOST_CHECK(read(redis_command_id::zrank, "z", {"nope"}) == redis_reply::null());
    BOOST_CHECK(read(redis_command_id::zrank, "z", {"nope", "WITHSCORE"}) ==
                redis_reply::null_array());
    BOOST_CHECK(read(redis_command_id::zmscore, "z", {"a", "nope", "c"}) ==
                redis_reply::array({score("6.5"), redis_reply::null(), score("7")}));
    BOOST_CHECK(read(redis_command_id::zscore, "z", {"d"}) == score("4"));

    BOOST_CHECK(zadd("l", 0, {{0, "a"}, {0, "b"}, {0, "c"}, {0, "d"}, {0, "e"}}) ==
                redis_reply::integer(5));
    BOOST_CHECK(read(redis_command_id::zrangebylex, "l", {"[b", "(d"}) ==
                redis_reply::array(bulks({"b", "c"})));
    BOOST_CHECK(read(redis_command_id::zrevrangebylex, "l", {"+", "(b", "LIMIT", "1", "1"}) ==
                redis_reply::array(bulks({"d"})));
    BOOST_CHECK(read(redis_command_id::zrange, "l", {"[c", "+", "BYLEX"}) ==
                redis_reply::array(bulks({"c", "d", "e"})));
    BOOST_CHECK(read(redis_command_id::zlexcount, "l", {"-", "+"}) == redis_reply::integer(5));
    BOOST_CHECK(read(redis_command_id::zlexcount, "l", {"(e", "+"}) == redis_reply::integer(0));

    // Lex ranges over several scores: Redis calls the answer undefined, and
    // a listpack-sized set answers as its walk finds. These are Redis 7.4's
    // answers for a set ordered b z4 z2 z0 a by score.
    BOOST_CHECK(zadd("mixed", 0, {{5, "z2"}, {7, "z0"}, {3, "z4"}, {1, "b"}, {9, "a"}}) ==
                redis_reply::integer(5));
    BOOST_CHECK(read(redis_command_id::zrangebylex, "mixed", {"-", "[z1"}) ==
                redis_reply::array(bulks({"b"})));
    BOOST_CHECK(read(redis_command_id::zrangebylex, "mixed", {"-", "+"}) ==
                redis_reply::array(bulks({"b", "z4", "z2", "z0", "a"})));
    BOOST_CHECK(read(redis_command_id::zrangebylex, "mixed", {"[b", "[z2"}) ==
                redis_reply::array({}));
    BOOST_CHECK(read(redis_command_id::zrevrangebylex, "mixed", {"+", "-"}) ==
                redis_reply::array(bulks({"a", "z0", "z2", "z4", "b"})));
    BOOST_CHECK(read(redis_command_id::zrevrangebylex, "mixed", {"[z4", "-", "LIMIT", "1", "2"}) ==
                redis_reply::array(bulks({"z0", "z2"})));
    BOOST_CHECK(read(redis_command_id::zlexcount, "mixed", {"[b", "+"}) == redis_reply::integer(0));
    BOOST_CHECK(read(redis_command_id::zlexcount, "l", {"-", "-"}) == redis_reply::integer(0));
    BOOST_CHECK(read(redis_command_id::zlexcount, "l", {"[c", "(c"}) == redis_reply::integer(0));

    // Missing keys read as empty sets.
    BOOST_CHECK(read(redis_command_id::zcard, "none") == redis_reply::integer(0));
    BOOST_CHECK(read(redis_command_id::zrange, "none", {"0", "-1"}) == redis_reply::array({}));
    BOOST_CHECK(read(redis_command_id::zscore, "none", {"a"}) == redis_reply::null());
    BOOST_CHECK(read(redis_command_id::zrandmember, "none") == redis_reply::null());
    BOOST_CHECK(read(redis_command_id::zrandmember, "none", {"3"}) == redis_reply::array({}));

    // ZRANDMEMBER: a positive count picks distinct members, a negative one
    // may repeat.
    BOOST_CHECK(read(redis_command_id::zrandmember, "z", {"10"}) ==
                redis_reply::array(bulks({"b", "d", "a", "c"})));
    const auto some = read(redis_command_id::zrandmember, "z", {"3", "WITHSCORES"});
    BOOST_REQUIRE_EQUAL(some._elements.size(), 3U);
    BOOST_CHECK(some._elements[0]._elements.size() == 2U);
    BOOST_CHECK(read(redis_command_id::zrandmember, "z", {"-7"})._elements.size() == 7U);
}

BOOST_FIXTURE_TEST_CASE(read_arguments_are_checked_as_redis_orders_them, fixture) {
    BOOST_CHECK(read(redis_command_id::zrange, "z", {"0", "1", "LIMIT", "0", "1"}) ==
                error("ERR syntax error, LIMIT is only supported in combination with either "
                      "BYSCORE or BYLEX"));
    // Redis's test is `limit != -1`.
    BOOST_CHECK(read(redis_command_id::zrange, "z", {"0", "1", "LIMIT", "0", "-1"}) ==
                redis_reply::array({}));
    BOOST_CHECK(read(redis_command_id::zrange, "z", {"a", "b", "BYLEX", "WITHSCORES"}) ==
                error("ERR syntax error, WITHSCORES not supported in combination with BYLEX"));
    BOOST_CHECK(read(redis_command_id::zrangebylex, "z", {"a", "b"}) ==
                error("ERR min or max not valid string range item"));
    BOOST_CHECK(read(redis_command_id::zrangebyscore, "z", {"a", "b"}) ==
                error("ERR min or max is not a float"));
    BOOST_CHECK(read(redis_command_id::zrange, "z", {"x", "1"}) ==
                error("ERR value is not an integer or out of range"));
    BOOST_CHECK(read(redis_command_id::zrange, "z", {"0", "1", "REV", "REV"}) ==
                error("ERR syntax error"));
    BOOST_CHECK(read(redis_command_id::zrangebyscore, "z", {"0", "1", "BYSCORE"}) ==
                error("ERR syntax error"));
    BOOST_CHECK(read(redis_command_id::zrank, "z", {"a", "WITHSCORES"}) ==
                error("ERR syntax error"));
    BOOST_CHECK(read(redis_command_id::zrandmember, "z", {"1", "WITHSCORE"}) ==
                error("ERR syntax error"));
    BOOST_CHECK(read(redis_command_id::zrandmember, "z", {"-9223372036854775808"}) ==
                error("ERR value is out of range"));
    BOOST_CHECK(read(redis_command_id::zrandmember, "z", {"9223372036854775807", "WITHSCORES"}) ==
                error("ERR value is out of range"));

    // Score bounds take strtod's leniency; scores do not.
    using redis_zset_detail::parse_score;
    using redis_zset_detail::parse_score_bound;
    BOOST_CHECK(parse_score("0x10") == std::optional<double>(16));
    BOOST_CHECK(parse_score("+inf") ==
                std::optional<double>(std::numeric_limits<double>::infinity()));
    BOOST_CHECK(parse_score("infinity").has_value());
    BOOST_CHECK(!parse_score("nan"));
    BOOST_CHECK(!parse_score(" 1"));
    BOOST_CHECK(!parse_score("1 "));
    BOOST_CHECK(!parse_score("1e400"));
    BOOST_CHECK(!parse_score("1e-400"));
    BOOST_CHECK(!parse_score(""));
    BOOST_CHECK(parse_score_bound("(1.5").has_value());
    // strtod reads nothing from "" and stops at its end, so Redis takes
    // "(" as (0 and "" as 0.
    BOOST_CHECK(parse_score_bound("(").has_value());
    BOOST_CHECK(parse_score_bound("").has_value());
    BOOST_CHECK(!parse_score_bound("[").has_value());
    BOOST_CHECK(!parse_score_bound("nan").has_value());
}

BOOST_FIXTURE_TEST_CASE(removals_and_pops, fixture) {
    BOOST_CHECK(zadd("z", 0, {{2, "b"}, {4, "d"}, {6.5, "a"}, {7, "c"}}) ==
                redis_reply::integer(4));
    BOOST_CHECK(exec(redis_command_id::zrem, {"z", "a", "nope"}) == redis_reply::integer(1));
    BOOST_CHECK(exec(redis_command_id::zpopmin, {"z", "2"}) ==
                redis_reply::array({pair("b", "2"), pair("d", "4")}));
    // With no count, one flat pair.
    BOOST_CHECK(exec(redis_command_id::zpopmax, {"z", "-1"}) ==
                redis_reply::array({redis_reply::bulk("c"), score("7")}));
    BOOST_CHECK(sm.lookup("z") == nullptr);
    BOOST_CHECK(exec(redis_command_id::zpopmax, {"z", "-1"}) == redis_reply::array({}));
    BOOST_CHECK(exec(redis_command_id::zpopmin, {"z", "3"}) == redis_reply::array({}));

    BOOST_CHECK(zadd("l", 0, {{0, "a"}, {0, "b"}, {0, "c"}, {0, "d"}, {0, "e"}}) ==
                redis_reply::integer(5));
    BOOST_CHECK(exec(redis_command_id::zremrangebylex, {"l", "-", "[b"}) ==
                redis_reply::integer(2));
    BOOST_CHECK(exec(redis_command_id::zremrangebyrank, {"l", "0", "0"}) ==
                redis_reply::integer(1));
    BOOST_CHECK(exec(redis_command_id::zremrangebyrank, {"l", "5", "9"}) ==
                redis_reply::integer(0));
    const auto bound = [](const char* text) {
        return redis_zset_detail::bound_arg(*redis_zset_detail::parse_score_bound(text));
    };
    BOOST_CHECK(exec(redis_command_id::zremrangebyscore, {"l", bound("-inf"), bound("(0")}) ==
                redis_reply::integer(0));
    BOOST_CHECK(exec(redis_command_id::zremrangebyscore, {"l", bound("-inf"), bound("(1")}) ==
                redis_reply::integer(2));
    BOOST_CHECK(sm.lookup("l") == nullptr);
    BOOST_CHECK_EQUAL(sm.approximate_size_bytes(), recount());
}

BOOST_FIXTURE_TEST_CASE(negative_zero_follows_the_encoding, fixture) {
    // Redis 7.2+ keeps an integral listpack score as an integer, so -0
    // comes back as 0 while the set is small, and as -0 in a skiplist.
    BOOST_CHECK(zadd("m", 0, {{0, "x"}, {-0.0, "y"}}) == redis_reply::integer(2));
    BOOST_CHECK(read(redis_command_id::zscore, "m", {"y"}) == score("0"));
    const std::string long_member(65, 'q');
    BOOST_CHECK(zadd("big", 0, {{1, long_member}, {-0.0, "y"}}) == redis_reply::integer(2));
    BOOST_CHECK(read(redis_command_id::object, "big", {"ENCODING"}) ==
                redis_reply::bulk("skiplist"));
    BOOST_CHECK(read(redis_command_id::zscore, "big", {"y"}) == score("-0"));
    // -0 and 0 are the same score, so neither form is an update.
    BOOST_CHECK(zadd("big", k_ch, {{0, "y"}}) == redis_reply::integer(0));
    BOOST_CHECK(read(redis_command_id::zscore, "big", {"y"}) == score("-0"));
}

BOOST_FIXTURE_TEST_CASE(types_limits_expiry_and_the_immutable_rule, fixture) {
    const redis_reply wrongtype = redis_reply::error(std::string(k_redis_wrongtype));
    const redis_reply conflict = redis_reply::error("ERR value conflict for an existing key");
    BOOST_CHECK(exec(redis_command_id::set, {"str", "v"}) == redis_reply::simple("OK"));
    BOOST_CHECK(zadd("str", 0, {{1, "a"}}) == wrongtype);
    BOOST_CHECK(exec(redis_command_id::zrem, {"str", "a"}) == wrongtype);
    BOOST_CHECK(exec(redis_command_id::zpopmin, {"str", "-1"}) == wrongtype);
    BOOST_CHECK(read(redis_command_id::zrange, "str", {"0", "-1"}) == wrongtype);
    BOOST_CHECK(zadd("z", 0, {{1, "a"}}) == redis_reply::integer(1));
    BOOST_CHECK(read(redis_command_id::get, "z") == wrongtype);
    BOOST_CHECK(read(redis_command_id::smembers, "z") == wrongtype);
    BOOST_CHECK(exec(redis_command_id::zadd, {"z", "1000", "1", "0", score_arg(2), "b"}) ==
                redis_reply::error("ERR collection exceeds the configured maximum of 1 elements"));
    BOOST_CHECK(exec(redis_command_id::zadd, {"z", "10", "100", "0", score_arg(2), "b"}) ==
                redis_reply::error("ERR collection exceeds the configured maximum of 10 bytes"));

    BOOST_CHECK(exec(redis_command_id::pexpireat, {"z", "2000"}) == redis_reply::integer(1));
    BOOST_CHECK(read(redis_command_id::zcard, "z", {}, 1999) == redis_reply::integer(1));
    BOOST_CHECK(read(redis_command_id::zcard, "z", {}, 2000) == redis_reply::integer(0));
    BOOST_CHECK(exec(redis_command_id::zadd, zadd_args("z", 0, {{5, "b"}}), 2500) ==
                redis_reply::integer(1));
    BOOST_CHECK(read(redis_command_id::zrange, "z", {"0", "-1"}, 2500) ==
                redis_reply::array(bulks({"b"})));
    BOOST_CHECK(read(redis_command_id::pttl, "z", {}, 2500) == redis_reply::integer(-1));

    const auto rule = redis_kv_exec_policy::immutable_rule;
    BOOST_CHECK(exec(redis_command_id::zadd, zadd_args("t", 0, {{1, "a"}}), 1000, rule) ==
                redis_reply::integer(1));
    // Writing what is already there is no change.
    BOOST_CHECK(exec(redis_command_id::zadd, zadd_args("t", 0, {{1, "a"}}), 1000, rule) ==
                redis_reply::integer(0));
    BOOST_CHECK(exec(redis_command_id::zadd, zadd_args("t", 0, {{2, "a"}}), 1000, rule) ==
                conflict);
    BOOST_CHECK(exec(redis_command_id::zrem, {"t", "a"}, 1000, rule) == conflict);
    BOOST_CHECK(exec(redis_command_id::zrem, {"t", "z"}, 1000, rule) == redis_reply::integer(0));
    BOOST_CHECK(exec(redis_command_id::zpopmin, {"t", "1"}, 1000, rule) == conflict);
    BOOST_CHECK(exec(redis_command_id::zadd, zadd_args("t", 0, {{2, "a"}}), 1000, rule,
                     std::byte{0x01}) == redis_reply::integer(0));
    BOOST_CHECK(read(redis_command_id::zscore, "t", {"a"}) == score("2"));

    // Malformed normal forms never reach a client, but apply() refuses them.
    BOOST_CHECK(exec(redis_command_id::zadd, {"q", k_max_bytes, k_max_count, "0", "1.5", "m"}) ==
                error("ERR syntax error"));
    BOOST_CHECK(exec(redis_command_id::zadd,
                     {"q", k_max_bytes, k_max_count, "32", score_arg(1), "m", score_arg(2), "n"}) ==
                error("ERR syntax error"));
}

BOOST_AUTO_TEST_CASE(zset_records_wait_for_level_8) {
    sm_type sm;
    std::uint64_t index = 0;
    (void)sm.apply(encode_redis_kv_command(redis_kv_format_gate_command{"", 7}), ++index);
    const auto result =
        sm.apply(make_exec(redis_command_id::zadd, zadd_args("z", 0, {{1, "a"}}), 1000), ++index);
    const auto refused = redis_v3_apply_result(redis_v3_apply_status::refused_before_gate);
    BOOST_CHECK(result == refused);
    // Nor can a whole sorted set arrive by KYTHIRA.INSTALL, RESTORE or
    // KYTHIRA.LOAD, while the other types still do.
    const auto one = score_arg(1);
    BOOST_CHECK(
        sm.apply(make_exec(redis_command_id::kythira_install, {"z", "zset", "0", "a", one}, 1000),
                 ++index) == refused);
    BOOST_CHECK(
        sm.apply(make_exec(redis_command_id::restore, {"z", "-", "0", "zset", "a", one}, 1000),
                 ++index) == refused);
    BOOST_CHECK(
        sm.apply(make_exec(redis_command_id::kythira_load,
                           {"R", "s", "0", "set", "1", "m", "z", "0", "zset", "2", "a", one}, 1000),
                 ++index) == refused);
    BOOST_CHECK(sm.lookup("z") == nullptr);
    BOOST_CHECK(sm.lookup("s") == nullptr);
    BOOST_CHECK(
        decode_redis_reply(sm.apply(
            make_exec(redis_command_id::kythira_load, {"R", "s", "0", "set", "1", "m"}, 1000),
            ++index)) == redis_reply::array({redis_reply::simple("OK")}));
    // At level 8 they install.
    (void)sm.apply(encode_redis_kv_command(redis_kv_format_gate_command{"", k_redis_zset_level}),
                   ++index);
    BOOST_CHECK(decode_redis_reply(sm.apply(make_exec(redis_command_id::kythira_install,
                                                      {"z", "zset", "0", "a", one}, 1000),
                                            ++index)) == redis_reply::simple("OK"));
    BOOST_CHECK(sm.evaluate_read(redis_command_id::zscore, "z", std::vector<std::string>{"a"},
                                 1000) == score("1"));
}

BOOST_FIXTURE_TEST_CASE(zsets_round_trip_through_snapshots_and_splits, fixture) {
    std::vector<std::pair<double, std::string>> pairs;
    for (int i = 0; i < 600; ++i) {
        pairs.emplace_back((i * 7919) % 97 / 4.0, "m" + std::to_string(i));
    }
    pairs.emplace_back(-0.0, "negzero");
    BOOST_CHECK(zadd("big", 0, pairs) == redis_reply::integer(601));
    BOOST_CHECK(zadd("z", 0, {{1.25, "x"}}) == redis_reply::integer(1));
    BOOST_CHECK(exec(redis_command_id::pexpireat, {"z", "9000"}) == redis_reply::integer(1));
    const auto whole = sm.get_state();
    sm_type copy;
    copy.restore_from_snapshot(whole, 1);
    BOOST_CHECK(copy.get_state() == whole);
    BOOST_CHECK_EQUAL(copy.approximate_size_bytes(), sm.approximate_size_bytes());
    BOOST_CHECK(copy.evaluate_read(redis_command_id::zscore, "big",
                                   std::vector<std::string>{"negzero"}, 1000) == score("-0"));
    BOOST_CHECK(copy.evaluate_read(redis_command_id::zrange, "big",
                                   std::vector<std::string>{"0", "-1", "WITHSCORES"}, 1000) ==
                sm.evaluate_read(redis_command_id::zrange, "big",
                                 std::vector<std::string>{"0", "-1", "WITHSCORES"}, 1000));
    const auto parts = sm.split_state({"m"});
    sm_type left;
    left.restore_from_snapshot(parts[0], 1);
    left.absorb(parts[1], shard_range<std::string>{"m", std::nullopt});
    BOOST_CHECK(left.get_state() == whole);
    BOOST_CHECK(left.evaluate_read(redis_command_id::zscore, "z", std::vector<std::string>{"x"},
                                   1000) == score("1.25"));
}

// ---- the multi-key commands (task 37, second part) -----------------------

namespace {

/// Builds a client command's record as the gateway does and applies it.
auto client_write(fixture& f, std::vector<std::string> argv) -> redis_reply {
    const auto* info = find_redis_command(resp_to_upper(argv[0]));
    BOOST_REQUIRE(info != nullptr);
    const auto id = static_cast<redis_command_id>(info->id);
    std::string lower = argv[0];
    std::ranges::transform(lower, lower.begin(),
                           [](unsigned char ch) { return static_cast<char>(std::tolower(ch)); });
    auto built = redis_zset_detail::is_zset_write(id)
                     ? redis_zset_detail::write_args(id, argv, 1000000, 1000)
                     : redis_zset_detail::multi_key_write_args(id, argv, lower, 1000000, 1000);
    if (auto* refusal = std::get_if<redis_reply>(&built)) {
        return *refusal;
    }
    return f.exec(id, std::get<std::vector<std::string>>(std::move(built)));
}

/// `ZUNION`, `ZINTER`, `ZDIFF` or `ZINTERCARD` over the fixture's keys, as
/// the gateway combines what it read.
auto client_combine(fixture& f, std::vector<std::string> argv) -> redis_reply {
    using namespace redis_zset_detail;
    const auto* info = find_redis_command(resp_to_upper(argv[0]));
    BOOST_REQUIRE(info != nullptr);
    const auto id = static_cast<redis_command_id>(info->id);
    std::string lower = argv[0];
    std::ranges::transform(lower, lower.begin(),
                           [](unsigned char ch) { return static_cast<char>(std::tolower(ch)); });
    auto parsed = parse_combine(id, std::span<const std::string>(argv).subspan(1), lower);
    if (auto* refusal = std::get_if<redis_reply>(&parsed)) {
        return *refusal;
    }
    const auto& q = std::get<combine_query>(parsed);
    std::vector<sm_type::entry_handle> held;
    std::vector<zset_operand> src;
    for (std::size_t k = 0; k < q._keys.size(); ++k) {
        auto e = f.sm.lookup(q._keys[k]);
        zset_operand o;
        o._weight = q._weights[k];
        if (e) {
            if (e->_type == redis_value_type::zset) {
                o._zset = e->_zset.get();
            } else if (e->_type == redis_value_type::set) {
                o._set = e->_set.get();
            } else {
                return redis_reply::error(std::string(k_redis_wrongtype));
            }
        }
        held.push_back(std::move(e));
        src.push_back(o);
    }
    return combine_reply(q, id, zset_combine(q._op, std::move(src), q._how, q._limit));
}

auto pairs_of(std::initializer_list<std::pair<const char*, const char*>> items) -> redis_reply {
    std::vector<redis_reply> out;
    for (const auto& [m, s] : items) {
        out.push_back(pair(m, s));
    }
    return redis_reply::array(std::move(out));
}

auto whole(fixture& f, const std::string& key) -> redis_reply {
    return f.read(redis_command_id::zrange, key, {"0", "-1", "WITHSCORES"});
}

const redis_reply k_wrongtype = redis_reply::error(std::string(k_redis_wrongtype));

}  // namespace

BOOST_FIXTURE_TEST_CASE(store_operations_as_redis_computes_them, fixture) {
    BOOST_CHECK(client_write(*this, {"ZADD", "a", "1", "x", "2", "y", "3", "z"}) ==
                redis_reply::integer(3));
    BOOST_CHECK(client_write(*this, {"ZADD", "b", "4", "y", "5", "z", "6", "w"}) ==
                redis_reply::integer(3));
    BOOST_CHECK(exec(redis_command_id::sadd, {"s", k_max_bytes, k_max_count, "y", "q"}) ==
                redis_reply::integer(2));
    BOOST_CHECK(exec(redis_command_id::rpush, {"l", k_max_bytes, k_max_count, "v"}) ==
                redis_reply::integer(1));

    BOOST_CHECK(client_write(*this, {"ZUNIONSTORE", "d", "2", "a", "b"}) ==
                redis_reply::integer(4));
    BOOST_CHECK(whole(*this, "d") == pairs_of({{"x", "1"}, {"w", "6"}, {"y", "6"}, {"z", "8"}}));
    BOOST_CHECK(client_write(*this, {"ZUNIONSTORE", "d", "2", "a", "b", "WEIGHTS", "2", "3",
                                     "AGGREGATE", "MAX"}) == redis_reply::integer(4));
    BOOST_CHECK(whole(*this, "d") == pairs_of({{"x", "2"}, {"y", "12"}, {"z", "15"}, {"w", "18"}}));
    // A plain set takes part with every member scored 1.
    BOOST_CHECK(client_write(*this, {"ZINTERSTORE", "d", "3", "a", "b", "s"}) ==
                redis_reply::integer(1));
    BOOST_CHECK(whole(*this, "d") == pairs_of({{"y", "7"}}));
    BOOST_CHECK(client_write(*this, {"ZINTERSTORE", "d", "2", "a", "b", "AGGREGATE", "MIN"}) ==
                redis_reply::integer(2));
    BOOST_CHECK(whole(*this, "d") == pairs_of({{"y", "2"}, {"z", "3"}}));
    BOOST_CHECK(client_write(*this, {"ZDIFFSTORE", "d", "2", "a", "b"}) == redis_reply::integer(1));
    BOOST_CHECK(whole(*this, "d") == pairs_of({{"x", "1"}}));
    BOOST_CHECK(client_write(*this, {"ZDIFFSTORE", "d", "2", "a", "nosuch"}) ==
                redis_reply::integer(3));
    // An empty result deletes the destination.
    BOOST_CHECK(client_write(*this, {"ZDIFFSTORE", "d", "2", "nosuch", "a"}) ==
                redis_reply::integer(0));
    BOOST_CHECK(sm.lookup("d") == nullptr);
    // The destination is replaced whatever it held; a source must not be
    // another type.
    BOOST_CHECK(client_write(*this, {"ZUNIONSTORE", "l", "1", "a"}) == redis_reply::integer(3));
    BOOST_CHECK(sm.lookup("l")->_type == redis_value_type::zset);
    BOOST_CHECK(exec(redis_command_id::rpush, {"l2", k_max_bytes, k_max_count, "v"}) ==
                redis_reply::integer(1));
    BOOST_CHECK(client_write(*this, {"ZUNIONSTORE", "d", "2", "a", "l2"}) == k_wrongtype);
    // -0 weights: stored as 0 in a listpack-sized result.
    BOOST_CHECK(client_write(*this, {"ZUNIONSTORE", "nz", "1", "a", "WEIGHTS", "-0"}) ==
                redis_reply::integer(3));
    BOOST_CHECK(whole(*this, "nz") == pairs_of({{"x", "0"}, {"y", "0"}, {"z", "0"}}));
    // A source may be the destination.
    BOOST_CHECK(client_write(*this, {"ZUNIONSTORE", "a", "2", "a", "a"}) ==
                redis_reply::integer(3));
    BOOST_CHECK(whole(*this, "a") == pairs_of({{"x", "2"}, {"y", "4"}, {"z", "6"}}));
}

BOOST_FIXTURE_TEST_CASE(set_operation_arguments_are_checked_as_redis_orders_them, fixture) {
    const auto syntax = error("ERR syntax error");
    BOOST_CHECK(client_write(*this, {"ZUNIONSTORE", "d", "0", "a"}) ==
                error("ERR at least 1 input key is needed for 'zunionstore' command"));
    BOOST_CHECK(client_combine(*this, {"ZUNION", "0", "a"}) ==
                error("ERR at least 1 input key is needed for 'zunion' command"));
    BOOST_CHECK(client_combine(*this, {"ZUNION", "-1", "a"}) ==
                error("ERR at least 1 input key is needed for 'zunion' command"));
    BOOST_CHECK(client_combine(*this, {"ZUNION", "3", "a", "b"}) == syntax);
    BOOST_CHECK(client_combine(*this, {"ZUNION", "x", "a"}) ==
                error("ERR value is not an integer or out of range"));
    BOOST_CHECK(client_combine(*this, {"ZUNION", "2", "a", "b", "WEIGHTS", "1"}) == syntax);
    BOOST_CHECK(client_combine(*this, {"ZUNION", "2", "a", "b", "WEIGHTS", "1", "x"}) ==
                error("ERR weight value is not a float"));
    BOOST_CHECK(client_combine(*this, {"ZUNION", "1", "a", "WEIGHTS", "nan"}) ==
                error("ERR weight value is not a float"));
    BOOST_CHECK(client_combine(*this, {"ZUNION", "1", "a", "WEIGHTS", "1e999"}) ==
                error("ERR weight value is not a float"));
    BOOST_CHECK(client_combine(*this, {"ZUNION", "2", "a", "b", "AGGREGATE", "foo"}) == syntax);
    BOOST_CHECK(client_combine(*this, {"ZUNION", "1", "a", "WEIGHTS"}) == syntax);
    BOOST_CHECK(client_combine(*this, {"ZUNION", "1", "a", "AGGREGATE"}) == syntax);
    BOOST_CHECK(client_write(*this, {"ZUNIONSTORE", "d", "2", "a", "b", "WITHSCORES"}) == syntax);
    BOOST_CHECK(client_write(*this, {"ZDIFFSTORE", "d", "1", "a", "WITHSCORES"}) == syntax);
    BOOST_CHECK(client_combine(*this, {"ZDIFF", "2", "a", "b", "WEIGHTS", "1", "2"}) == syntax);
    BOOST_CHECK(client_combine(*this, {"ZDIFF", "2", "a", "b", "AGGREGATE", "MAX"}) == syntax);
    BOOST_CHECK(client_combine(*this, {"ZINTERCARD", "0", "a"}) ==
                error("ERR at least 1 input key is needed for 'zintercard' command"));
    BOOST_CHECK(client_combine(*this, {"ZINTERCARD", "x", "a"}) ==
                error("ERR value is not an integer or out of range"));
    BOOST_CHECK(client_combine(*this, {"ZINTERCARD", "3", "a", "b"}) == syntax);
    BOOST_CHECK(client_combine(*this, {"ZINTERCARD", "2", "a", "b", "LIMIT", "-1"}) ==
                error("ERR LIMIT can't be negative"));
    BOOST_CHECK(client_combine(*this, {"ZINTERCARD", "1", "a", "LIMIT", "x"}) ==
                error("ERR LIMIT can't be negative"));
    BOOST_CHECK(client_combine(*this, {"ZINTERCARD", "1", "a", "LIMIT"}) == syntax);
    BOOST_CHECK(client_combine(*this, {"ZINTERCARD", "1", "a", "FOO"}) == syntax);
    BOOST_CHECK(client_write(*this, {"ZRANGESTORE", "d", "b", "0", "-1", "WITHSCORES"}) == syntax);
    BOOST_CHECK(client_write(*this, {"ZRANGESTORE", "d", "b", "0", "-1", "LIMIT", "1", "1"}) ==
                error("ERR syntax error, LIMIT is only supported in combination with either "
                      "BYSCORE or BYLEX"));
    BOOST_CHECK(client_write(*this, {"ZMPOP", "0", "a", "MIN"}) ==
                error("ERR numkeys should be greater than 0"));
    BOOST_CHECK(client_write(*this, {"ZMPOP", "x", "a", "MIN"}) ==
                error("ERR numkeys should be greater than 0"));
    BOOST_CHECK(client_write(*this, {"ZMPOP", "2", "a", "MIN"}) == syntax);
    BOOST_CHECK(client_write(*this, {"ZMPOP", "1", "a", "FOO"}) == syntax);
    for (const char* bad : {"0", "-1", "x"}) {
        BOOST_CHECK(client_write(*this, {"ZMPOP", "1", "a", "MIN", "COUNT", bad}) ==
                    error("ERR count should be greater than 0"));
    }
    BOOST_CHECK(client_write(*this, {"ZMPOP", "1", "a", "MIN", "COUNT", "1", "COUNT", "2"}) ==
                syntax);
}

BOOST_FIXTURE_TEST_CASE(set_operation_reads_and_their_scores, fixture) {
    BOOST_CHECK(client_write(*this, {"ZADD", "a", "1", "x", "2", "y", "3", "z"}) ==
                redis_reply::integer(3));
    BOOST_CHECK(client_write(*this, {"ZADD", "b", "4", "y", "5", "z", "6", "w"}) ==
                redis_reply::integer(3));
    BOOST_CHECK(exec(redis_command_id::rpush, {"l", k_max_bytes, k_max_count, "v"}) ==
                redis_reply::integer(1));
    BOOST_CHECK(client_combine(*this, {"ZUNION", "2", "a", "b", "WITHSCORES"}) ==
                pairs_of({{"x", "1"}, {"w", "6"}, {"y", "6"}, {"z", "8"}}));
    BOOST_CHECK(client_combine(*this, {"ZINTER", "2", "a", "b"}) ==
                redis_reply::array(bulks({"y", "z"})));
    BOOST_CHECK(client_combine(*this, {"ZDIFF", "2", "a", "b", "WITHSCORES"}) ==
                pairs_of({{"x", "1"}}));
    BOOST_CHECK(client_combine(*this, {"ZDIFF", "1", "a", "WITHSCORES", "WITHSCORES"}) ==
                pairs_of({{"x", "1"}, {"y", "2"}, {"z", "3"}}));
    BOOST_CHECK(
        client_combine(*this, {"ZUNION", "1", "a", "WEIGHTS", "2", "WEIGHTS", "3", "WITHSCORES"}) ==
        pairs_of({{"x", "3"}, {"y", "6"}, {"z", "9"}}));
    BOOST_CHECK(client_combine(*this, {"ZUNION", "2", "a", "l"}) == k_wrongtype);
    BOOST_CHECK(client_combine(*this, {"ZINTER", "2", "a", "nosuch"}) == redis_reply::array({}));
    BOOST_CHECK(client_combine(*this, {"ZINTERCARD", "2", "a", "b"}) == redis_reply::integer(2));
    BOOST_CHECK(client_combine(*this, {"ZINTERCARD", "2", "a", "b", "LIMIT", "1"}) ==
                redis_reply::integer(1));
    BOOST_CHECK(client_combine(*this, {"ZINTERCARD", "1", "a", "LIMIT", "1", "LIMIT", "0"}) ==
                redis_reply::integer(3));
    // Infinity times 0 counts 0; opposite infinities sum to 0; -0 prints.
    BOOST_CHECK(
        client_combine(*this, {"ZUNION", "2", "a", "b", "WEIGHTS", "inf", "-inf", "WITHSCORES"}) ==
        pairs_of({{"w", "-inf"}, {"y", "0"}, {"z", "0"}, {"x", "inf"}}));
    BOOST_CHECK(
        client_combine(*this, {"ZUNION", "2", "a", "b", "WEIGHTS", "inf", "0", "WITHSCORES"}) ==
        pairs_of({{"w", "0"}, {"x", "inf"}, {"y", "inf"}, {"z", "inf"}}));
    BOOST_CHECK(client_combine(*this, {"ZUNION", "1", "a", "WEIGHTS", "-0", "WITHSCORES"}) ==
                pairs_of({{"x", "-0"}, {"y", "-0"}, {"z", "-0"}}));
    // Inputs are taken smallest first, which decides the floating-point
    // sum: (1e16 + -1e16) + 1, whatever order the keys are named in.
    BOOST_CHECK(client_write(*this, {"ZADD", "A", "1e16", "m"}) == redis_reply::integer(1));
    BOOST_CHECK(client_write(*this, {"ZADD", "B", "1", "m", "2", "p", "3", "q"}) ==
                redis_reply::integer(3));
    BOOST_CHECK(client_write(*this, {"ZADD", "C", "-1e16", "m", "5", "r"}) ==
                redis_reply::integer(2));
    for (const auto& order : {std::vector<std::string>{"A", "B", "C"}, {"B", "A", "C"}}) {
        std::vector<std::string> argv{"ZINTER", "3"};
        argv.insert(argv.end(), order.begin(), order.end());
        argv.emplace_back("WITHSCORES");
        BOOST_CHECK(client_combine(*this, argv) == pairs_of({{"m", "1"}}));
        argv[0] = "ZUNION";
        BOOST_CHECK(client_combine(*this, argv) ==
                    pairs_of({{"m", "1"}, {"p", "2"}, {"q", "3"}, {"r", "5"}}));
    }
}

BOOST_FIXTURE_TEST_CASE(range_store_and_multi_pop, fixture) {
    BOOST_CHECK(client_write(*this, {"ZADD", "b", "1", "m", "2", "p", "3", "q"}) ==
                redis_reply::integer(3));
    BOOST_CHECK(exec(redis_command_id::sadd, {"s", k_max_bytes, k_max_count, "x"}) ==
                redis_reply::integer(1));
    BOOST_CHECK(client_write(*this, {"ZRANGESTORE", "dst", "b", "0", "-1"}) ==
                redis_reply::integer(3));
    BOOST_CHECK(whole(*this, "dst") == pairs_of({{"m", "1"}, {"p", "2"}, {"q", "3"}}));
    BOOST_CHECK(client_write(*this, {"ZRANGESTORE", "dst", "b", "1", "2", "BYSCORE", "REV"}) ==
                redis_reply::integer(0));
    BOOST_CHECK(client_write(*this, {"ZRANGESTORE", "dst", "b", "2", "1", "BYSCORE", "REV"}) ==
                redis_reply::integer(2));
    BOOST_CHECK(whole(*this, "dst") == pairs_of({{"m", "1"}, {"p", "2"}}));
    BOOST_CHECK(client_write(*this, {"ZRANGESTORE", "dst", "nosuch", "0", "-1"}) ==
                redis_reply::integer(0));
    BOOST_CHECK(sm.lookup("dst") == nullptr);
    BOOST_CHECK(client_write(*this, {"ZRANGESTORE", "dst", "s", "0", "-1"}) == k_wrongtype);
    BOOST_CHECK(client_write(*this, {"ZRANGESTORE", "dst", "b", "[a", "[z", "BYLEX", "LIMIT", "1",
                                     "1"}) == redis_reply::integer(1));
    BOOST_CHECK(whole(*this, "dst") == pairs_of({{"p", "2"}}));
    BOOST_CHECK(client_write(*this, {"ZRANGESTORE", "dst", "b", "(1", "+inf", "BYSCORE"}) ==
                redis_reply::integer(2));
    BOOST_CHECK(whole(*this, "dst") == pairs_of({{"p", "2"}, {"q", "3"}}));

    BOOST_CHECK(client_write(*this, {"ZADD", "a", "1", "x", "2", "y", "3", "z"}) ==
                redis_reply::integer(3));
    BOOST_CHECK(client_write(*this, {"ZMPOP", "2", "nosuch", "a", "MIN"}) ==
                redis_reply::array({redis_reply::bulk("a"), pairs_of({{"x", "1"}})}));
    BOOST_CHECK(client_write(*this, {"ZMPOP", "2", "nosuch", "a", "MAX", "COUNT", "5"}) ==
                redis_reply::array({redis_reply::bulk("a"), pairs_of({{"z", "3"}, {"y", "2"}})}));
    BOOST_CHECK(sm.lookup("a") == nullptr);
    BOOST_CHECK(client_write(*this, {"ZMPOP", "1", "nosuch", "MIN"}) == redis_reply::null_array());
    BOOST_CHECK(client_write(*this, {"ZMPOP", "1", "s", "MIN"}) == k_wrongtype);
}

BOOST_AUTO_TEST_CASE(two_replicas_agree_with_a_model, *boost::unit_test::timeout(120)) {
    std::mt19937_64 rng{20261231};
    sm_type one;
    sm_type two;
    std::uint64_t index = 0;
    const auto raw = [&](const std::vector<std::byte>& entry) {
        ++index;
        const auto result = one.apply(entry, index);
        BOOST_REQUIRE(result == two.apply(entry, index));
        return result;
    };
    const auto both = [&](const std::vector<std::byte>& entry) {
        return decode_redis_reply(raw(entry));
    };
    (void)raw(encode_redis_kv_command(redis_kv_format_gate_command{"", 3}));
    (void)raw(encode_redis_kv_command(redis_kv_format_gate_command{"", k_redis_zset_level}));
    const auto pick = [&](std::size_t n) {
        return std::uniform_int_distribution<std::size_t>(0, n - 1)(rng);
    };
    // The model: member -> score for one key, ordered by (score, member)
    // when compared.
    std::map<std::string, double> model;
    const auto member = [&] { return "m" + std::to_string(pick(300)); };
    const auto ordered = [&] {
        std::vector<std::pair<double, std::string>> v;
        for (const auto& [m, s] : model) {
            v.emplace_back(s, m);
        }
        std::ranges::sort(v);
        return v;
    };
    for (int step = 0; step < 6000; ++step) {
        switch (pick(5)) {
            case 0:
            case 1: {
                std::vector<std::pair<double, std::string>> pairs;
                for (std::size_t i = 0, n = 1 + pick(6); i < n; ++i) {
                    pairs.emplace_back(static_cast<double>(pick(40)) / 2.0, member());
                }
                std::int64_t added = 0;
                for (const auto& [s, m] : pairs) {
                    added += model.contains(m) ? 0 : 1;
                    model[m] = s;
                }
                const auto r =
                    both(make_exec(redis_command_id::zadd, zadd_args("k", 0, pairs), 1000));
                BOOST_REQUIRE(r == redis_reply::integer(added));
                break;
            }
            case 2: {
                const auto m = member();
                const auto r = both(make_exec(redis_command_id::zrem, {"k", m}, 1000));
                BOOST_REQUIRE(r == redis_reply::integer(model.erase(m) != 0 ? 1 : 0));
                break;
            }
            case 3: {
                const auto n = pick(4);
                const auto r =
                    both(make_exec(redis_command_id::zpopmin, {"k", std::to_string(n)}, 1000));
                const auto v = ordered();
                BOOST_REQUIRE_EQUAL(r._elements.size(), std::min(n, v.size()));
                for (std::size_t i = 0; i < r._elements.size(); ++i) {
                    BOOST_REQUIRE(r._elements[i]._elements[0] == redis_reply::bulk(v[i].second));
                    model.erase(v[i].second);
                }
                break;
            }
            default: {
                const auto m = member();
                const auto r =
                    both(make_exec(redis_command_id::zincrby,
                                   {"k", k_max_bytes, k_max_count, score_arg(0.5), m}, 1000));
                model[m] += 0.5;
                BOOST_REQUIRE(r == redis_reply::double_value(redis_double_text(model[m])));
                break;
            }
        }
        if (step % 3 == 0) {
            const auto all =
                one.evaluate_read(redis_command_id::zrange, "k",
                                  std::vector<std::string>{"0", "-1", "WITHSCORES"}, 1000);
            std::vector<std::pair<double, std::string>> got;
            for (const auto& p : all._elements) {
                got.emplace_back(std::stod(p._elements[1]._text), p._elements[0]._text);
            }
            BOOST_REQUIRE(got == ordered());
            BOOST_REQUIRE(
                one.evaluate_read(redis_command_id::zcard, "k", std::vector<std::string>{}, 1000) ==
                redis_reply::integer(static_cast<std::int64_t>(got.size())));
        }
        if (step % 500 == 0) {
            BOOST_REQUIRE(one.get_state() == two.get_state());
            sm_type fresh;
            fresh.restore_from_snapshot(one.get_state(), index);
            BOOST_REQUIRE_EQUAL(fresh.approximate_size_bytes(), one.approximate_size_bytes());
        }
    }
    BOOST_CHECK(one.get_state() == two.get_state());
}
