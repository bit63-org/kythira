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
