// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

/// @file redis_blocking_unit_test.cpp
/// @brief The gateway-free parts of the blocking list commands
///        (.kiro/specs/redis-general-data-types/ task 24): argument parsing
///        and Redis's timeout rules, what an attempt's reply means, a
///        leader's watch table and a front end's FIFO of parked clients.

#define BOOST_TEST_MODULE redis_blocking_unit_test
#include <boost/test/unit_test.hpp>

#include <kythira/redis/redis_blocking.hpp>

#include <chrono>
#include <string>
#include <variant>
#include <vector>

namespace rb = kythira::redis_blocking;
using kythira::redis_command_id;
using namespace std::chrono_literals;

namespace {

auto parsed(redis_command_id id, const std::vector<std::string>& argv) -> rb::request {
    auto r = rb::parse(id, argv);
    BOOST_REQUIRE_MESSAGE(std::holds_alternative<rb::request>(r),
                          (std::holds_alternative<std::string>(r) ? std::get<std::string>(r) : ""));
    return std::get<rb::request>(r);
}

auto refusal(redis_command_id id, const std::vector<std::string>& argv) -> std::string {
    auto r = rb::parse(id, argv);
    BOOST_REQUIRE(std::holds_alternative<std::string>(r));
    return std::get<std::string>(r);
}

auto timeout_of(std::string_view text) -> std::chrono::milliseconds {
    auto t = rb::parse_timeout(text);
    BOOST_REQUIRE(std::holds_alternative<std::chrono::milliseconds>(t));
    return std::get<std::chrono::milliseconds>(t);
}

auto timeout_error(std::string_view text) -> std::string {
    auto t = rb::parse_timeout(text);
    BOOST_REQUIRE(std::holds_alternative<std::string>(t));
    return std::get<std::string>(t);
}

}  // namespace

BOOST_AUTO_TEST_CASE(timeouts_follow_redis) {
    BOOST_CHECK_EQUAL(timeout_of("0").count(), 0);
    BOOST_CHECK_EQUAL(timeout_of("1").count(), 1000);
    BOOST_CHECK_EQUAL(timeout_of("0.5").count(), 500);
    // Rounded up to the millisecond, so a tiny timeout still waits.
    BOOST_CHECK_EQUAL(timeout_of("0.0001").count(), 1);
    BOOST_CHECK_EQUAL(timeout_of("2.0015").count(), 2002);
    BOOST_CHECK_EQUAL(timeout_error("-1"), "ERR timeout is negative");
    BOOST_CHECK_EQUAL(timeout_error("abc"), "ERR timeout is not a float or out of range");
    BOOST_CHECK_EQUAL(timeout_error(""), "ERR timeout is not a float or out of range");
    BOOST_CHECK_EQUAL(timeout_error(" 1"), "ERR timeout is not a float or out of range");
    BOOST_CHECK_EQUAL(timeout_error("1 "), "ERR timeout is not a float or out of range");
    BOOST_CHECK_EQUAL(timeout_error("nan"), "ERR timeout is not a float or out of range");
    BOOST_CHECK_EQUAL(timeout_error("inf"), "ERR timeout is out of range");
    BOOST_CHECK_EQUAL(timeout_error("1e300"), "ERR timeout is out of range");
}

BOOST_AUTO_TEST_CASE(blpop_and_brpop_try_each_key_in_order) {
    auto r = parsed(redis_command_id::blpop, {"BLPOP", "a", "b", "1.5"});
    BOOST_CHECK(r._wrap_key);
    BOOST_CHECK(r._null_array);
    BOOST_CHECK_EQUAL(r._timeout.count(), 1500);
    BOOST_REQUIRE_EQUAL(r._attempts.size(), 2U);
    BOOST_CHECK((r._attempts[0] == std::vector<std::string>{"LPOP", "a"}));
    BOOST_CHECK((r._attempts[1] == std::vector<std::string>{"LPOP", "b"}));
    BOOST_CHECK((r._keys == std::vector<std::string>{"a", "b"}));

    auto b = parsed(redis_command_id::brpop, {"BRPOP", "q", "0"});
    BOOST_CHECK((b._attempts[0] == std::vector<std::string>{"RPOP", "q"}));
    BOOST_CHECK_EQUAL(b._timeout.count(), 0);

    BOOST_CHECK_EQUAL(refusal(redis_command_id::blpop, {"BLPOP", "a"}),
                      "ERR wrong number of arguments for 'blpop' command");
    BOOST_CHECK_EQUAL(refusal(redis_command_id::blpop, {"BLPOP", "a", "x"}),
                      "ERR timeout is not a float or out of range");
}

BOOST_AUTO_TEST_CASE(blmove_and_brpoplpush_wait_on_the_source) {
    auto r = parsed(redis_command_id::blmove, {"BLMOVE", "src", "dst", "left", "Right", "0"});
    BOOST_CHECK(!r._wrap_key);
    BOOST_CHECK(!r._null_array);
    BOOST_CHECK(
        (r._attempts[0] == std::vector<std::string>{"LMOVE", "src", "dst", "LEFT", "RIGHT"}));
    BOOST_CHECK((r._keys == std::vector<std::string>{"src"}));
    BOOST_CHECK_EQUAL(refusal(redis_command_id::blmove, {"BLMOVE", "s", "d", "UP", "LEFT", "0"}),
                      "ERR syntax error");
    BOOST_CHECK_EQUAL(refusal(redis_command_id::blmove, {"BLMOVE", "s", "d", "LEFT", "0"}),
                      "ERR wrong number of arguments for 'blmove' command");

    auto p = parsed(redis_command_id::brpoplpush, {"BRPOPLPUSH", "src", "dst", "2"});
    BOOST_CHECK(
        (p._attempts[0] == std::vector<std::string>{"LMOVE", "src", "dst", "RIGHT", "LEFT"}));
    BOOST_CHECK(!p._null_array);
}

BOOST_AUTO_TEST_CASE(blmpop_hands_its_arguments_to_lmpop) {
    auto r =
        parsed(redis_command_id::blmpop, {"BLMPOP", "0.1", "2", "a", "b", "LEFT", "COUNT", "3"});
    BOOST_CHECK_EQUAL(r._timeout.count(), 100);
    BOOST_CHECK(r._null_array);
    BOOST_CHECK(
        (r._attempts[0] == std::vector<std::string>{"LMPOP", "2", "a", "b", "LEFT", "COUNT", "3"}));
    BOOST_CHECK((r._keys == std::vector<std::string>{"a", "b"}));
    // LMPOP answers for a bad numkeys itself; no keys to wait on then.
    auto bad = parsed(redis_command_id::blmpop, {"BLMPOP", "0", "9", "a", "LEFT"});
    BOOST_CHECK(bad._keys.empty());
    BOOST_CHECK_EQUAL(refusal(redis_command_id::blmpop, {"BLMPOP", "-2", "1", "a", "LEFT"}),
                      "ERR timeout is negative");
}

BOOST_AUTO_TEST_CASE(sorted_set_pops_try_their_non_blocking_forms) {
    auto r = parsed(redis_command_id::bzpopmin, {"BZPOPMIN", "a", "b", "0.25"});
    BOOST_CHECK_EQUAL(r._timeout.count(), 250);
    BOOST_CHECK(r._null_array);
    BOOST_CHECK(r._wrap_key && r._splice);
    BOOST_CHECK_EQUAL(r._length, "ZCARD");
    BOOST_CHECK(
        (r._attempts == std::vector<std::vector<std::string>>{{"ZPOPMIN", "a"}, {"ZPOPMIN", "b"}}));
    BOOST_CHECK((r._keys == std::vector<std::string>{"a", "b"}));
    auto mx = parsed(redis_command_id::bzpopmax, {"BZPOPMAX", "a", "0"});
    BOOST_CHECK((mx._attempts[0] == std::vector<std::string>{"ZPOPMAX", "a"}));
    BOOST_CHECK_EQUAL(refusal(redis_command_id::bzpopmin, {"BZPOPMIN", "a"}),
                      "ERR wrong number of arguments for 'bzpopmin' command");
    BOOST_CHECK_EQUAL(refusal(redis_command_id::bzpopmax, {"BZPOPMAX", "a", "x"}),
                      "ERR timeout is not a float or out of range");

    auto m = parsed(redis_command_id::bzmpop, {"BZMPOP", "1", "2", "a", "b", "MAX", "COUNT", "2"});
    BOOST_CHECK_EQUAL(m._timeout.count(), 1000);
    BOOST_CHECK(!m._wrap_key && !m._splice);
    BOOST_CHECK_EQUAL(m._length, "ZCARD");
    BOOST_CHECK(
        (m._attempts[0] == std::vector<std::string>{"ZMPOP", "2", "a", "b", "MAX", "COUNT", "2"}));
    BOOST_CHECK((m._keys == std::vector<std::string>{"a", "b"}));
    BOOST_CHECK_EQUAL(refusal(redis_command_id::bzmpop, {"BZMPOP", "0", "1", "a"}),
                      "ERR wrong number of arguments for 'bzmpop' command");
    BOOST_CHECK_EQUAL(refusal(redis_command_id::bzmpop, {"BZMPOP", "-1", "1", "a", "MIN"}),
                      "ERR timeout is negative");
    BOOST_CHECK(rb::is_blocking(redis_command_id::bzmpop));
    BOOST_CHECK(!rb::is_blocking(redis_command_id::zmpop));
}

BOOST_AUTO_TEST_CASE(attempt_replies_are_classified) {
    using rb::attempt_result;
    BOOST_CHECK(rb::classify("$-1\r\n") == attempt_result::empty);
    BOOST_CHECK(rb::classify("*-1\r\n") == attempt_result::empty);
    BOOST_CHECK(rb::classify("_\r\n") == attempt_result::empty);
    // ZPOPMIN on a missing key.
    BOOST_CHECK(rb::classify("*0\r\n") == attempt_result::empty);
    BOOST_CHECK(rb::classify("$1\r\nx\r\n") == attempt_result::served);
    BOOST_CHECK(rb::classify("*2\r\n$1\r\na\r\n*1\r\n$1\r\nx\r\n") == attempt_result::served);
    BOOST_CHECK(
        rb::classify("-WRONGTYPE Operation against a key holding the wrong kind of value\r\n") ==
        attempt_result::final_error);
    BOOST_CHECK(rb::classify("-NOPERM no\r\n") == attempt_result::final_error);
    BOOST_CHECK(rb::classify("-ERR shard has no reachable leader, retry\r\n") ==
                attempt_result::transient);
    BOOST_CHECK(rb::classify("-TRYAGAIN busy\r\n") == attempt_result::transient);
    BOOST_CHECK(rb::classify("-LOADING x\r\n") == attempt_result::transient);
    BOOST_CHECK(rb::classify("-ERR no shard owns this key\r\n") == attempt_result::transient);
}

BOOST_AUTO_TEST_CASE(a_watch_wakes_its_front_ends_until_its_lease_ends) {
    rb::watch_table t;
    const auto t0 = rb::clock::now();
    t.watch("k", "fe1:6379", t0 + 10s);
    t.watch("k", "fe2:6379", t0 + 1s);
    t.watch("j", "fe1:6379", t0 + 10s);
    BOOST_CHECK_EQUAL(t.size(), 2U);

    auto w = t.woken({"k", "j", "other"}, t0);
    BOOST_REQUIRE_EQUAL(w.size(), 2U);
    BOOST_CHECK((w["fe1:6379"] == std::vector<std::string>{"k", "j"}));
    BOOST_CHECK((w["fe2:6379"] == std::vector<std::string>{"k"}));
    // A wake does not consume the watch.
    BOOST_CHECK_EQUAL(t.woken({"k"}, t0).size(), 2U);

    // Past fe2's lease only fe1 is woken; a renewal extends it.
    w = t.woken({"k"}, t0 + 2s);
    BOOST_CHECK_EQUAL(w.size(), 1U);
    BOOST_CHECK(w.contains("fe1:6379"));
    t.watch("k", "fe2:6379", t0 + 20s);
    BOOST_CHECK_EQUAL(t.woken({"k"}, t0 + 15s).size(), 1U);
    BOOST_CHECK(t.woken({"k"}, t0 + 15s).contains("fe2:6379"));

    t.prune(t0 + 30s);
    BOOST_CHECK(t.empty());
}

BOOST_AUTO_TEST_CASE(parked_clients_are_served_oldest_first) {
    rb::waiters<int> w;
    const auto t0 = rb::clock::now();
    const auto a = w.add({"k"}, std::nullopt, 1);
    const auto b = w.add({"k", "j"}, t0 + 1s, 2);
    const auto c = w.add({"j"}, t0 + 5s, 3);
    BOOST_CHECK((w.on_key("k") == std::vector<std::uint64_t>{a, b}));
    BOOST_CHECK((w.on_key("j") == std::vector<std::uint64_t>{b, c}));
    BOOST_CHECK((w.keys() == std::vector<std::string>{"j", "k"}));
    BOOST_CHECK((w.expired(t0 + 2s) == std::vector<std::uint64_t>{b}));
    BOOST_CHECK(w.expired(t0).empty());

    BOOST_CHECK_EQUAL(w.remove(b).value_or(0), 2);
    BOOST_CHECK(!w.remove(b));
    BOOST_CHECK((w.on_key("k") == std::vector<std::uint64_t>{a}));
    BOOST_CHECK((w.on_key("j") == std::vector<std::uint64_t>{c}));
    BOOST_CHECK_EQUAL(w.size(), 2U);
    (void)w.remove(a);
    (void)w.remove(c);
    BOOST_CHECK(w.empty());
    BOOST_CHECK(w.keys().empty());
}
