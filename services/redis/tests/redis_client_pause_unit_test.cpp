// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

/// The cluster-wide `CLIENT PAUSE` record and which commands it holds
/// (.kiro/specs/redis-migration-tooling/ task 11c, redis_client_pause.hpp).

#define BOOST_TEST_MODULE redis_client_pause_unit_test
#include <boost/test/unit_test.hpp>

#include <kythira/redis/redis_client_pause.hpp>

#include <string>
#include <vector>

using namespace kythira::redis_client_pause;

BOOST_AUTO_TEST_CASE(the_record_round_trips_through_its_text) {
    const record w{1700000000123, mode::write};
    BOOST_TEST(format(w) == "1700000000123 WRITE");
    BOOST_TEST((parse(format(w)) == w));
    const record a{5, mode::all};
    BOOST_TEST((parse(format(a)) == a));
    // Anything else pauses nothing.
    BOOST_TEST(!parse("").has_value());
    BOOST_TEST(!parse("12").has_value());
    BOOST_TEST(!parse("12 READ").has_value());
    BOOST_TEST(!parse("x2 ALL").has_value());
}

BOOST_AUTO_TEST_CASE(requests_parse_as_redis_does) {
    const auto ok = [](std::vector<std::string> argv) {
        return std::get<request>(parse_request(argv));
    };
    const auto err = [](std::vector<std::string> argv) {
        return std::get<std::string>(parse_request(argv));
    };
    BOOST_TEST(ok({"CLIENT", "PAUSE", "100"})._timeout_ms == 100);
    BOOST_TEST((ok({"CLIENT", "PAUSE", "100"})._mode == mode::all));
    BOOST_TEST((ok({"CLIENT", "PAUSE", "0", "write"})._mode == mode::write));
    BOOST_TEST((ok({"CLIENT", "PAUSE", "7", "ALL"})._mode == mode::all));
    BOOST_TEST(err({"CLIENT", "PAUSE"}).find("wrong number of arguments") != std::string::npos);
    BOOST_TEST(err({"CLIENT", "PAUSE", "1", "ALL", "x"}).find("wrong number") != std::string::npos);
    BOOST_TEST(err({"CLIENT", "PAUSE", "1x"}) == "ERR timeout is not an integer or out of range");
    BOOST_TEST(err({"CLIENT", "PAUSE", ""}) == "ERR timeout is not an integer or out of range");
    BOOST_TEST(err({"CLIENT", "PAUSE", "-5"}) == "ERR timeout is negative");
    BOOST_TEST(err({"CLIENT", "PAUSE", "5", "READ"}) == "ERR syntax error");
}

BOOST_AUTO_TEST_CASE(a_new_pause_keeps_the_later_deadline_and_the_stricter_mode) {
    const std::int64_t now = 1000;
    // Nothing in force, or a lapsed pause: the new one as it is.
    BOOST_TEST((merge(std::nullopt, {2000, mode::write}, now) == record{2000, mode::write}));
    BOOST_TEST(
        (merge(record{900, mode::all}, {2000, mode::write}, now) == record{2000, mode::write}));
    // Shorter and weaker does not shorten or weaken.
    BOOST_TEST(
        (merge(record{5000, mode::all}, {2000, mode::write}, now) == record{5000, mode::all}));
    // Longer write over a shorter all: longer, all.
    BOOST_TEST(
        (merge(record{1500, mode::all}, {3000, mode::write}, now) == record{3000, mode::all}));
    BOOST_TEST(
        (merge(record{1500, mode::write}, {1200, mode::write}, now) == record{1500, mode::write}));
}

BOOST_AUTO_TEST_CASE(a_write_pause_holds_writes_and_lets_reads_through) {
    const record p{2000, mode::write};
    const std::int64_t now = 1000;
    for (const auto* name : {"SET", "DEL", "HSET", "LPUSH", "INCR", "EVAL", "EVALSHA", "FCALL",
                             "PUBLISH", "SPUBLISH", "PFCOUNT", "WAIT", "FLUSHALL"}) {
        BOOST_TEST(holds(p, now, name, false, false), name);
    }
    for (const auto* name :
         {"GET", "MGET", "HGETALL", "PING", "SCAN", "EVAL_RO", "FCALL_RO", "INFO", "SUBSCRIBE",
          "CLIENT", "AUTH", "HELLO", "PSYNC", "REPLCONF", "SYNC"}) {
        BOOST_TEST(!holds(p, now, name, false, false), name);
    }
    // Lapsed: nothing is held.
    BOOST_TEST(!holds(p, 2000, "SET", false, false));
}

BOOST_AUTO_TEST_CASE(an_all_pause_holds_everything_but_the_exempt_commands) {
    const record p{2000, mode::all};
    for (const auto* name : {"SET", "GET", "PING", "INFO", "EVAL_RO"}) {
        BOOST_TEST(holds(p, 0, name, false, false), name);
    }
    for (const auto* name : {"CLIENT", "AUTH", "HELLO", "QUIT", "RESET", "PSYNC"}) {
        BOOST_TEST(!holds(p, 0, name, false, false), name);
    }
}

BOOST_AUTO_TEST_CASE(in_a_transaction_only_exec_waits) {
    const record w{2000, mode::write};
    const record a{2000, mode::all};
    // Queuing is answered, as in Redis.
    BOOST_TEST(!holds(w, 0, "SET", true, false));
    BOOST_TEST(!holds(a, 0, "GET", true, false));
    // EXEC waits under WRITE only when something queued may write.
    BOOST_TEST(holds(w, 0, "EXEC", true, true));
    BOOST_TEST(!holds(w, 0, "EXEC", true, false));
    BOOST_TEST(holds(a, 0, "EXEC", true, false));
}
