// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

/// Keyspace notification flags and the events each record raises
/// (.kiro/specs/redis-general-data-types/ task 30, redis_notify.hpp).

#define BOOST_TEST_MODULE redis_notify_unit_test
#include <boost/test/unit_test.hpp>

#include <kythira/redis/redis_notify.hpp>

#include <string>
#include <vector>

using namespace kythira;
using namespace kythira::redis_notify;
using id = kythira::redis_command_id;

namespace {

auto events(id i, std::vector<std::string> args, const redis_reply& reply,
            std::uint64_t now_ms = 1000) -> std::vector<event> {
    return events_of(i, args, now_ms, reply);
}

auto ev(std::uint32_t cls, const std::string& name, const std::string& key) -> event {
    return event{cls, name, key};
}

const auto ok = redis_reply::simple("OK");
const auto one = redis_reply::integer(1);
const auto zero = redis_reply::integer(0);
const auto nil = redis_reply::null();

}  // namespace

BOOST_AUTO_TEST_CASE(flags_parse_and_print_as_redis_does, *boost::unit_test::timeout(30)) {
    BOOST_CHECK_EQUAL(*parse_flags(""), 0U);
    BOOST_CHECK_EQUAL(*parse_flags("KEA"), keyspace | keyevent | k_all);
    BOOST_CHECK(!parse_flags("KEq").has_value());
    BOOST_CHECK_EQUAL(format_flags(*parse_flags("KEA")), "AKE");
    BOOST_CHECK_EQUAL(format_flags(*parse_flags("Elg$")), "g$lE");
    // Redis prints `n` among the classes, before K and E (7.4 answers
    // "xnKm" here), and `A` hides it.
    BOOST_CHECK_EQUAL(format_flags(*parse_flags("nmKx")), "xnKm");
    BOOST_CHECK_EQUAL(format_flags(*parse_flags("An")), "A");
    // Every class letter spelled out is A.
    BOOST_CHECK_EQUAL(format_flags(*parse_flags("g$lshzxetdK")), "AK");
    BOOST_CHECK_EQUAL(format_flags(0), "");
    BOOST_CHECK(active(*parse_flags("Kg")));
    BOOST_CHECK(!active(*parse_flags("KE")));  // no class
    BOOST_CHECK(!active(*parse_flags("A")));   // no channel kind
}

BOOST_AUTO_TEST_CASE(channels_and_shard_routes, *boost::unit_test::timeout(30)) {
    BOOST_CHECK_EQUAL(keyspace_channel("k"), "__keyspace@0__:k");
    BOOST_CHECK_EQUAL(keyevent_channel("del"), "__keyevent@0__:del");
    BOOST_CHECK_EQUAL(shard_route("__keyspace@0__:user:1"), "user:1");
    BOOST_CHECK_EQUAL(shard_route("__keyspace@12__:a"), "a");
    BOOST_CHECK_EQUAL(shard_route("__keyspace@x__:a"), "__keyspace@x__:a");
    BOOST_CHECK_EQUAL(shard_route("__keyspace@__:a"), "__keyspace@__:a");
    BOOST_CHECK_EQUAL(shard_route("__keyevent@0__:del"), "__keyevent@0__:del");
    BOOST_CHECK_EQUAL(shard_route("orders"), "orders");
}

BOOST_AUTO_TEST_CASE(string_commands, *boost::unit_test::timeout(30)) {
    BOOST_CHECK(events(id::set, {"k", "v"}, ok) == std::vector<event>{ev(string, "set", "k")});
    // NX that did not apply.
    BOOST_CHECK(events(id::set, {"k", "v", "NX"}, nil).empty());
    // GET answers the old value (or nil) whether or not it set.
    BOOST_CHECK(events(id::set, {"k", "v", "GET"}, nil).size() == 1U);
    BOOST_CHECK(events(id::set, {"k", "v", "PXAT", "5000"}, ok) ==
                (std::vector<event>{ev(string, "set", "k"), ev(generic, "expire", "k")}));
    BOOST_CHECK(events(id::set, {"k", "v", "PXAT", "500"}, ok) ==
                (std::vector<event>{ev(string, "set", "k"), ev(generic, "del", "k")}));
    BOOST_CHECK(events(id::setnx, {"k", "v"}, zero).empty());
    BOOST_CHECK(events(id::incrby, {"k", "1"}, redis_reply::integer(4)) ==
                std::vector<event>{ev(string, "incrby", "k")});
    BOOST_CHECK(events(id::incrby, {"k", "1"}, redis_reply::error("ERR not an integer")).empty());
    BOOST_CHECK(events(id::getdel, {"k"}, nil).empty());
    BOOST_CHECK(events(id::getdel, {"k"}, redis_reply::bulk("v")) ==
                std::vector<event>{ev(generic, "del", "k")});
    BOOST_CHECK(events(id::getex, {"k", "PERSIST"}, redis_reply::bulk("v")) ==
                std::vector<event>{ev(generic, "persist", "k")});
    BOOST_CHECK(events(id::getex, {"k"}, redis_reply::bulk("v")).empty());
    BOOST_CHECK(events(id::msetnx, {"a", "1", "b", "2"}, one) ==
                (std::vector<event>{ev(string, "set", "a"), ev(string, "set", "b")}));
    BOOST_CHECK(events(id::msetnx, {"a", "1", "b", "2"}, zero).empty());
}

BOOST_AUTO_TEST_CASE(generic_commands, *boost::unit_test::timeout(30)) {
    BOOST_CHECK(events(id::del, {"a", "b"}, redis_reply::integer(2)) ==
                (std::vector<event>{ev(generic, "del", "a"), ev(generic, "del", "b")}));
    BOOST_CHECK(events(id::del, {"a"}, zero).empty());
    BOOST_CHECK(
        events(id::rename, {"a", "b"}, ok) ==
        (std::vector<event>{ev(generic, "rename_from", "a"), ev(generic, "rename_to", "b")}));
    BOOST_CHECK(events(id::renamenx, {"a", "b"}, zero).empty());
    BOOST_CHECK(events(id::copy, {"a", "b"}, one) ==
                std::vector<event>{ev(generic, "copy_to", "b")});
    BOOST_CHECK(events(id::pexpireat, {"k", "5000"}, one) ==
                std::vector<event>{ev(generic, "expire", "k")});
    BOOST_CHECK(events(id::pexpireat, {"k", "10"}, one) ==
                std::vector<event>{ev(generic, "del", "k")});
    BOOST_CHECK(events(id::pexpireat, {"k", "5000", "NX"}, zero).empty());
    BOOST_CHECK(events(id::persist, {"k"}, one) == std::vector<event>{ev(generic, "persist", "k")});
}

BOOST_AUTO_TEST_CASE(container_commands, *boost::unit_test::timeout(30)) {
    BOOST_CHECK(events(id::lpush, {"l", "0", "0", "x"}, one) ==
                std::vector<event>{ev(list, "lpush", "l")});
    BOOST_CHECK(events(id::rpushx, {"l", "0", "0", "x"}, zero).empty());
    BOOST_CHECK(events(id::lpop, {"l", "0", "1"}, nil).empty());
    BOOST_CHECK(events(id::rpop, {"l", "1", "2"}, redis_reply::array({redis_reply::bulk("x")})) ==
                std::vector<event>{ev(list, "rpop", "l")});
    BOOST_CHECK(events(id::lmove, {"a", "b", "RIGHT", "LEFT", "0", "0"}, redis_reply::bulk("x")) ==
                (std::vector<event>{ev(list, "rpop", "a"), ev(list, "lpush", "b")}));
    BOOST_CHECK(events(id::lmpop, {"2", "a", "b", "LEFT", "1"},
                       redis_reply::array({redis_reply::bulk("b"),
                                           redis_reply::array({redis_reply::bulk("x")})})) ==
                std::vector<event>{ev(list, "lpop", "b")});
    BOOST_CHECK(events(id::hset, {"h", "0", "0", "f", "v"}, zero) ==
                std::vector<event>{ev(hash, "hset", "h")});
    BOOST_CHECK(events(id::hdel, {"h", "f"}, zero).empty());
    BOOST_CHECK(events(id::sadd, {"s", "0", "0", "m"}, one) ==
                std::vector<event>{ev(set, "sadd", "s")});
    BOOST_CHECK(events(id::smove, {"a", "b", "0", "0", "m"}, one) ==
                (std::vector<event>{ev(set, "srem", "a"), ev(set, "sadd", "b")}));
    BOOST_CHECK(events(id::sinterstore, {"d", "0", "0", "a", "b"}, redis_reply::integer(3)) ==
                std::vector<event>{ev(set, "sinterstore", "d")});
    BOOST_CHECK(events(id::sunionstore, {"d", "0", "0", "a"}, zero) ==
                std::vector<event>{ev(generic, "del", "d")});
}

// Task 40: XGROUP's events by record (`key SUB group ...`). A DESTROY or
// CREATECONSUMER that changed nothing raises none, and DELCONSUMER none
// at all: its reply cannot tell a consumer with nothing pending from no
// consumer.
BOOST_AUTO_TEST_CASE(stream_group_commands, *boost::unit_test::timeout(30)) {
    using kythira::redis_notify::stream;
    BOOST_CHECK(events(id::xgroup, {"s", "CREATE", "g", "0-0", "1", "-1", "0", "0", ""}, ok) ==
                std::vector<event>{ev(stream, "xgroup-create", "s")});
    BOOST_CHECK(events(id::xgroup, {"s", "SETID", "g", "0-0", "-1", ""}, ok) ==
                std::vector<event>{ev(stream, "xgroup-setid", "s")});
    BOOST_CHECK(events(id::xgroup, {"s", "DESTROY", "g"}, one) ==
                std::vector<event>{ev(stream, "xgroup-destroy", "s")});
    BOOST_CHECK(events(id::xgroup, {"s", "DESTROY", "g"}, zero).empty());
    BOOST_CHECK(events(id::xgroup, {"s", "CREATECONSUMER", "g", "c", "0", "0"}, one) ==
                std::vector<event>{ev(stream, "xgroup-createconsumer", "s")});
    BOOST_CHECK(events(id::xgroup, {"s", "CREATECONSUMER", "g", "c", "0", "0"}, zero).empty());
    BOOST_CHECK(events(id::xgroup, {"s", "DELCONSUMER", "g", "c"}, one).empty());
    BOOST_CHECK(events(id::xgroup, {"s", "CREATE", "g", "0-0", "1", "-1", "0", "0", ""},
                       redis_reply::error("BUSYGROUP Consumer Group name already exists"))
                    .empty());
}

// Task 42: Redis 8's HGETDEL, HGETEX and HSETEX, from the record and the
// reply: a field found and deleted raises hdel, a deadline set hexpire, a
// past one hdel; HSETEX raises hset first.
BOOST_AUTO_TEST_CASE(hash_get_and_set_with_expiry, *boost::unit_test::timeout(30)) {
    const auto values = redis_reply::array({nil, redis_reply::bulk("1")});
    const auto nils = redis_reply::array({nil, nil});
    BOOST_CHECK(events(id::hgetdel, {"h", "FIELDS", "2", "a", "b"}, values) ==
                std::vector<event>{ev(hash, "hdel", "h")});
    BOOST_CHECK(events(id::hgetdel, {"h", "FIELDS", "2", "a", "b"}, nils).empty());
    BOOST_CHECK(events(id::hgetex, {"h", "PX", "500", "FIELDS", "2", "a", "b"}, values) ==
                std::vector<event>{ev(hash, "hexpire", "h")});
    BOOST_CHECK(events(id::hgetex, {"h", "EX", "0", "FIELDS", "2", "a", "b"}, values) ==
                std::vector<event>{ev(hash, "hdel", "h")});
    BOOST_CHECK(events(id::hgetex, {"h", "pxat", "999", "FIELDS", "2", "a", "b"}, values) ==
                std::vector<event>{ev(hash, "hdel", "h")});
    BOOST_CHECK(events(id::hgetex, {"h", "EXAT", "9", "FIELDS", "2", "a", "b"}, values) ==
                std::vector<event>{ev(hash, "hexpire", "h")});
    BOOST_CHECK(events(id::hgetex, {"h", "PERSIST", "FIELDS", "2", "a", "b"}, values) ==
                std::vector<event>{ev(hash, "hpersist", "h")});
    BOOST_CHECK(events(id::hgetex, {"h", "FIELDS", "2", "a", "b"}, values).empty());
    BOOST_CHECK(events(id::hgetex, {"h", "PX", "500", "FIELDS", "2", "a", "b"}, nils).empty());
    BOOST_CHECK(
        events(id::hsetex, {"h", "0", "0", "FXX", "PX", "5", "FIELDS", "1", "a", "1"}, one) ==
        (std::vector<event>{ev(hash, "hset", "h"), ev(hash, "hexpire", "h")}));
    BOOST_CHECK(events(id::hsetex, {"h", "0", "0", "PXAT", "5", "FIELDS", "1", "a", "1"}, one) ==
                (std::vector<event>{ev(hash, "hset", "h"), ev(hash, "hdel", "h")}));
    // A field named like an option is a field, not a deadline.
    BOOST_CHECK(events(id::hsetex, {"h", "0", "0", "KEEPTTL", "FIELDS", "1", "EX", "1"}, one) ==
                std::vector<event>{ev(hash, "hset", "h")});
    BOOST_CHECK(events(id::hsetex, {"h", "0", "0", "FNX", "FIELDS", "1", "a", "1"}, zero).empty());
    BOOST_CHECK(may_empty(id::hgetdel, std::vector<std::string>{"h", "FIELDS", "1", "a"}, values) ==
                std::vector<std::string>{"h"});
    BOOST_CHECK(
        may_empty(id::hgetex, std::vector<std::string>{"h", "FIELDS", "1", "a"}, nils).empty());
    BOOST_CHECK(may_empty(id::hsetex, std::vector<std::string>{"h", "0", "0", "FIELDS"}, one) ==
                std::vector<std::string>{"h"});
}

BOOST_AUTO_TEST_CASE(keys_a_write_may_have_emptied, *boost::unit_test::timeout(30)) {
    BOOST_CHECK(may_empty(id::lpop, std::vector<std::string>{"l", "0", "1"},
                          redis_reply::bulk("x")) == std::vector<std::string>{"l"});
    BOOST_CHECK(may_empty(id::lpop, std::vector<std::string>{"l", "0", "1"}, nil).empty());
    BOOST_CHECK(may_empty(id::hdel, std::vector<std::string>{"h", "f"}, one) ==
                std::vector<std::string>{"h"});
    BOOST_CHECK(may_empty(id::smove, std::vector<std::string>{"a", "b", "0", "0", "m"}, one) ==
                std::vector<std::string>{"a"});
    BOOST_CHECK(may_empty(id::set, std::vector<std::string>{"k", "v"}, ok).empty());
}
