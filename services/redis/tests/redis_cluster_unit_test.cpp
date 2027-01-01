// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

/// Hash slots, node ids, endpoints, command keys and the topology text
/// of the Cluster protocol compatibility mode
/// (.kiro/specs/redis-general-data-types/ task 32, redis_cluster.hpp).

#define BOOST_TEST_MODULE redis_cluster_unit_test
#include <boost/test/unit_test.hpp>

#include <kythira/redis/redis_cluster.hpp>
#include <kythira/redis/redis_command_ids.hpp>

#include <string>
#include <vector>

using namespace kythira;
namespace rc = kythira::redis_cluster;

namespace {

auto keys_of(const std::vector<std::string>& argv) -> std::vector<std::string> {
    const auto* info = find_redis_command(argv.front());
    BOOST_REQUIRE(info != nullptr);
    std::vector<std::string> out;
    for (auto k : rc::command_keys(*info, argv)) {
        out.emplace_back(k);
    }
    return out;
}

}  // namespace

BOOST_AUTO_TEST_CASE(slots_match_redis, *boost::unit_test::timeout(30)) {
    BOOST_CHECK_EQUAL(rc::crc16("123456789"), 0x31C3);
    BOOST_CHECK_EQUAL(rc::key_slot("123456789"), 12739);
    // Values from a Redis 7 server's CLUSTER KEYSLOT.
    BOOST_CHECK_EQUAL(rc::key_slot("foo"), 12182);
    BOOST_CHECK_EQUAL(rc::key_slot("bar"), 5061);
    BOOST_CHECK_EQUAL(rc::key_slot(""), 0);
    // Hashtags, as the Cluster specification spells them out.
    BOOST_CHECK_EQUAL(rc::key_slot("{user1000}.following"), rc::key_slot("{user1000}.followers"));
    BOOST_CHECK_EQUAL(rc::key_slot("{user1000}.following"), rc::key_slot("user1000"));
    BOOST_CHECK_EQUAL(rc::hashtag("foo{}{bar}"), "foo{}{bar}");
    BOOST_CHECK_EQUAL(rc::hashtag("foo{{bar}}zap"), "{bar");
    BOOST_CHECK_EQUAL(rc::hashtag("foo{bar}{zap}"), "bar");
    BOOST_CHECK_EQUAL(rc::hashtag("{"), "{");
    BOOST_CHECK_EQUAL(rc::hashtag("a}b{c"), "a}b{c");
    for (const char* k : {"a", "user:1", "x{y}z", "\xff\xfe"}) {
        BOOST_CHECK_LT(rc::key_slot(k), rc::k_slots);
    }
}

BOOST_AUTO_TEST_CASE(common_slot_is_redis_crossslot_rule, *boost::unit_test::timeout(30)) {
    const std::vector<std::string> same{"{u}a", "{u}b", "u"};
    const auto s = rc::common_slot(same);
    BOOST_REQUIRE(s.has_value());
    BOOST_CHECK_EQUAL(**s, rc::key_slot("u"));
    BOOST_CHECK(!rc::common_slot(std::vector<std::string>{"foo", "bar"}).has_value());
    const auto none = rc::common_slot(std::vector<std::string>{});
    BOOST_REQUIRE(none.has_value());
    BOOST_CHECK(!none->has_value());
}

BOOST_AUTO_TEST_CASE(node_ids_and_endpoints, *boost::unit_test::timeout(30)) {
    const auto id = rc::node_id_of("1");
    BOOST_CHECK_EQUAL(id.size(), 40U);
    BOOST_CHECK_EQUAL(id.find_first_not_of("0123456789abcdef"), std::string::npos);
    BOOST_CHECK_EQUAL(id, rc::node_id_of("1"));
    BOOST_CHECK_NE(id, rc::node_id_of("2"));

    auto e = rc::parse_endpoint("kv1:6379");
    BOOST_REQUIRE(e);
    BOOST_CHECK_EQUAL(e->_host, "kv1");
    BOOST_CHECK_EQUAL(e->_port, 6379);
    e = rc::parse_endpoint("[::1]:7000");
    BOOST_REQUIRE(e);
    BOOST_CHECK_EQUAL(e->_host, "::1");
    BOOST_CHECK_EQUAL(rc::nodes_host(e->_host), "[::1]");
    for (const char* bad : {"kv1", ":6379", "kv1:", "kv1:0", "kv1:65536", "kv1:6x", "::1:7000",
                            "[::1]7000", "[::1]:"}) {
        BOOST_CHECK_MESSAGE(!rc::parse_endpoint(bad), bad);
    }
}

BOOST_AUTO_TEST_CASE(command_keys_follow_the_registry, *boost::unit_test::timeout(30)) {
    BOOST_CHECK(keys_of({"GET", "k"}) == std::vector<std::string>{"k"});
    BOOST_CHECK(keys_of({"MSET", "a", "1", "b", "2"}) == (std::vector<std::string>{"a", "b"}));
    BOOST_CHECK(keys_of({"MGET", "a", "b", "c"}) == (std::vector<std::string>{"a", "b", "c"}));
    BOOST_CHECK(keys_of({"BLPOP", "a", "b", "0"}) == (std::vector<std::string>{"a", "b"}));
    BOOST_CHECK(keys_of({"PING"}).empty());
    // Movable keys: numkeys first.
    BOOST_CHECK(keys_of({"EVAL", "return 1", "2", "a", "b", "arg"}) ==
                (std::vector<std::string>{"a", "b"}));
    BOOST_CHECK(keys_of({"FCALL", "f", "0", "arg"}).empty());
    BOOST_CHECK(keys_of({"LMPOP", "2", "a", "b", "LEFT"}) == (std::vector<std::string>{"a", "b"}));
    BOOST_CHECK(keys_of({"BLMPOP", "0", "1", "a", "LEFT"}) == std::vector<std::string>{"a"});
    BOOST_CHECK(keys_of({"SINTERCARD", "2", "a", "b", "LIMIT", "1"}) ==
                (std::vector<std::string>{"a", "b"}));
    // The sorted-set forms, as Redis 7.4's COMMAND GETKEYS names them.
    BOOST_CHECK(keys_of({"ZUNIONSTORE", "d", "2", "a", "b", "WEIGHTS", "1", "2"}) ==
                (std::vector<std::string>{"d", "a", "b"}));
    BOOST_CHECK(keys_of({"ZDIFFSTORE", "d", "1", "a"}) == (std::vector<std::string>{"d", "a"}));
    BOOST_CHECK(keys_of({"ZUNION", "2", "a", "b"}) == (std::vector<std::string>{"a", "b"}));
    BOOST_CHECK(keys_of({"ZINTERCARD", "1", "a", "LIMIT", "1"}) == std::vector<std::string>{"a"});
    BOOST_CHECK(keys_of({"ZMPOP", "2", "a", "b", "MIN"}) == (std::vector<std::string>{"a", "b"}));
    BOOST_CHECK(keys_of({"BZMPOP", "0", "2", "a", "b", "MIN"}) ==
                (std::vector<std::string>{"a", "b"}));
    BOOST_CHECK(keys_of({"BZPOPMIN", "a", "b", "0"}) == (std::vector<std::string>{"a", "b"}));
    BOOST_CHECK(keys_of({"ZRANGESTORE", "d", "s", "0", "1"}) ==
                (std::vector<std::string>{"d", "s"}));
    // Geo (task 38): GEORADIUS's source, then its last STORE/STOREDIST key,
    // as Redis's georadiusGetKeys finds them.
    BOOST_CHECK(keys_of({"GEORADIUS", "s", "1", "2", "3", "km", "STORE", "a", "STOREDIST", "b"}) ==
                (std::vector<std::string>{"s", "b"}));
    BOOST_CHECK(keys_of({"GEORADIUSBYMEMBER", "s", "m", "3", "km"}) ==
                std::vector<std::string>{"s"});
    BOOST_CHECK(keys_of({"GEOSEARCHSTORE", "d", "s", "FROMMEMBER", "m", "BYRADIUS", "1", "m"}) ==
                (std::vector<std::string>{"d", "s"}));
    // A count past the arguments takes what is there; garbage takes none.
    BOOST_CHECK(keys_of({"EVAL", "s", "5", "a"}) == std::vector<std::string>{"a"});
    BOOST_CHECK(keys_of({"EVAL", "s", "x", "a"}).empty());
}

BOOST_AUTO_TEST_CASE(topology_text, *boost::unit_test::timeout(30)) {
    rc::shard s;
    s._primary_id = rc::node_id_of("1");
    s._primary = rc::endpoint{._host = "10.0.0.1", ._port = 6379};
    s._replicas.emplace_back(rc::node_id_of("2"), rc::endpoint{._host = "10.0.0.2", ._port = 6379});
    const std::vector<rc::shard> shards{s};
    BOOST_CHECK_EQUAL(rc::nodes_text(shards, s._primary_id),
                      s._primary_id +
                          " 10.0.0.1:6379@16379 myself,master - 0 0 1 connected 0-16383\n" +
                          rc::node_id_of("2") + " 10.0.0.2:6379@16379 slave " + s._primary_id +
                          " 0 0 1 connected\n");
    const auto info = rc::info_text(shards);
    BOOST_CHECK(info.starts_with("cluster_state:ok\r\n"));
    BOOST_CHECK(info.find("cluster_known_nodes:2\r\n") != std::string::npos);
    BOOST_CHECK(info.find("cluster_size:1\r\n") != std::string::npos);
}
