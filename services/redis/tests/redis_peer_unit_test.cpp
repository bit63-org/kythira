// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

/// @file redis_peer_unit_test.cpp
/// @brief Telling the other side of a migration apart
///        (.kiro/specs/redis-migration-tooling/ task 8; Requirement 1.5):
///        Redis, Valkey and Kythira by `INFO server`, ElastiCache and
///        MemoryDB by endpoint name or a refused `CONFIG`, the `RESTORE`
///        payload version each reads, and Kythira's introduction.

#define BOOST_TEST_MODULE redis_peer_unit_test
#include <boost/test/unit_test.hpp>

#include <kythira/redis/redis_peer.hpp>

#include <string>

using namespace kythira;

namespace {
const std::string k_redis70 =
    "# Server\r\nredis_version:7.0.15\r\nredis_git_sha1:00000000\r\nredis_mode:standalone\r\n";
const std::string k_redis62 = "# Server\r\nredis_version:6.2.14\r\n";
const std::string k_redis84 = "# Server\r\nredis_version:8.4.0\r\nserver_name:redis\r\n";
const std::string k_valkey =
    "# Server\r\nredis_version:7.2.4\r\nserver_name:valkey\r\n"
    "valkey_version:9.0.0\r\n";
const std::string k_kythira =
    "# Server\r\nredis_version:7.2.0\r\nserver_name:kythira\r\n"
    "kythira_version:1.2.3\r\n";
}  // namespace

BOOST_AUTO_TEST_CASE(info_fields_are_read_by_name) {
    BOOST_TEST(redis_info_field(k_valkey, "valkey_version") == "9.0.0");
    BOOST_TEST(redis_info_field(k_valkey, "redis_version") == "7.2.4");
    BOOST_TEST(redis_info_field(k_valkey, "redis") == "");
    BOOST_TEST(redis_info_field("a:1\nb:2", "b") == "2");
}

BOOST_AUTO_TEST_CASE(products_are_told_apart) {
    auto p = redis_detect_peer(k_redis70, "10.0.0.5", false);
    BOOST_TEST(redis_peer_describe(p) == "redis 7.0.15");
    BOOST_TEST(redis_peer_describe(redis_detect_peer(k_redis84, "h", false)) == "redis 8.4.0");
    BOOST_TEST(redis_peer_describe(redis_detect_peer(k_valkey, "h", false)) == "valkey 9.0.0");
    BOOST_TEST(redis_peer_describe(redis_detect_peer(k_kythira, "h", true)) == "kythira 1.2.3");
    BOOST_TEST(redis_peer_describe(redis_detect_peer("", "h", false)) == "unknown");
    BOOST_TEST(redis_peer_describe(redis_detect_peer("server_name:other\n", "h", false)) ==
               "unknown");
}

BOOST_AUTO_TEST_CASE(managed_services_are_recognised) {
    BOOST_TEST(redis_peer_describe(redis_detect_peer(
                   k_redis70, "master.kyt-ri.abc123.use1.cache.amazonaws.com", true)) ==
               "redis 7.0.15 (ElastiCache)");
    BOOST_TEST(redis_peer_describe(redis_detect_peer(
                   k_valkey, "clustercfg.kyt.abc123.memorydb.us-east-1.amazonaws.com", true)) ==
               "valkey 9.0.0 (MemoryDB)");
    BOOST_TEST(redis_peer_describe(redis_detect_peer(k_redis70, "10.0.0.5", true)) ==
               "redis 7.0.15 (managed: CONFIG refused)");
    BOOST_TEST((redis_detect_peer(k_redis70, "CACHE.Example.CACHE.AMAZONAWS.COM", false)._service ==
                redis_peer_service::elasticache));
}

BOOST_AUTO_TEST_CASE(payload_versions_follow_the_peer) {
    BOOST_TEST(redis_peer_payload_version(redis_detect_peer(k_redis62, "h", false)) == 9);
    BOOST_TEST(redis_peer_payload_version(redis_detect_peer(k_redis70, "h", false)) == 10);
    BOOST_TEST(redis_peer_payload_version(redis_detect_peer("redis_version:7.1.0\n", "h", false)) ==
               10);
    BOOST_TEST(redis_peer_payload_version(redis_detect_peer("redis_version:7.2.4\n", "h", false)) ==
               11);
    BOOST_TEST(redis_peer_payload_version(redis_detect_peer(k_redis84, "h", false)) == 11);
    BOOST_TEST(redis_peer_payload_version(redis_detect_peer(k_valkey, "h", false)) == 11);
    BOOST_TEST(redis_peer_payload_version(redis_detect_peer(k_kythira, "h", false)) == 11);
    BOOST_TEST(redis_peer_payload_version(redis_peer{}) == 11);
}

BOOST_AUTO_TEST_CASE(kythira_introduces_itself) {
    const auto intro = redis_peer_introduction("1.2.3 dirty");
    BOOST_REQUIRE_EQUAL(intro.size(), 2U);
    BOOST_TEST(intro[0][3] == "kythira-migrate");
    BOOST_TEST(intro[1][2] == "LIB-VER");
    BOOST_TEST(intro[1][3] == "1.2.3-dirty");
    BOOST_TEST(redis_peer_introduction("")[1][3] == "0");
}
