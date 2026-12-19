// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

/// @file redis_cluster_member_live_test.cpp
/// @brief A Kythira member on the bus of a real Redis Cluster
///        (.kiro/specs/redis-migration-tooling/ task 13; Requirements 15.1,
///        15.3, 15.7).
///
/// With KYTHIRA_REDIS_SERVER naming a redis-server or valkey-server, this
/// starts six nodes on free ports (three primaries, a replica each,
/// `cluster-node-timeout` 2 s) and a member service beside them, then:
///
/// 1. the member `MEET`s one node and every node comes to list it as a
///    connected primary named `kythira-1`, while the member learns all six
///    and every slot's owner from gossip;
/// 2. `PUBLISH` on a node reaches the member;
/// 3. the member claims a slot under a new config epoch and every node
///    hands the slot over from its pings alone;
/// 4. a manual `CLUSTER FAILOVER` on a replica wins with the member's vote
///    counted (four primaries with slots: three votes needed);
/// 5. a primary is killed: the member marks it `FAIL` and votes for its
///    replica, which takes over;
/// 6. the slot goes back and every node `FORGET`s the member.
///
/// Replicas may fail over with stale data (`cluster-replica-validity-factor
/// 0`): a replica whose sync dropped would otherwise sit the election out.
///
/// Unset, the test passes without running: CI's container scenarios run
/// the pinned versions (task 15).

#define BOOST_TEST_MODULE redis_cluster_member_live_test
#include <boost/test/unit_test.hpp>

#include <kythira/redis/redis_cluster_member_service.hpp>
#include <kythira/redis/redis_peer.hpp>

#include "support/redis_cluster_nodes.hpp"
#include "test_ports.hpp"

#include <boost/asio/connect.hpp>

#include <csignal>
#include <cstdlib>
#include <filesystem>
#include <memory>
#include <mutex>
#include <string>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>
#include <vector>

using namespace kythira;
using namespace std::chrono_literals;

namespace {

using namespace kythira::testing::redis_nodes;

auto dialect_of(node_process& n) -> redis_bus_dialect {
    const auto p = redis_detect_peer(n.call({"INFO", "server"}), "127.0.0.1", false);
    redis_bus_dialect d;
    d._flavour =
        p._kind == redis_peer_kind::valkey ? redis_bus_flavour::valkey : redis_bus_flavour::redis;
    std::sscanf(p._version.c_str(), "%d.%d", &d._major, &d._minor);
    return d;
}

}  // namespace

BOOST_AUTO_TEST_CASE(a_member_joins_votes_and_leaves_a_real_cluster,
                     *boost::unit_test::timeout(240)) {
    const char* bin = std::getenv("KYTHIRA_REDIS_SERVER");
    if (bin == nullptr || *bin == '\0') {
        BOOST_TEST_MESSAGE("KYTHIRA_REDIS_SERVER unset: skipped");
        return;
    }
    const auto base = kythira::testing::free_port_block(6);
    // Bus ports are client port + 10000: keep them free too.
    std::vector<std::string> ids;
    auto nodes = start_cluster(bin, base, ids);

    // The member.
    redis_member_config c;
    c._id = redis_bus_id("6b79746869726100000000000000000000000000");
    c._ip = "127.0.0.1";
    c._port = kythira::testing::free_port();
    c._bus_port = kythira::testing::free_port();
    c._name = "kythira-1";
    c._shard_id = redis_bus_id("6b79746869726173686172640000000000000001");
    c._node_timeout_ms = 2000;
    c._dialect = dialect_of(*nodes[0]);
    const auto me = redis_bus_id_text(c._id);
    std::mutex log_mutex;
    std::vector<std::string> log;
    std::vector<std::string> published;
    redis_cluster_member_service svc(c, "127.0.0.1", [&](const std::string& s) {
        std::lock_guard g(log_mutex);
        log.push_back(s);
    });
    svc.on_publish([&](bool, const redis_bus_publish& p) {
        std::lock_guard g(log_mutex);
        published.push_back(p._channel + "=" + p._message);
    });
    svc.start();
    svc.meet("127.0.0.1", base, static_cast<std::uint16_t>(base + 10000));

    // 1. Every node lists the member as a connected primary, kythira-1.
    const bool joined = wait_until(
        [&] {
            for (auto& n : nodes) {
                const auto l = nodes_line(*n, me);
                if (l.empty() || l.find("master") == std::string::npos ||
                    l.find("handshake") != std::string::npos ||
                    l.find("fail") != std::string::npos || !l.ends_with("connected") ||
                    l.find(",kythira-1") == std::string::npos) {
                    return false;
                }
            }
            return true;
        },
        30s);
    if (!joined) {
        for (auto& n : nodes) {
            BOOST_TEST_MESSAGE(n->call({"CLUSTER", "NODES"}));
        }
        std::lock_guard g(log_mutex);
        for (const auto& l : log) {
            BOOST_TEST_MESSAGE(l);
        }
    }
    BOOST_REQUIRE(joined);
    const bool learned = wait_until(
        [&] {
            return svc.with_member([&](redis_cluster_member& m) {
                std::size_t known = 0;
                for (const auto& [id, n] : m.nodes()) {
                    known += n.is(redis_bus_node_flag::handshake) ? 0U : 1U;
                }
                return known == 6 && m.cluster_ok();
            });
        },
        20s);
    BOOST_REQUIRE(learned);
    svc.with_member([&](redis_cluster_member& m) {
        BOOST_TEST(redis_bus_id_text(m.slot_owner(0)) == ids[0]);
        BOOST_TEST(redis_bus_id_text(m.slot_owner(16383)) == ids[2]);
        BOOST_TEST(m.node(redis_bus_id(ids[3]))->_hostname == "node-3");
        return 0;
    });

    // 2. PUBLISH reaches the member.
    // Bus pub/sub is best effort in Redis too (a message buffered on a link
    // that is being replaced is dropped; seen about once in ten runs), so
    // publish until one arrives.
    bool heard = false;
    for (int i = 0; i < 5 && !heard; ++i) {
        (void)nodes[1]->call({"PUBLISH", "kyt-live", "hello"});
        heard = wait_until(
            [&] {
                std::lock_guard g(log_mutex);
                return std::find(published.begin(), published.end(), "kyt-live=hello") !=
                       published.end();
            },
            1s);
    }
    BOOST_TEST(heard);
    if (!heard) {
        BOOST_TEST_MESSAGE(nodes[1]->call({"CLUSTER", "NODES"}));
        std::lock_guard g(log_mutex);
        for (const auto& l : log) {
            BOOST_TEST_MESSAGE(l);
        }
    }

    // 3. The member takes slot 16383 under a new epoch; the nodes follow.
    const auto epoch =
        svc.with_member([](redis_cluster_member& m) { return m.claim_slots({16383}); });
    BOOST_TEST(epoch > 0U);
    BOOST_REQUIRE(wait_until(
        [&] {
            for (auto& n : nodes) {
                const auto l = nodes_line(*n, me);
                if (!l.ends_with("connected 16383")) {
                    return false;
                }
            }
            return true;
        },
        20s));
    BOOST_TEST(nodes_line(*nodes[2], ids[2]).find("10923-16382") != std::string::npos);

    // 4. A manual failover needs three of four primaries: the member votes.
    BOOST_TEST(nodes[3]->call({"CLUSTER", "FAILOVER"}) == "+OK");
    BOOST_REQUIRE(wait_until(
        [&] { return nodes_line(*nodes[3], ids[3]).find("myself,master") != std::string::npos; },
        20s));
    const auto voted = svc.with_member([](redis_cluster_member& m) { return m.last_vote_epoch(); });
    BOOST_TEST(voted > 0U);

    // 5. A primary dies; the member marks it FAIL and votes for its replica.
    nodes[1]->kill(SIGKILL);
    const bool failed_over = wait_until(
        [&] {
            const auto l = nodes_line(*nodes[4], ids[4]);
            return l.find("myself,master") != std::string::npos;
        },
        30s);
    BOOST_TEST(failed_over);
    if (!failed_over) {
        std::lock_guard g(log_mutex);
        for (const auto& l : log) {
            BOOST_TEST_MESSAGE(l);
        }
    }
    BOOST_TEST(wait_until(
        [&] {
            return svc.with_member([&](redis_cluster_member& m) {
                return m.node(redis_bus_id(ids[1]))->is(redis_bus_node_flag::fail) &&
                       redis_bus_id_text(m.slot_owner(6000)) == ids[4];
            });
        },
        10s));
    BOOST_TEST(svc.with_member([](redis_cluster_member& m) { return m.last_vote_epoch(); }) >
               voted);

    // 6. Another gateway takes the member over at a new address, from the
    // record alone, before the nodes' timeout: no node marks it failing,
    // every node moves it to the new ports, and it still owns its slot.
    const auto snap = svc.with_member([](redis_cluster_member& m) { return m.snapshot(); });
    svc.stop();
    redis_member_config c2 = c;
    c2._port = kythira::testing::free_port();
    c2._bus_port = kythira::testing::free_port();
    redis_cluster_member_service svc2(c2, "127.0.0.1", [&](const std::string& s) {
        std::lock_guard g(log_mutex);
        log.push_back("2: " + s);
    });
    svc2.start();
    svc2.with_member([&](redis_cluster_member& m) {
        m.restore(snap, redis_cluster_member_service::now_ms());
        return 0;
    });
    const auto moved_to = std::to_string(c2._port) + "@" + std::to_string(c2._bus_port);
    const bool taken_over = wait_until(
        [&] {
            for (auto& n : nodes) {
                if (!n->alive()) {
                    continue;
                }
                const auto l = nodes_line(*n, me);
                if (l.find(":" + moved_to) == std::string::npos ||
                    l.find("fail") != std::string::npos || !l.ends_with("connected 16383")) {
                    return false;
                }
            }
            return true;
        },
        static_cast<std::chrono::milliseconds>(c._node_timeout_ms));
    if (!taken_over) {
        for (auto& n : nodes) {
            if (n->alive()) {
                BOOST_TEST_MESSAGE(nodes_line(*n, me));
            }
        }
    }
    BOOST_TEST(taken_over);
    BOOST_TEST(svc2.with_member([](redis_cluster_member& m) { return m.current_epoch(); }) >=
               snap._current_epoch);

    // 7. The slot goes back to its old owner, and every node forgets the member.
    svc2.with_member([&](redis_cluster_member& m) {
        m.release_slot(16383, redis_bus_id(ids[2]));
        return 0;
    });
    for (auto& n : nodes) {
        if (n->alive() && nodes_line(*n, my_id(*n)).find("myself,master") != std::string::npos) {
            BOOST_TEST(n->call({"CLUSTER", "SETSLOT", "16383", "NODE", ids[2]}) == "+OK");
        }
    }
    svc2.stop();
    for (auto& n : nodes) {
        if (n->alive()) {
            BOOST_TEST(n->call({"CLUSTER", "FORGET", me}) == "+OK");
            BOOST_TEST(nodes_line(*n, me).empty());
        }
    }
}
