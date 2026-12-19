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

/// Just enough RESP to drive the nodes: replies flattened to text.
class resp_line {
public:
    explicit resp_line(std::uint16_t port) : _sock(_io) {
        boost::asio::ip::tcp::endpoint ep(boost::asio::ip::make_address("127.0.0.1"), port);
        _sock.connect(ep);
    }

    auto call(const std::vector<std::string>& argv) -> std::string {
        std::string out = "*" + std::to_string(argv.size()) + "\r\n";
        for (const auto& a : argv) {
            out += "$" + std::to_string(a.size()) + "\r\n" + a + "\r\n";
        }
        boost::asio::write(_sock, boost::asio::buffer(out));
        return reply();
    }

private:
    auto line() -> std::string {
        while (_buf.find("\r\n") == std::string::npos) {
            char tmp[4096];
            const auto n = _sock.read_some(boost::asio::buffer(tmp));
            _buf.append(tmp, n);
        }
        const auto at = _buf.find("\r\n");
        auto l = _buf.substr(0, at);
        _buf.erase(0, at + 2);
        return l;
    }

    auto reply() -> std::string {
        auto l = line();
        if (l.empty()) {
            return {};
        }
        if (l[0] == '+' || l[0] == '-' || l[0] == ':') {
            return l;
        }
        if (l[0] == '$') {
            const auto n = std::stol(l.substr(1));
            if (n < 0) {
                return {};
            }
            while (_buf.size() < static_cast<std::size_t>(n) + 2) {
                char tmp[4096];
                const auto r = _sock.read_some(boost::asio::buffer(tmp));
                _buf.append(tmp, r);
            }
            auto s = _buf.substr(0, static_cast<std::size_t>(n));
            _buf.erase(0, static_cast<std::size_t>(n) + 2);
            return s;
        }
        if (l[0] == '*') {
            std::string all;
            const auto n = std::stol(l.substr(1));
            for (long i = 0; i < n; ++i) {
                all += reply() + "\n";
            }
            return all;
        }
        return l;
    }

    boost::asio::io_context _io;
    boost::asio::ip::tcp::socket _sock;
    std::string _buf;
};

class node_process {
public:
    node_process(const std::string& bin, std::uint16_t port, int index) : _port(port) {
        _dir = std::filesystem::temp_directory_path() /
               ("kythira-bus-" + std::to_string(::getpid()) + "-" + std::to_string(port));
        std::filesystem::create_directories(_dir);
        _pid = ::fork();  // NOLINT(cppcoreguidelines-prefer-member-initializer)
        BOOST_REQUIRE(_pid >= 0);
        if (_pid == 0) {
            std::vector<std::string> args{
                bin, "--port", std::to_string(port), "--bind", "127.0.0.1", "--cluster-enabled",
                "yes", "--cluster-node-timeout", "2000", "--cluster-announce-ip", "127.0.0.1",
                "--cluster-announce-hostname", "node-" + std::to_string(index),
                "--cluster-config-file", (_dir / "nodes.conf").string(),
                // A replica that lost its sync may still
                // fail over: this test is about votes.
                "--cluster-replica-validity-factor", "0", "--repl-diskless-sync-delay", "0",
                "--save", "", "--appendonly", "no", "--dir", _dir.string()};
            std::vector<char*> argv;
            for (auto& a : args) {
                argv.push_back(a.data());
            }
            argv.push_back(nullptr);
            ::execvp(bin.c_str(), argv.data());
            ::_exit(127);
        }
        for (int i = 0; i < 200 && !_client; ++i) {
            try {
                _client = std::make_unique<resp_line>(port);
            } catch (const std::exception&) {
                std::this_thread::sleep_for(25ms);
            }
        }
        BOOST_REQUIRE(_client);
    }
    node_process(const node_process&) = delete;
    auto operator=(const node_process&) -> node_process& = delete;
    ~node_process() { kill(SIGTERM); }

    void kill(int sig) {
        if (_pid <= 0) {
            return;
        }
        _client.reset();
        ::kill(_pid, sig);
        int st = 0;
        ::waitpid(_pid, &st, 0);
        _pid = -1;
        std::error_code ec;
        std::filesystem::remove_all(_dir, ec);
    }

    auto call(const std::vector<std::string>& argv) -> std::string { return _client->call(argv); }
    [[nodiscard]] auto port() const -> std::uint16_t { return _port; }
    [[nodiscard]] auto alive() const -> bool { return _pid > 0; }

private:
    std::filesystem::path _dir;
    std::uint16_t _port;
    pid_t _pid = -1;
    std::unique_ptr<resp_line> _client;
};

auto wait_until(const std::function<bool()>& pred, std::chrono::milliseconds limit) -> bool {
    const auto end = std::chrono::steady_clock::now() + limit;
    while (std::chrono::steady_clock::now() < end) {
        if (pred()) {
            return true;
        }
        std::this_thread::sleep_for(100ms);
    }
    return pred();
}

auto lines_of(const std::string& text) -> std::vector<std::string> {
    std::vector<std::string> out;
    std::size_t at = 0;
    while (at < text.size()) {
        auto end = text.find('\n', at);
        if (end == std::string::npos) {
            end = text.size();
        }
        if (end > at) {
            out.push_back(text.substr(at, end - at));
        }
        at = end + 1;
    }
    return out;
}

/// `CLUSTER NODES`'s line for `id`, or empty.
auto nodes_line(node_process& n, const std::string& id) -> std::string {
    for (const auto& l : lines_of(n.call({"CLUSTER", "NODES"}))) {
        if (l.starts_with(id + " ")) {
            return l;
        }
    }
    return {};
}

auto my_id(node_process& n) -> std::string {
    auto r = n.call({"CLUSTER", "MYID"});
    return r.substr(0, 40);
}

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
    std::vector<std::unique_ptr<node_process>> nodes;
    for (int i = 0; i < 6; ++i) {
        nodes.push_back(
            std::make_unique<node_process>(bin, static_cast<std::uint16_t>(base + i), i));
    }
    std::vector<std::string> ids;
    for (auto& n : nodes) {
        ids.push_back(my_id(*n));
    }
    // Three primaries with a third of the slots each, then MEET, then replicas.
    const std::vector<std::pair<int, int>> ranges{{0, 5460}, {5461, 10922}, {10923, 16383}};
    for (int i = 0; i < 3; ++i) {
        BOOST_TEST(nodes[i]->call({"CLUSTER", "ADDSLOTSRANGE", std::to_string(ranges[i].first),
                                   std::to_string(ranges[i].second)}) == "+OK");
    }
    for (int i = 1; i < 6; ++i) {
        (void)nodes[0]->call({"CLUSTER", "MEET", "127.0.0.1", std::to_string(base + i)});
    }
    BOOST_REQUIRE(wait_until(
        [&] {
            for (auto& n : nodes) {
                if (lines_of(n->call({"CLUSTER", "NODES"})).size() != 6) {
                    return false;
                }
            }
            return true;
        },
        20s));
    for (int i = 3; i < 6; ++i) {
        BOOST_TEST(nodes[i]->call({"CLUSTER", "REPLICATE", ids[i - 3]}) == "+OK");
    }
    BOOST_REQUIRE(wait_until(
        [&] {
            for (auto& n : nodes) {
                if (n->call({"CLUSTER", "INFO"}).find("cluster_state:ok") == std::string::npos) {
                    return false;
                }
            }
            return true;
        },
        30s));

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

    // 6. The slot goes back to its old owner, and every node forgets the member.
    svc.with_member([&](redis_cluster_member& m) {
        m.release_slot(16383, redis_bus_id(ids[2]));
        return 0;
    });
    for (auto& n : nodes) {
        if (n->alive() && nodes_line(*n, my_id(*n)).find("myself,master") != std::string::npos) {
            BOOST_TEST(n->call({"CLUSTER", "SETSLOT", "16383", "NODE", ids[2]}) == "+OK");
        }
    }
    svc.stop();
    for (auto& n : nodes) {
        if (n->alive()) {
            BOOST_TEST(n->call({"CLUSTER", "FORGET", me}) == "+OK");
            BOOST_TEST(nodes_line(*n, me).empty());
        }
    }
}
