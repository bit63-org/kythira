// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file redis_cluster_nodes.hpp
/// @brief Real Redis or Valkey cluster nodes for the membership tests
///        (redis-migration-tooling task 13): processes of
///        KYTHIRA_REDIS_SERVER on free ports, a small RESP client, and a
///        six-node cluster (three primaries, a replica each).

#include <boost/asio.hpp>
#include <boost/test/unit_test.hpp>

#include <chrono>
#include <csignal>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <memory>
#include <string>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>
#include <utility>
#include <vector>

namespace kythira::testing::redis_nodes {

using namespace std::chrono_literals;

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
    node_process(const std::string& bin, std::uint16_t port, int index,
                 std::uint64_t node_timeout_ms = 2000)
        : _port(port) {
        _dir = std::filesystem::temp_directory_path() /
               ("kythira-bus-" + std::to_string(::getpid()) + "-" + std::to_string(port));
        std::filesystem::create_directories(_dir);
        _pid = ::fork();  // NOLINT(cppcoreguidelines-prefer-member-initializer)
        BOOST_REQUIRE(_pid >= 0);
        if (_pid == 0) {
            std::vector<std::string> args{
                bin, "--port", std::to_string(port), "--bind", "127.0.0.1", "--cluster-enabled",
                "yes", "--cluster-node-timeout", std::to_string(node_timeout_ms),
                "--cluster-announce-ip", "127.0.0.1", "--cluster-announce-hostname",
                "node-" + std::to_string(index), "--cluster-config-file",
                (_dir / "nodes.conf").string(),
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

inline auto wait_until(const std::function<bool()>& pred, std::chrono::milliseconds limit) -> bool {
    const auto end = std::chrono::steady_clock::now() + limit;
    while (std::chrono::steady_clock::now() < end) {
        if (pred()) {
            return true;
        }
        std::this_thread::sleep_for(100ms);
    }
    return pred();
}

inline auto lines_of(const std::string& text) -> std::vector<std::string> {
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
inline auto nodes_line(node_process& n, const std::string& id) -> std::string {
    for (const auto& l : lines_of(n.call({"CLUSTER", "NODES"}))) {
        if (l.starts_with(id + " ")) {
            return l;
        }
    }
    return {};
}

inline auto my_id(node_process& n) -> std::string {
    auto r = n.call({"CLUSTER", "MYID"});
    return r.substr(0, 40);
}

/// Six nodes on `base`..`base + 5` (bus ports 10000 above): three
/// primaries with a third of the slots each, a replica each, every node
/// reporting `cluster_state:ok`. `ids` gets each node's id.
inline auto start_cluster(const std::string& bin, std::uint16_t base, std::vector<std::string>& ids,
                          std::uint64_t node_timeout_ms = 2000)
    -> std::vector<std::unique_ptr<node_process>> {
    std::vector<std::unique_ptr<node_process>> nodes;
    for (int i = 0; i < 6; ++i) {
        nodes.push_back(std::make_unique<node_process>(bin, static_cast<std::uint16_t>(base + i), i,
                                                       node_timeout_ms));
    }
    ids.clear();
    for (auto& n : nodes) {
        ids.push_back(my_id(*n));
    }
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
    return nodes;
}

}  // namespace kythira::testing::redis_nodes
