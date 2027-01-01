// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

/// The blocking list commands on a running cluster
/// (.kiro/specs/redis-general-data-types/ task 24, design Component 12,
/// Requirement 27): a push wakes a client blocked on another node, clients
/// on one front end are served in arrival order, timeouts answer null, and
/// killing a group's leader while clients are blocked loses no push.

#define BOOST_TEST_MODULE redis_blocking_test
#include <boost/test/unit_test.hpp>

#include "multi_raft_test_fabric.hpp"

#include <raft/console_logger.hpp>
#include <raft/future_default.hpp>
#include <raft/metrics.hpp>
#include <raft/multi_raft_impl.hpp>
#include <raft/persistence.hpp>

#include <kythira/redis/redis_gateway_impl.hpp>
#include <kythira/redis/redis_kv_state_machine.hpp>
#include "support/redis_raft_bundles.hpp"

#if !defined(KYTHIRA_FUTURE_BACKEND_STDEXEC) && !defined(KYTHIRA_FUTURE_BACKEND_BOOST)
#include <folly/init/Init.h>
#endif

#include <boost/asio.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <future>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#if !defined(KYTHIRA_FUTURE_BACKEND_STDEXEC) && !defined(KYTHIRA_FUTURE_BACKEND_BOOST)
namespace {
struct folly_init_fixture {
    folly_init_fixture() {
        int argc = 1;
        char* argv_data[] = {const_cast<char*>("redis_blocking_test"), nullptr};
        char** argv = argv_data;
        _init = std::make_unique<folly::Init>(&argc, &argv);
    }
    std::unique_ptr<folly::Init> _init;
};
}  // namespace
BOOST_GLOBAL_FIXTURE(folly_init_fixture);
#endif

using namespace std::chrono_literals;
namespace {

using kythira::testing::fabric_client;
using kythira::testing::fabric_server;
using kythira::testing::message_fabric;

using key_type = std::string;
using group_id_type = std::uint64_t;
using node_id_t = std::uint64_t;

using host_types = kythira::test_bundles::fabric_redis_kv;

using host_type = kythira::multi_raft<host_types, key_type, group_id_type>;
using config_type = kythira::multi_raft_config<host_types, key_type, group_id_type>;
using descriptor_type = kythira::shard_descriptor<group_id_type, key_type, node_id_t>;
using gateway_type =
    kythira::redis_gateway<host_type, kythira::console_logger, kythira::noop_metrics>;

constexpr std::uint32_t k_kdf_iters = 1000;
constexpr node_id_t k_nodes = 3;

auto acl_text() -> std::string {
    return "user ops " + kythira::redis_acl::hash_secret("ops-secret", k_kdf_iters) + " admin *\n" +
           "user farm " + kythira::redis_acl::hash_secret("farm-secret", k_kdf_iters) +
           " read_write * allchannels\n" + "user kythira-internal " +
           kythira::redis_acl::hash_secret("internal-secret", k_kdf_iters) + " read_write *\n";
}

class resp_client {
public:
    explicit resp_client(std::uint16_t port) : _socket(_io) {
        _socket.connect({boost::asio::ip::make_address("127.0.0.1"), port});
    }
    auto call(const std::vector<std::string>& argv) -> std::string {
        std::string out = "*" + std::to_string(argv.size()) + "\r\n";
        for (const auto& a : argv) {
            out += "$" + std::to_string(a.size()) + "\r\n" + a + "\r\n";
        }
        boost::asio::write(_socket, boost::asio::buffer(out));
        std::size_t len = 0;
        while ((len = kythira::resp_reply_length(_buffer)) == 0) {
            std::array<char, 65536> chunk{};
            boost::system::error_code ec;
            const auto n = _socket.read_some(boost::asio::buffer(chunk), ec);
            if (ec) {
                throw std::runtime_error("connection closed: " + ec.message());
            }
            _buffer.append(chunk.data(), n);
        }
        auto reply = _buffer.substr(0, len);
        _buffer.erase(0, len);
        return reply;
    }

    /// Sends a command without waiting for a reply (`CLIENT REPLY OFF`
    /// and `SKIP` send none).
    auto send(const std::vector<std::string>& argv) -> void {
        std::string out = "*" + std::to_string(argv.size()) + "\r\n";
        for (const auto& a : argv) {
            out += "$" + std::to_string(a.size()) + "\r\n" + a + "\r\n";
        }
        boost::asio::write(_socket, boost::asio::buffer(out));
    }

    /// The next reply, for a connection that streams (MONITOR).
    auto read() -> std::string {
        std::size_t len = 0;
        while ((len = kythira::resp_reply_length(_buffer)) == 0) {
            std::array<char, 65536> chunk{};
            boost::system::error_code ec;
            const auto n = _socket.read_some(boost::asio::buffer(chunk), ec);
            if (ec) {
                throw std::runtime_error("connection closed: " + ec.message());
            }
            _buffer.append(chunk.data(), n);
        }
        auto reply = _buffer.substr(0, len);
        _buffer.erase(0, len);
        return reply;
    }

    /// Hangs up, waking a call blocked in a read on another thread.
    void hang_up() {
        boost::system::error_code ec;
        (void)_socket.shutdown(boost::asio::ip::tcp::socket::shutdown_both, ec);
    }

private:
    boost::asio::io_context _io;
    boost::asio::ip::tcp::socket _socket;
    std::string _buffer;
};

auto bulk(const std::string& s) -> std::string {
    return "$" + std::to_string(s.size()) + "\r\n" + s + "\r\n";
}

auto arr(std::initializer_list<std::string> elems) -> std::string {
    std::string out = "*" + std::to_string(elems.size()) + "\r\n";
    for (const auto& e : elems) {
        out += e;
    }
    return out;
}

/// Three data nodes with co-located gateways, two groups split at "m".
/// Watch leases are short, so renewals run during a test.
class cluster {
public:
    explicit cluster(std::chrono::milliseconds lease = 1500ms, bool pubsub = false) {
        _acl.reload(acl_text());
        for (node_id_t id = 1; id <= k_nodes; ++id) {
            _hosts.push_back(std::make_unique<host_type>(make_config(id)));
            for (const auto& d : founding_groups()) {
                _hosts.back()->create_group(d);
            }
        }
        for (auto& h : _hosts) {
            h->start();
        }
        for (node_id_t id = 1; id <= k_nodes; ++id) {
            kythira::redis_gateway_config cfg;
            cfg._listen = "127.0.0.1:0";
            cfg._internal_secret = "internal-secret";
            cfg._io_threads = 1;
            cfg._worker_threads = 4;
            cfg._command_timeout = 2000ms;
            cfg._allow_plaintext_forwarding = true;
            cfg._blocking = true;
            cfg._immutable_values = false;
            cfg._block_watch_lease = lease;
            cfg._pubsub = pubsub;
            _gateways.push_back(std::make_unique<gateway_type>(
                *_hosts[id - 1], _acl, _logger, _metrics, cfg,
                [this](const node_id_t& to) -> std::optional<std::string> {
                    if (to < 1 || to > _gateways.size() || !_gateways[to - 1]) {
                        return std::nullopt;
                    }
                    return "127.0.0.1:" + std::to_string(_gateways[to - 1]->port());
                }));
        }
        for (auto& g : _gateways) {
            g->start();
        }
        _running = true;
        for (auto& h : _hosts) {
            _drivers.emplace_back([this, p = h.get()] {
                while (_running.load()) {
                    p->tick();
                    std::this_thread::sleep_for(5ms);
                }
            });
        }
    }

    ~cluster() {
        _running = false;
        for (auto& t : _drivers) {
            t.join();
        }
        for (auto& g : _gateways) {
            g->stop();
        }
        for (auto& h : _hosts) {
            h->stop();
        }
    }

    cluster(const cluster&) = delete;
    auto operator=(const cluster&) -> cluster& = delete;

    [[nodiscard]] auto port(node_id_t id) -> std::uint16_t { return _gateways.at(id - 1)->port(); }

    /// The leader of group `g` among the nodes not cut off, or 0.
    [[nodiscard]] auto leader_of(group_id_type g) -> node_id_t {
        for (node_id_t id = 1; id <= k_nodes; ++id) {
            auto* n = _hosts[id - 1]->group_node(g);
            if (!_isolated[id - 1].load() && n != nullptr && n->is_leader()) {
                return id;
            }
        }
        return 0;
    }

    /// Cuts a node's Raft traffic both ways; its gateway stays up.
    void isolate(node_id_t id) {
        _isolated[id - 1] = true;
        for (node_id_t other = 1; other <= k_nodes; ++other) {
            if (other != id) {
                _fabric.partition(id, other);
                _fabric.partition(other, id);
            }
        }
    }

    auto await(const std::function<bool()>& f, std::chrono::milliseconds budget) -> bool {
        const auto deadline = std::chrono::steady_clock::now() + budget;
        while (std::chrono::steady_clock::now() < deadline) {
            if (f()) {
                return true;
            }
            std::this_thread::sleep_for(20ms);
        }
        return f();
    }

    /// Both groups have leaders and the typed-values gate is up.
    void ready() {
        BOOST_REQUIRE(await([&] { return leader_of(1) != 0 && leader_of(2) != 0; }, 20s));
        auto ops = client(1, "ops");
        std::string r;
        for (int attempt = 0; attempt < 50 && r != "+OK\r\n"; ++attempt) {
            r = ops->call({"KYTHIRA.FORMAT", "UPGRADE", "3"});
            if (r != "+OK\r\n") {
                std::this_thread::sleep_for(100ms);
            }
        }
        BOOST_REQUIRE_EQUAL(r, "+OK\r\n");
    }

    auto client(node_id_t id, const std::string& user = "farm") -> std::unique_ptr<resp_client> {
        auto c = std::make_unique<resp_client>(port(id));
        BOOST_REQUIRE_EQUAL(c->call({"AUTH", user, user + "-secret"}), "+OK\r\n");
        return c;
    }

    /// INFO's `blocked_clients` on node `id`.
    auto blocked(node_id_t id) -> long {
        auto ops = client(id, "ops");
        const auto info = ops->call({"INFO", "clients"});
        const auto at = info.find("blocked_clients:");
        if (at == std::string::npos) {
            return -1;
        }
        return std::stol(info.substr(at + 16));
    }

private:
    static auto founding_groups() -> std::vector<descriptor_type> {
        const std::vector<node_id_t> voters{1, 2, 3};
        return {
            descriptor_type{._group_id = 1,
                            ._range = kythira::shard_range<key_type>{._start = std::nullopt,
                                                                     ._end = key_type{"m"}},
                            ._epoch = kythira::shard_epoch{},
                            ._voters = voters},
            descriptor_type{._group_id = 2,
                            ._range = kythira::shard_range<key_type>{._start = key_type{"m"},
                                                                     ._end = std::nullopt},
                            ._epoch = kythira::shard_epoch{},
                            ._voters = voters},
        };
    }

    auto make_config(node_id_t id) -> config_type {
        config_type cfg{
            .node_id = id,
            .network_client = fabric_client{_fabric, id},
            .network_server = fabric_server{_fabric, id},
            .store_factory =
                [](const group_id_type&) { return host_types::persistence_engine_type{}; },
        };
        cfg.config._election_timeout_min = 300ms;
        cfg.config._election_timeout_max = 600ms;
        cfg.config._heartbeat_interval = 50ms;
        cfg.hibernation = kythira::hibernation_mode::off;
        cfg.executor_stripes = 2;
        cfg.automatic_split_merge_enabled = false;
        cfg.partitioner = kythira::make_partitioner<key_type>(kythira::redis_kv_partitioner{});
        cfg.logger_factory = [](const group_id_type&) {
            return kythira::console_logger{kythira::log_level::warning};
        };
        return cfg;
    }

    message_fabric _fabric{8};
    std::array<std::atomic<bool>, k_nodes> _isolated{};
    kythira::redis_acl _acl;
    kythira::console_logger _logger{kythira::log_level::warning};
    kythira::noop_metrics _metrics;
    std::vector<std::unique_ptr<host_type>> _hosts;
    std::vector<std::unique_ptr<gateway_type>> _gateways;
    std::vector<std::thread> _drivers;
    std::atomic<bool> _running{false};
};

/// A write retried through elections.
auto push(resp_client& c, const std::vector<std::string>& argv) -> std::string {
    std::string r;
    for (int attempt = 0; attempt < 100; ++attempt) {
        r = c.call(argv);
        if (r.rfind(':', 0) == 0) {
            break;
        }
        std::this_thread::sleep_for(100ms);
    }
    return r;
}

/// Runs a blocking command on its own connection and thread.
struct blocked_call {
    blocked_call(cluster& c, node_id_t node, std::vector<std::string> argv)
        : _client(c.client(node)) {
        _reply = std::async(std::launch::async,
                            [this, argv = std::move(argv)] { return _client->call(argv); });
    }
    auto get(std::chrono::milliseconds budget = 20s) -> std::string {
        if (_reply.wait_for(budget) != std::future_status::ready) {
            return "(still blocked)";
        }
        try {
            return _reply.get();
        } catch (const std::exception& e) {
            return std::string("(") + e.what() + ")";
        }
    }
    [[nodiscard]] auto ready() -> bool { return _reply.wait_for(0ms) == std::future_status::ready; }
    std::unique_ptr<resp_client> _client;
    std::future<std::string> _reply;
};

}  // namespace

BOOST_AUTO_TEST_SUITE(blocking)

BOOST_AUTO_TEST_CASE(a_push_on_another_node_wakes_a_blocked_client,
                     *boost::unit_test::timeout(120)) {
    cluster c;
    c.ready();
    // "a" is in group 1, "q" in group 2: one wait each way.
    for (const std::string key : {"a", "q"}) {
        blocked_call b(c, 1, {"BLPOP", key, "0"});
        BOOST_REQUIRE(c.await([&] { return c.blocked(1) == 1; }, 5s));
        std::this_thread::sleep_for(200ms);
        BOOST_TEST(!b.ready());
        auto w = c.client(3);
        BOOST_TEST(push(*w, {"RPUSH", key, "x", "y"}) == ":2\r\n");
        BOOST_TEST(b.get() == arr({bulk(key), bulk("x")}));
        BOOST_TEST(w->call({"LRANGE", key, "0", "-1"}) == arr({bulk("y")}));
        BOOST_TEST(c.await([&] { return c.blocked(1) == 0; }, 5s));
    }
    // An element already there answers at once; the second key of a
    // BLPOP serves when the first is empty.
    auto w = c.client(2);
    BOOST_TEST(w->call({"BLPOP", "none", "a", "0"}) == arr({bulk("a"), bulk("y")}));
}

BOOST_AUTO_TEST_CASE(clients_on_one_front_end_are_served_in_arrival_order,
                     *boost::unit_test::timeout(120)) {
    cluster c;
    c.ready();
    std::vector<std::unique_ptr<blocked_call>> calls;
    for (int i = 0; i < 4; ++i) {
        calls.push_back(
            std::make_unique<blocked_call>(c, 2, std::vector<std::string>{"BLPOP", "fifo", "0"}));
        BOOST_REQUIRE(c.await([&] { return c.blocked(2) == i + 1; }, 5s));
    }
    auto w = c.client(1);
    BOOST_TEST(push(*w, {"RPUSH", "fifo", "e1", "e2", "e3"}) == ":3\r\n");
    BOOST_TEST(calls[0]->get() == arr({bulk("fifo"), bulk("e1")}));
    BOOST_TEST(calls[1]->get() == arr({bulk("fifo"), bulk("e2")}));
    BOOST_TEST(calls[2]->get() == arr({bulk("fifo"), bulk("e3")}));
    std::this_thread::sleep_for(300ms);
    BOOST_TEST(!calls[3]->ready());
    BOOST_TEST(push(*w, {"LPUSH", "fifo", "e4"}) == ":1\r\n");
    BOOST_TEST(calls[3]->get() == arr({bulk("fifo"), bulk("e4")}));
}

BOOST_AUTO_TEST_CASE(timeouts_answer_null_and_errors_answer_at_once,
                     *boost::unit_test::timeout(120)) {
    cluster c;
    c.ready();
    auto cl = c.client(1);
    auto t0 = std::chrono::steady_clock::now();
    BOOST_TEST(cl->call({"BLPOP", "empty", "0.3"}) == "*-1\r\n");
    BOOST_CHECK(std::chrono::steady_clock::now() - t0 >= 300ms);
    BOOST_TEST(cl->call({"BLMOVE", "empty", "d", "LEFT", "LEFT", "0.1"}) == "$-1\r\n");
    BOOST_TEST(cl->call({"BRPOPLPUSH", "empty", "d", "0.1"}) == "$-1\r\n");
    BOOST_TEST(cl->call({"BLMPOP", "0.1", "1", "empty", "LEFT"}) == "*-1\r\n");
    // The connection works after a timeout.
    BOOST_TEST(cl->call({"PING"}) == "+PONG\r\n");
    // RESP3's null.
    auto r3 = std::make_unique<resp_client>(c.port(1));
    BOOST_TEST(r3->call({"HELLO", "3", "AUTH", "farm", "farm-secret"}).rfind('%', 0) == 0);
    BOOST_TEST(r3->call({"BRPOP", "empty", "0.1"}) == "_\r\n");
    BOOST_TEST(r3->call({"BLMOVE", "empty", "d", "LEFT", "LEFT", "0.1"}) == "_\r\n");

    BOOST_TEST(cl->call({"SET", "str", "v"}) == "+OK\r\n");
    BOOST_TEST(cl->call({"BLPOP", "str", "0"}).rfind("-WRONGTYPE", 0) == 0);
    BOOST_TEST(cl->call({"BLPOP", "k", "-1"}) == "-ERR timeout is negative\r\n");
    BOOST_TEST(cl->call({"BLPOP", "k", "soon"}) ==
               "-ERR timeout is not a float or out of range\r\n");
    BOOST_TEST(cl->call({"BLMPOP", "0", "0", "k", "LEFT"}) ==
               "-ERR numkeys should be greater than 0\r\n");
    BOOST_TEST(cl->call({"BLMOVE", "a", "b", "UP", "LEFT", "0"}) == "-ERR syntax error\r\n");
    BOOST_TEST(cl->call({"BLMOVE", "a", "z", "LEFT", "LEFT", "0"}).rfind("-CROSSSLOT", 0) == 0);
    BOOST_TEST(c.blocked(1) == 0);
}

BOOST_AUTO_TEST_CASE(blmove_brpoplpush_and_blmpop_wake_on_a_push, *boost::unit_test::timeout(120)) {
    cluster c;
    c.ready();
    auto w = c.client(3);
    {
        // Both keys in group 2: without transactions a move stays in one
        // group (CROSSSLOT otherwise, before any wait).
        blocked_call b(c, 1, {"BLMOVE", "src", "zdst", "LEFT", "RIGHT", "0"});
        BOOST_REQUIRE(c.await([&] { return c.blocked(1) == 1; }, 5s));
        BOOST_TEST(push(*w, {"RPUSH", "src", "s1", "s2"}) == ":2\r\n");
        BOOST_TEST(b.get() == bulk("s1"));
        BOOST_TEST(w->call({"LRANGE", "zdst", "0", "-1"}) == arr({bulk("s1")}));
    }
    {
        blocked_call b(c, 2, {"BRPOPLPUSH", "src2", "sdst2", "5"});
        BOOST_REQUIRE(c.await([&] { return c.blocked(2) == 1; }, 5s));
        BOOST_TEST(push(*w, {"RPUSH", "src2", "p1", "p2"}) == ":2\r\n");
        BOOST_TEST(b.get() == bulk("p2"));
        BOOST_TEST(w->call({"LRANGE", "sdst2", "0", "-1"}) == arr({bulk("p2")}));
    }
    {
        blocked_call b(c, 1, {"BLMPOP", "0", "2", "x1", "y1", "RIGHT", "COUNT", "2"});
        BOOST_REQUIRE(c.await([&] { return c.blocked(1) == 1; }, 5s));
        BOOST_TEST(push(*w, {"RPUSH", "y1", "1", "2", "3"}) == ":3\r\n");
        BOOST_TEST(b.get() == arr({bulk("y1"), arr({bulk("3"), bulk("2")})}));
    }
}

// Sorted sets need format level 8 on both groups: a peer gate on each
// group's leader, through a key it owns ("a" in group 1, "q" in group 2).
BOOST_AUTO_TEST_CASE(sorted_set_pops_wake_on_a_write, *boost::unit_test::timeout(120)) {
    if constexpr (gateway_type::k_node_format_level < kythira::k_redis_zset_level) {
        return;
    }
    cluster c;
    c.ready();
    const auto level = std::to_string(gateway_type::k_node_format_level);
    for (const auto& [group, key] : {std::pair<group_id_type, std::string>{1, "a"}, {2, "q"}}) {
        resp_client peer(c.port(c.leader_of(group)));
        BOOST_REQUIRE_EQUAL(peer.call({"AUTH", "kythira-internal", "internal-secret"}), "+OK\r\n");
        BOOST_REQUIRE_EQUAL(peer.call({"KYTHIRA.FORMAT", "GATE", level, key}), "+OK\r\n");
    }
    for (node_id_t n = 1; n <= k_nodes; ++n) {
        auto r = c.client(n);
        for (const std::string key : {"a", "q"}) {
            BOOST_REQUIRE(c.await([&] { return r->call({"ZCARD", key}) == ":0\r\n"; }, 10s));
        }
    }
    auto w = c.client(3);
    {
        // "ka" in group 1, "qz" in group 2.
        blocked_call b(c, 1, {"BZPOPMIN", "ka", "qz", "0"});
        BOOST_REQUIRE(c.await([&] { return c.blocked(1) == 1; }, 5s));
        std::this_thread::sleep_for(200ms);
        BOOST_TEST(!b.ready());
        BOOST_TEST(push(*w, {"ZADD", "qz", "2", "m2", "1", "m1"}) == ":2\r\n");
        BOOST_TEST(b.get() == arr({bulk("qz"), bulk("m1"), bulk("1")}));
        BOOST_TEST(w->call({"ZRANGE", "qz", "0", "-1"}) == arr({bulk("m2")}));
    }
    // A member already there answers at once, from the first key holding
    // one.
    BOOST_TEST(w->call({"BZPOPMAX", "ka", "qz", "0"}) == arr({bulk("qz"), bulk("m2"), bulk("2")}));
    {
        blocked_call b(c, 2, {"BZMPOP", "0", "2", "qa", "qb", "MAX", "COUNT", "2"});
        BOOST_REQUIRE(c.await([&] { return c.blocked(2) == 1; }, 5s));
        BOOST_TEST(push(*w, {"ZADD", "qb", "1", "a", "2", "b", "3", "c"}) == ":3\r\n");
        BOOST_TEST(b.get() == arr({bulk("qb"), arr({arr({bulk("c"), bulk("3")}),
                                                    arr({bulk("b"), bulk("2")})})}));
    }
    // Timeouts answer null; waiting does not change a type error.
    auto cl = c.client(1);
    BOOST_TEST(cl->call({"BZPOPMIN", "empty", "0.1"}) == "*-1\r\n");
    BOOST_TEST(cl->call({"BZMPOP", "0.1", "1", "empty", "MIN"}) == "*-1\r\n");
    BOOST_TEST(cl->call({"SET", "str", "v"}) == "+OK\r\n");
    BOOST_TEST(cl->call({"BZPOPMIN", "str", "0"}).rfind("-WRONGTYPE", 0) == 0);
    BOOST_TEST(cl->call({"BZMPOP", "0", "0", "k", "MIN"}) ==
               "-ERR numkeys should be greater than 0\r\n");
    BOOST_TEST(cl->call({"BZPOPMAX", "k", "-1"}) == "-ERR timeout is negative\r\n");
    // RESP3: the score as a double, and RESP3's null.
    auto r3 = std::make_unique<resp_client>(c.port(1));
    BOOST_TEST(r3->call({"HELLO", "3", "AUTH", "farm", "farm-secret"}).rfind('%', 0) == 0);
    BOOST_TEST(r3->call({"BZPOPMIN", "empty", "0.1"}) == "_\r\n");
    BOOST_TEST(push(*w, {"ZADD", "ka", "1.5", "x"}) == ":1\r\n");
    BOOST_TEST(r3->call({"BZPOPMIN", "ka", "0"}) == "*3\r\n$2\r\nka\r\n$1\r\nx\r\n,1.5\r\n");
    BOOST_TEST(c.blocked(1) == 0);
}

// XREAD BLOCK (task 39) parks as the pops do, with `$` resolved when it
// arrives; streams need format level 9 on both groups.
BOOST_AUTO_TEST_CASE(xread_block_wakes_on_an_xadd, *boost::unit_test::timeout(120)) {
    if constexpr (gateway_type::k_node_format_level < kythira::k_redis_stream_level) {
        return;
    }
    cluster c;
    c.ready();
    const auto level = std::to_string(gateway_type::k_node_format_level);
    for (const auto& [group, key] : {std::pair<group_id_type, std::string>{1, "a"}, {2, "q"}}) {
        resp_client peer(c.port(c.leader_of(group)));
        BOOST_REQUIRE_EQUAL(peer.call({"AUTH", "kythira-internal", "internal-secret"}), "+OK\r\n");
        BOOST_REQUIRE_EQUAL(peer.call({"KYTHIRA.FORMAT", "GATE", level, key}), "+OK\r\n");
    }
    for (node_id_t n = 1; n <= k_nodes; ++n) {
        auto r = c.client(n);
        for (const std::string key : {"a", "q"}) {
            BOOST_REQUIRE(c.await([&] { return r->call({"XLEN", key}) == ":0\r\n"; }, 10s));
        }
    }
    auto w = c.client(3);
    BOOST_TEST(w->call({"XADD", "qs", "1-0", "f", "old"}) == bulk("1-0"));
    {
        // `$` is what "qs" held when XREAD arrived; "ka" is on group 1.
        blocked_call b(c, 1, {"XREAD", "BLOCK", "0", "STREAMS", "ka", "qs", "$", "$"});
        BOOST_REQUIRE(c.await([&] { return c.blocked(1) == 1; }, 5s));
        std::this_thread::sleep_for(200ms);
        BOOST_TEST(!b.ready());
        BOOST_TEST(w->call({"XADD", "qs", "2-0", "f", "new"}) == bulk("2-0"));
        BOOST_TEST(
            b.get() ==
            arr({arr({bulk("qs"), arr({arr({bulk("2-0"), arr({bulk("f"), bulk("new")})})})})}));
    }
    // Entries already past the ID answer at once.
    BOOST_TEST(w->call({"XREAD", "BLOCK", "0", "STREAMS", "qs", "1-0"}) ==
               arr({arr({bulk("qs"), arr({arr({bulk("2-0"), arr({bulk("f"), bulk("new")})})})})}));
    // A timeout answers null; a type error does not wait.
    auto cl = c.client(1);
    BOOST_TEST(cl->call({"XREAD", "BLOCK", "100", "STREAMS", "qs", "$"}) == "*-1\r\n");
    BOOST_TEST(cl->call({"SET", "str", "v"}) == "+OK\r\n");
    BOOST_TEST(cl->call({"XREAD", "BLOCK", "0", "STREAMS", "str", "$"}).rfind("-WRONGTYPE", 0) ==
               0);
    BOOST_TEST(cl->call({"XREAD", "BLOCK", "-1", "STREAMS", "qs", "$"}) ==
               "-ERR timeout is negative\r\n");
    // RESP3: a map of streams, and RESP3's null on a timeout.
    auto r3 = std::make_unique<resp_client>(c.port(1));
    BOOST_TEST(r3->call({"HELLO", "3", "AUTH", "farm", "farm-secret"}).rfind('%', 0) == 0);
    BOOST_TEST(r3->call({"XREAD", "BLOCK", "100", "STREAMS", "qs", "$"}) == "_\r\n");
    BOOST_TEST(r3->call({"XREAD", "STREAMS", "qs", "1-0"}) ==
               "%1\r\n$2\r\nqs\r\n*1\r\n*2\r\n$3\r\n2-0\r\n*2\r\n$1\r\nf\r\n$3\r\nnew\r\n");
    BOOST_TEST(c.blocked(1) == 0);
}

// XREADGROUP BLOCK (task 40b) waits for an entry past the group's
// last-delivered ID; an XADD serves one waiter, a write that adds no entry
// serves none, and destroying the group answers NOGROUP, as in Redis 7.4.
// Waiting never writes: the consumers' seen times stay where they were.
BOOST_AUTO_TEST_CASE(xreadgroup_block_waits_for_a_new_entry, *boost::unit_test::timeout(120)) {
    if constexpr (gateway_type::k_node_format_level < kythira::k_redis_stream_group_level) {
        return;
    }
    cluster c;
    c.ready();
    const auto level = std::to_string(gateway_type::k_node_format_level);
    for (const auto& [group, key] : {std::pair<group_id_type, std::string>{1, "a"}, {2, "q"}}) {
        resp_client peer(c.port(c.leader_of(group)));
        BOOST_REQUIRE_EQUAL(peer.call({"AUTH", "kythira-internal", "internal-secret"}), "+OK\r\n");
        BOOST_REQUIRE_EQUAL(peer.call({"KYTHIRA.FORMAT", "GATE", level, key}), "+OK\r\n");
    }
    auto w = c.client(3);
    BOOST_REQUIRE(c.await(
        [&] { return w->call({"XGROUP", "CREATE", "qs", "g", "$", "MKSTREAM"}) == "+OK\r\n"; },
        10s));
    const auto entry = [](const std::string& id, const std::string& v) {
        return arr({arr({bulk("qs"), arr({arr({bulk(id), arr({bulk("f"), bulk(v)})})})})});
    };
    {
        blocked_call one(
            c, 1,
            {"XREADGROUP", "GROUP", "g", "c1", "COUNT", "1", "BLOCK", "0", "STREAMS", "qs", ">"});
        BOOST_REQUIRE(c.await([&] { return c.blocked(1) == 1; }, 5s));
        blocked_call two(
            c, 1,
            {"XREADGROUP", "GROUP", "g", "c2", "COUNT", "1", "BLOCK", "0", "STREAMS", "qs", ">"});
        BOOST_REQUIRE(c.await([&] { return c.blocked(1) == 2; }, 5s));
        // A write to the key that adds no entry wakes nobody for good.
        BOOST_TEST(w->call({"XGROUP", "CREATECONSUMER", "qs", "g", "c9"}) == ":1\r\n");
        std::this_thread::sleep_for(500ms);
        BOOST_TEST(!one.ready());
        BOOST_TEST(!two.ready());
        // Neither waiter wrote its seen time while it waited.
        const auto consumers = w->call({"XINFO", "CONSUMERS", "qs", "g"});
        for (const std::string name : {"c1", "c2"}) {
            const auto at = consumers.find("$2\r\n" + name + "\r\n");
            BOOST_REQUIRE(at != std::string::npos);
            const std::string field = "$4\r\nidle\r\n:";
            const auto idle = consumers.find(field, at);
            BOOST_REQUIRE(idle != std::string::npos);
            BOOST_TEST(std::stoll(consumers.substr(idle + field.size())) >= 400);
        }
        BOOST_TEST(w->call({"XADD", "qs", "1-0", "f", "v"}) == bulk("1-0"));
        BOOST_REQUIRE(c.await([&] { return one.ready() || two.ready(); }, 10s));
        std::this_thread::sleep_for(300ms);
        BOOST_TEST(one.ready() != two.ready());
        BOOST_TEST(w->call({"XADD", "qs", "2-0", "f", "w"}) == bulk("2-0"));
        const auto first = one.get();
        const auto second = two.get();
        BOOST_TEST(((first == entry("1-0", "v") && second == entry("2-0", "w")) ||
                    (first == entry("2-0", "w") && second == entry("1-0", "v"))));
    }
    // A timeout answers null; a history ID answers at once.
    auto cl = c.client(1);
    BOOST_TEST(cl->call({"XREADGROUP", "GROUP", "g", "c1", "BLOCK", "100", "STREAMS", "qs", ">"}) ==
               "*-1\r\n");
    BOOST_TEST(cl->call({"XREADGROUP", "GROUP", "g", "c1", "BLOCK", "0", "STREAMS", "qs", "0"})
                   .rfind("*1\r\n", 0) == 0);
    // Destroying the group answers the waiter Redis's NOGROUP.
    {
        blocked_call gone(c, 1,
                          {"XREADGROUP", "GROUP", "g", "c3", "BLOCK", "0", "STREAMS", "qs", ">"});
        BOOST_REQUIRE(c.await([&] { return c.blocked(1) == 1; }, 5s));
        BOOST_TEST(w->call({"XGROUP", "DESTROY", "qs", "g"}) == ":1\r\n");
        BOOST_TEST(gone.get().rfind("-NOGROUP", 0) == 0);
    }
    // RESP3's null on a timeout.
    BOOST_TEST(w->call({"XGROUP", "CREATE", "qs", "g", "$"}) == "+OK\r\n");
    auto r3 = std::make_unique<resp_client>(c.port(1));
    BOOST_TEST(r3->call({"HELLO", "3", "AUTH", "farm", "farm-secret"}).rfind('%', 0) == 0);
    BOOST_TEST(r3->call({"XREADGROUP", "GROUP", "g", "c1", "BLOCK", "100", "STREAMS", "qs", ">"}) ==
               "_\r\n");
    BOOST_TEST(c.blocked(1) == 0);
}

BOOST_AUTO_TEST_CASE(a_client_that_disconnects_while_blocked_takes_nothing,
                     *boost::unit_test::timeout(120)) {
    cluster c;
    c.ready();
    {
        auto gone =
            std::make_unique<blocked_call>(c, 1, std::vector<std::string>{"BLPOP", "d", "0"});
        BOOST_REQUIRE(c.await([&] { return c.blocked(1) == 1; }, 5s));
        // Hanging up ends the call with an error on the client side.
        gone->_client->hang_up();
        (void)gone->get(5s);
    }
    BOOST_REQUIRE(c.await([&] { return c.blocked(1) == 0; }, 5s));
    auto w = c.client(2);
    BOOST_TEST(push(*w, {"RPUSH", "d", "kept"}) == ":1\r\n");
    std::this_thread::sleep_for(300ms);
    BOOST_TEST(w->call({"LRANGE", "d", "0", "-1"}) == arr({bulk("kept")}));
}

// Requirement 27.4: a leader change re-registers every watch, and the pop
// rereads the list, so pushes made while the old leader is cut off, during
// the election and after it, each reach exactly one blocked client.
BOOST_AUTO_TEST_CASE(killing_the_leader_while_clients_are_blocked_loses_no_push,
                     *boost::unit_test::timeout(240)) {
    cluster c;
    c.ready();
    const auto leader = c.leader_of(1);
    BOOST_REQUIRE(leader != 0);
    std::vector<node_id_t> others;
    for (node_id_t id = 1; id <= k_nodes; ++id) {
        if (id != leader) {
            others.push_back(id);
        }
    }
    // Clients blocked on both surviving nodes; their watches are with the
    // leader about to be cut off.
    constexpr int k_clients = 6;
    std::vector<std::unique_ptr<blocked_call>> calls;
    for (int i = 0; i < k_clients; ++i) {
        const auto node = others[static_cast<std::size_t>(i) % others.size()];
        calls.push_back(std::make_unique<blocked_call>(
            c, node, std::vector<std::string>{"BLPOP", "jobs", "0"}));
    }
    BOOST_REQUIRE(
        c.await([&] { return c.blocked(others[0]) + c.blocked(others[1]) == k_clients; }, 10s));
    std::this_thread::sleep_for(300ms);  // the watches registered

    c.isolate(leader);
    auto w = c.client(others[1]);
    std::set<std::string> pushed;
    // Two pushes at once, during the election.
    for (int i = 0; i < 2; ++i) {
        const auto e = "job-" + std::to_string(i);
        BOOST_REQUIRE(push(*w, {"RPUSH", "jobs", e}).rfind(':', 0) == 0);
        pushed.insert(e);
    }
    BOOST_REQUIRE(c.await([&] { return c.leader_of(1) != 0; }, 20s));
    // The rest under the new leader, spread out.
    for (int i = 2; i < k_clients; ++i) {
        const auto e = "job-" + std::to_string(i);
        BOOST_REQUIRE(push(*w, {"RPUSH", "jobs", e}).rfind(':', 0) == 0);
        pushed.insert(e);
        std::this_thread::sleep_for(100ms);
    }
    std::set<std::string> served;
    for (auto& call : calls) {
        const auto r = call->get(30s);
        // [jobs, job-N]
        const auto at = r.find("job-");
        BOOST_TEST_REQUIRE(at != std::string::npos, r);
        served.insert(r.substr(at, r.find('\r', at) - at));
    }
    BOOST_TEST(served == pushed);
    BOOST_TEST(w->call({"LLEN", "jobs"}) == ":0\r\n");
}

// Task 45 (Requirement 45.2): CLIENT LIST and KILL span every gateway,
// CLIENT UNBLOCK answers a parked client, and CLIENT INFO, REPLY,
// NO-EVICT and NO-TOUCH answer as Redis 7.4 does.
BOOST_AUTO_TEST_CASE(client_list_kill_and_unblock_span_the_gateways,
                     *boost::unit_test::timeout(120)) {
    cluster c;
    c.ready();
    auto far = c.client(3);
    BOOST_TEST(far->call({"CLIENT", "SETNAME", "far-away"}) == "+OK\r\n");
    const auto far_id = far->call({"CLIENT", "ID"});
    BOOST_REQUIRE(far_id.starts_with(":"));
    const auto id = far_id.substr(1, far_id.size() - 3);
    auto ops = c.client(1, "ops");
    const auto line_of = [](const std::string& text, const std::string& needle) {
        const auto at = text.find(needle);
        if (at == std::string::npos) {
            return std::string{};
        }
        const auto start = text.rfind('\n', at);
        const auto end = text.find('\n', at);
        return text.substr(start == std::string::npos ? 0 : start + 1,
                           end - (start == std::string::npos ? 0 : start + 1));
    };
    // Node 1 lists node 3's connection, as Redis 7.4 prints a client.
    const auto list = ops->call({"CLIENT", "LIST"});
    const auto line = line_of(list, "name=far-away ");
    BOOST_TEST(line.find("id=" + id + " addr=127.0.0.1:") != std::string::npos, list);
    BOOST_TEST(line.find(" age=") != std::string::npos);
    BOOST_TEST(line.find(" flags=N db=0 sub=0 psub=0 ssub=0 multi=-1 watch=0 qbuf=0 ") !=
               std::string::npos);
    BOOST_TEST(line.find(" events=r cmd=client|id user=farm redir=-1 resp=2 lib-name= lib-ver=") !=
               std::string::npos);
    const auto info = ops->call({"CLIENT", "INFO"});
    BOOST_TEST(info.find(" cmd=client|info user=ops ") != std::string::npos, info);
    BOOST_TEST(info.ends_with("lib-ver=\n\r\n"));
    auto two = c.client(2, "ops");
    BOOST_TEST(two->call({"CLIENT", "LIST", "ID", id}).find("name=far-away") != std::string::npos);
    BOOST_TEST(two->call({"CLIENT", "LIST", "TYPE", "pubsub"}) == "$0\r\n\r\n");
    BOOST_TEST(two->call({"CLIENT", "LIST", "ID", "x"}) == "-ERR Invalid client ID\r\n");
    BOOST_TEST(two->call({"CLIENT", "LIST", "TYPE", "foo"}) ==
               "-ERR Unknown client type 'foo'\r\n");
    BOOST_TEST(two->call({"CLIENT", "LIST", "ID"}) == "-ERR syntax error\r\n");
    // Clients may not list or kill.
    auto farm = c.client(2);
    BOOST_TEST(farm->call({"CLIENT", "LIST"}).rfind("-NOPERM", 0) == 0);

    // KILL on node 2 closes node 3's connection.
    BOOST_TEST(two->call({"CLIENT", "KILL", "ID", id}) == ":1\r\n");
    BOOST_CHECK_THROW((void)far->call({"PING"}), std::exception);
    BOOST_TEST(two->call({"CLIENT", "LIST"}).find("name=far-away") == std::string::npos);
    BOOST_TEST(ops->call({"CLIENT", "KILL", "1.2.3.4:5"}) == "-ERR No such client\r\n");
    BOOST_TEST(ops->call({"CLIENT", "KILL", "ID", "0"}) ==
               "-ERR client-id should be greater than 0\r\n");
    BOOST_TEST(ops->call({"CLIENT", "KILL", "USER", "nobody"}) == "-ERR No such user 'nobody'\r\n");
    BOOST_TEST(ops->call({"CLIENT", "KILL", "MAXAGE", "x"}) ==
               "-ERR maxage is not an integer or out of range\r\n");
    BOOST_TEST(ops->call({"CLIENT", "KILL", "SKIPME", "maybe"}) == "-ERR syntax error\r\n");
    BOOST_TEST(ops->call({"CLIENT", "KILL", "TYPE", "master"}) == ":0\r\n");

    // UNBLOCK answers a parked BLPOP with an error, or as its timeout.
    for (const std::string why : {"ERROR", "TIMEOUT"}) {
        blocked_call b(c, 1, {"BLPOP", "nothing", "0"});
        BOOST_REQUIRE(c.await([&] { return c.blocked(1) == 1; }, 5s));
        const auto parked = line_of(ops->call({"CLIENT", "LIST"}), " flags=b ");
        BOOST_REQUIRE(parked.starts_with("id="));
        const auto bid = parked.substr(3, parked.find(' ') - 3);
        BOOST_TEST(ops->call({"CLIENT", "UNBLOCK", bid, why}) == ":1\r\n");
        BOOST_TEST(b.get() == (why == "ERROR" ? "-UNBLOCKED client unblocked via CLIENT UNBLOCK\r\n"
                                              : "*-1\r\n"));
        BOOST_TEST(ops->call({"CLIENT", "UNBLOCK", bid}) == ":0\r\n");
    }
    BOOST_TEST(ops->call({"CLIENT", "UNBLOCK", "x"}) ==
               "-ERR value is not an integer or out of range\r\n");
    BOOST_TEST(ops->call({"CLIENT", "UNBLOCK", "1", "later"}) ==
               "-ERR CLIENT UNBLOCK reason should be TIMEOUT or ERROR\r\n");

    // REPLY SKIP drops the next reply, OFF all of them until ON.
    auto q = c.client(2);
    q->send({"CLIENT", "REPLY", "SKIP"});
    q->send({"SET", "skipped", "1"});
    BOOST_TEST(q->call({"GET", "skipped"}) == bulk("1"));
    q->send({"CLIENT", "REPLY", "OFF"});
    q->send({"SET", "silent", "2"});
    BOOST_TEST(q->call({"CLIENT", "REPLY", "ON"}) == "+OK\r\n");
    BOOST_TEST(q->call({"GET", "silent"}) == bulk("2"));
    BOOST_TEST(q->call({"CLIENT", "REPLY", "MAYBE"}) == "-ERR syntax error\r\n");
    // NO-EVICT (admin, as in Redis) and NO-TOUCH show in the flags.
    BOOST_TEST(q->call({"CLIENT", "NO-EVICT", "on"}).rfind("-NOPERM", 0) == 0);
    BOOST_TEST(q->call({"AUTH", "ops", "ops-secret"}) == "+OK\r\n");
    BOOST_TEST(q->call({"CLIENT", "NO-EVICT", "on"}) == "+OK\r\n");
    BOOST_TEST(q->call({"CLIENT", "NO-TOUCH", "ON"}) == "+OK\r\n");
    BOOST_TEST(q->call({"CLIENT", "NO-TOUCH", "yes"}) == "-ERR syntax error\r\n");
    BOOST_TEST(q->call({"CLIENT", "INFO"}).find(" flags=eT ") != std::string::npos);
    BOOST_TEST(q->call({"CLIENT", "SETNAME", "a b"}) ==
               "-ERR Client names cannot contain spaces, newlines or special characters.\r\n");
    BOOST_TEST(q->call({"CLIENT", "INFO", "x"}) ==
               "-ERR wrong number of arguments for 'client|info' command\r\n");
    BOOST_TEST(q->call({"CLIENT", "GETREDIR"}) == ":-1\r\n");
    BOOST_TEST(q->call({"CLIENT", "GETREDIR", "x"}) ==
               "-ERR wrong number of arguments for 'client|getredir' command\r\n");
    BOOST_TEST(q->call({"CLIENT", "NOPE"}) ==
               "-ERR unknown subcommand 'NOPE'. Try CLIENT HELP.\r\n");
}

// MONITOR (task 45, Requirement 45.4): a monitor on one gateway sees the
// commands every gateway runs, as Redis 7.4 writes them, with secrets
// redacted and admin commands hidden, and may no longer touch keys.
BOOST_AUTO_TEST_CASE(monitor_streams_every_gateways_commands, *boost::unit_test::timeout(120)) {
    cluster c;
    c.ready();
    auto mon = c.client(1, "ops");
    auto farm = c.client(1);
    auto ops = c.client(1, "ops");
    // DEBUG is off by default, as Redis 7's enable-debug-command; SHUTDOWN
    // needs the node's hook, which this in-process cluster has not set.
    BOOST_TEST(ops->call({"DEBUG", "SLEEP", "0"}) ==
               "-ERR DEBUG command not allowed. If the enable-debug-command option is set to "
               "\"local\", you can run it from a local connection, otherwise you need to set "
               "this option in the configuration file, and then restart the server.\r\n");
    BOOST_TEST(ops->call({"SHUTDOWN"}) == "-ERR Errors trying to SHUTDOWN. Check logs.\r\n");
    BOOST_TEST(farm->call({"MONITOR"}).rfind("-NOPERM", 0) == 0);
    BOOST_TEST(mon->call({"MONITOR"}) == "+OK\r\n");
    // The next line naming `needle`, skipping others (the cluster's own
    // probes), with the line's time and address checked and cut off.
    const auto next = [&](const std::string& needle) {
        for (int i = 0; i < 200; ++i) {
            const auto l = mon->read();
            if (l.find(needle) == std::string::npos) {
                continue;
            }
            BOOST_TEST(l.starts_with("+"), l);
            const auto close = l.find("] ");
            BOOST_TEST(l.find(" [0 127.0.0.1:") != std::string::npos, l);
            return l.substr(close + 2);
        }
        return std::string{"(not seen)"};
    };
    BOOST_TEST(farm->call({"SET", "mk", "a b\"\n\x01"}) == "+OK\r\n");
    BOOST_TEST(next("\"mk\"") == "\"SET\" \"mk\" \"a b\\\"\\n\\x01\"\r\n");
    BOOST_TEST(farm->call({"AUTH", "farm", "farm-secret"}) == "+OK\r\n");
    BOOST_TEST(next("AUTH") == "\"AUTH\" \"(redacted)\" \"(redacted)\"\r\n");
    // Admin commands and rejected ones are not shown: the next line is GET.
    BOOST_TEST(ops->call({"CONFIG", "GET", "hz"}).starts_with("*2"));
    BOOST_TEST(farm->call({"NOSUCH"}).starts_with("-ERR unknown command"));
    BOOST_TEST(farm->call({"GET"}).starts_with("-ERR wrong number"));
    BOOST_TEST(farm->call({"GET", "mk"}).starts_with("$"));
    BOOST_TEST(next("\"") == "\"GET\" \"mk\"\r\n");
    // Another gateway's commands reach this monitor.
    auto far = c.client(3);
    BOOST_TEST(far->call({"SET", "far-key", "v"}) == "+OK\r\n");
    BOOST_TEST(next("far-key") == "\"SET\" \"far-key\" \"v\"\r\n");
    // A monitor on node 2 sees node 1's commands too, and both see each
    // of them once.
    auto mon2 = c.client(2, "ops");
    BOOST_TEST(mon2->call({"MONITOR"}) == "+OK\r\n");
    // Node 1's backlog for node 2 exists from node 2's first collection.
    std::this_thread::sleep_for(500ms);
    BOOST_TEST(farm->call({"SET", "both", "1"}) == "+OK\r\n");
    BOOST_TEST(next("both") == "\"SET\" \"both\" \"1\"\r\n");
    for (int i = 0; i < 200; ++i) {
        const auto l = mon2->read();
        if (l.find("both") != std::string::npos) {
            BOOST_TEST(l.ends_with("\"SET\" \"both\" \"1\"\r\n"), l);
            break;
        }
    }
    BOOST_TEST(farm->call({"SET", "once", "1"}) == "+OK\r\n");
    BOOST_TEST(farm->call({"SET", "after", "1"}) == "+OK\r\n");
    BOOST_TEST(next("once") == "\"SET\" \"once\" \"1\"\r\n");
    BOOST_TEST(next("\"") == "\"SET\" \"after\" \"1\"\r\n");

    // The monitor itself: its own command after its reply, keys refused,
    // a second MONITOR answered with nothing, and flagged O.
    BOOST_TEST(mon->call({"PING"}) == "+PONG\r\n");
    BOOST_TEST(next("PING") == "\"PING\"\r\n");
    BOOST_TEST(mon->call({"GET", "mk"}) == "-ERR Replica can't interact with the keyspace\r\n");
    BOOST_TEST(mon->call({"PUBLISH", "c", "m"}) ==
               "-ERR Replica can't interact with the keyspace\r\n");
    mon->send({"MONITOR"});
    BOOST_TEST(mon->call({"CLIENT", "SETNAME", "watcher"}) == "+OK\r\n");
    BOOST_TEST(next("SETNAME") == "\"CLIENT\" \"SETNAME\" \"watcher\"\r\n");
    const auto list = ops->call({"CLIENT", "LIST"});
    BOOST_TEST(list.find("name=watcher age=") != std::string::npos, list);
    BOOST_TEST(list.find(" flags=O db=0 ") != std::string::npos, list);
    // RESET ends monitoring: keys are back, and nothing more streams.
    BOOST_TEST(mon->call({"RESET"}) == "+RESET\r\n");
    BOOST_TEST(mon->call({"AUTH", "ops", "ops-secret"}) == "+OK\r\n");
    BOOST_TEST(mon->call({"GET", "mk"}).starts_with("$"));
}

// Client-side caching (task 46, Requirement 45.3): a tracking connection
// hears of writes to the keys it read from any gateway, as Redis 7.4
// tells it (RESP3 pushes, a RESP2 redirect's pub/sub message, BCAST
// prefixes, OPTIN, NOLOOP), and of every key of a group whose leader
// changed (D17).
BOOST_AUTO_TEST_CASE(client_tracking_hears_of_writes_on_every_gateway,
                     *boost::unit_test::timeout(180)) {
    cluster c(1500ms, true);
    c.ready();
    const auto leader = c.leader_of(1);  // keys before "m"
    const node_id_t away = leader == 1 ? 2 : 1;
    const node_id_t third = 6 - leader - away;
    const auto push = [](std::initializer_list<std::string> keys) {
        std::string out = ">2\r\n$10\r\ninvalidate\r\n*" + std::to_string(keys.size()) + "\r\n";
        for (const auto& k : keys) {
            out += bulk(k);
        }
        return out;
    };
    auto writer = c.client(third);

    // RESP3 on a gateway that does not lead the key's group.
    auto t = c.client(away);
    BOOST_REQUIRE(t->call({"HELLO", "3"}).starts_with("%"));
    BOOST_TEST(t->call({"CLIENT", "TRACKING", "on"}) == "+OK\r\n");
    BOOST_TEST(t->call({"CLIENT", "GETREDIR"}) == ":0\r\n");
    BOOST_TEST(t->call({"CLIENT", "TRACKINGINFO"}) ==
               "%3\r\n$5\r\nflags\r\n~1\r\n$2\r\non\r\n$8\r\nredirect\r\n:0\r\n$8\r\nprefixes\r\n"
               "*0\r\n");
    BOOST_TEST(writer->call({"SET", "apple", "1"}) == "+OK\r\n");
    BOOST_TEST(t->call({"GET", "apple"}) == bulk("1"));
    BOOST_TEST(t->call({"CLIENT", "INFO"}).find(" flags=t ") != std::string::npos);
    BOOST_TEST(writer->call({"SET", "apple", "2"}) == "+OK\r\n");
    BOOST_TEST(t->read() == push({"apple"}));
    // Forgotten once told: the next write says nothing until a new read.
    BOOST_TEST(writer->call({"SET", "apple", "3"}) == "+OK\r\n");
    std::this_thread::sleep_for(300ms);
    BOOST_TEST(t->call({"PING"}) == "+PONG\r\n");
    BOOST_TEST(t->call({"GET", "apple"}) == bulk("3"));
    BOOST_TEST(t->call({"GET", "banana"}) == "_\r\n");
    BOOST_TEST(writer->call({"SET", "banana", "b"}) == "+OK\r\n");
    BOOST_TEST(t->read() == push({"banana"}));
    BOOST_TEST(writer->call({"DEL", "apple"}) == ":1\r\n");
    BOOST_TEST(t->read() == push({"apple"}));
    // A key of the other group, which the connection writes itself: it
    // hears of its own write without NOLOOP, as in Redis.
    BOOST_TEST(t->call({"GET", "zebra"}) == "_\r\n");
    BOOST_TEST(t->call({"SET", "zebra", "z"}) == "+OK\r\n");
    BOOST_TEST(t->read() == push({"zebra"}));
    auto ops = c.client(away, "ops");
    BOOST_TEST(ops->call({"INFO", "clients"}).find("tracking_clients:1\r\n") != std::string::npos);

    // OPTIN: only reads after CACHING yes are remembered; NOLOOP: a
    // connection writing on the key's leader hears nothing of its own.
    auto in = c.client(leader);
    BOOST_REQUIRE(in->call({"HELLO", "3"}).starts_with("%"));
    BOOST_TEST(in->call({"CLIENT", "TRACKING", "on", "optin", "noloop"}) == "+OK\r\n");
    BOOST_TEST(in->call({"GET", "cherry"}) == "_\r\n");
    BOOST_TEST(in->call({"CLIENT", "CACHING", "yes"}) == "+OK\r\n");
    BOOST_TEST(in->call({"GET", "date"}) == "_\r\n");
    BOOST_TEST(in->call({"SET", "date", "own"}) == "+OK\r\n");
    BOOST_TEST(writer->call({"SET", "cherry", "1"}) == "+OK\r\n");
    BOOST_TEST(writer->call({"SET", "date", "1"}) == "+OK\r\n");
    std::this_thread::sleep_for(300ms);
    BOOST_TEST(in->call({"PING"}) == "+PONG\r\n");  // nothing was pushed
    BOOST_TEST(in->call({"CLIENT", "CACHING", "yes"}) == "+OK\r\n");
    BOOST_TEST(in->call({"GET", "date"}) == bulk("1"));
    BOOST_TEST(writer->call({"SET", "date", "2"}) == "+OK\r\n");
    BOOST_TEST(in->read() == push({"date"}));

    // RESP2 with REDIRECT to a connection subscribed to the channel.
    auto sub = c.client(away);
    BOOST_TEST(sub->call({"CLIENT", "ID"}).starts_with(":"));
    const auto sid = sub->call({"CLIENT", "ID"}).substr(1);
    BOOST_TEST(sub->call({"SUBSCRIBE", "__redis__:invalidate"}).starts_with("*3"));
    auto r2 = c.client(away);
    BOOST_TEST(r2->call({"CLIENT", "TRACKING", "on", "REDIRECT", sid.substr(0, sid.size() - 2)}) ==
               "+OK\r\n");
    BOOST_TEST(r2->call({"CLIENT", "TRACKING", "on", "REDIRECT", "12345678"}) ==
               "-ERR The client ID you want redirect to does not exist\r\n");
    BOOST_TEST(r2->call({"GET", "fig"}) == "$-1\r\n");
    BOOST_TEST(writer->call({"SET", "fig", "1"}) == "+OK\r\n");
    BOOST_TEST(sub->read() ==
               "*3\r\n$7\r\nmessage\r\n$20\r\n__redis__:invalidate\r\n*1\r\n" + bulk("fig"));

    // BCAST: every write under a prefix, read or not, from any gateway.
    auto bc = c.client(away);
    BOOST_REQUIRE(bc->call({"HELLO", "3"}).starts_with("%"));
    BOOST_TEST(bc->call({"CLIENT", "TRACKING", "on", "bcast", "prefix", "user:"}) == "+OK\r\n");
    BOOST_TEST(bc->call({"CLIENT", "INFO"}).find(" flags=tB ") != std::string::npos);
    std::this_thread::sleep_for(300ms);  // the prefix reaches every node
    BOOST_TEST(writer->call({"SET", "user:1", "x"}) == "+OK\r\n");
    BOOST_TEST(writer->call({"SET", "other", "x"}) == "+OK\r\n");
    BOOST_TEST(writer->call({"SET", "user:zz", "x"}) == "+OK\r\n");
    // One message per prefix per round: both keys in one, or one each.
    std::string heard;
    while (heard.find("user:zz") == std::string::npos) {
        heard += bc->read();
    }
    BOOST_TEST(
        (heard == push({"user:1"}) + push({"user:zz"}) || heard == push({"user:1", "user:zz"})),
        heard);

    // A new leader for the group: every key read on it is invalidated,
    // since the old leader's registrations went with it.
    BOOST_TEST(t->call({"GET", "apple"}) == "_\r\n");
    BOOST_TEST(t->call({"GET", "banana"}) == bulk("b"));
    c.isolate(leader);
    std::string seen;
    while (seen.find(bulk("apple")) == std::string::npos ||
           seen.find(bulk("banana")) == std::string::npos) {
        seen += t->read();
    }
    BOOST_TEST(seen.find(bulk("apple")) != std::string::npos, seen);
    BOOST_TEST(seen.find(bulk("banana")) != std::string::npos, seen);

    // OFF forgets everything; RESET too.
    BOOST_TEST(t->call({"CLIENT", "TRACKING", "off"}) == "+OK\r\n");
    BOOST_TEST(t->call({"CLIENT", "GETREDIR"}) == ":-1\r\n");
    BOOST_TEST(bc->call({"RESET"}) == "+RESET\r\n");
}

BOOST_AUTO_TEST_SUITE_END()
