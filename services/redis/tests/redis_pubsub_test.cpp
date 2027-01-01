// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

/// Classic pub/sub on a running cluster (.kiro/specs/redis-general-data-types/
/// task 29, design Component 14, Requirement 31): a message published on any
/// gateway reaches the subscribers of every gateway, without Raft; RESP2
/// subscriber mode and RESP3 pushes; PUBSUB answers for the local gateway;
/// channel ACLs, with a subscriber disconnected once the ACL revokes its
/// channels; a subscriber that stops reading is disconnected at the output
/// buffer limit.

#define BOOST_TEST_MODULE redis_pubsub_test
#include <boost/test/unit_test.hpp>

#include "multi_raft_test_fabric.hpp"

#include <raft/console_logger.hpp>
#include <raft/future_default.hpp>
#include <raft/metrics.hpp>
#include <raft/multi_raft_impl.hpp>
#include <raft/persistence.hpp>

#include <kythira/redis/redis_catalog_group.hpp>
#include <kythira/redis/redis_gateway_impl.hpp>
#include <kythira/redis/redis_kv_state_machine.hpp>
#include "support/redis_raft_bundles.hpp"
#include "test_ports.hpp"

#if !defined(KYTHIRA_FUTURE_BACKEND_STDEXEC) && !defined(KYTHIRA_FUTURE_BACKEND_BOOST)
#include <folly/init/Init.h>
#endif

#include <boost/asio.hpp>

#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <tuple>
#include <vector>

#if !defined(KYTHIRA_FUTURE_BACKEND_STDEXEC) && !defined(KYTHIRA_FUTURE_BACKEND_BOOST)
namespace {
struct folly_init_fixture {
    folly_init_fixture() {
        int argc = 1;
        char* argv_data[] = {const_cast<char*>("redis_pubsub_test"), nullptr};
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

namespace cat = kythira::redis_catalog;
using catalog_types =
    cat::group_types<node_id_t, fabric_client, fabric_server, host_types::persistence_engine_type>;
using catalog_type = cat::catalog_group_impl<catalog_types>;
constexpr group_id_type k_catalog_group = 999;

constexpr std::uint32_t k_kdf_iters = 1000;
constexpr node_id_t k_nodes = 3;

auto user_line(const std::string& name, const std::string& rest) -> std::string {
    return "user " + name + " " + kythira::redis_acl::hash_secret(name + "-secret", k_kdf_iters) +
           " " + rest + "\n";
}

/// `chat` reaches only `chat:*` channels; `quiet` may not use @pubsub.
auto acl_text(bool chat_channels = true) -> std::string {
    return user_line("ops", "admin * allchannels") + user_line("farm", "read_write * allchannels") +
           user_line("chat", chat_channels ? "read_only * &chat:*" : "read_only *") +
           user_line("quiet", "read_write * allchannels -@pubsub") + "user kythira-internal " +
           kythira::redis_acl::hash_secret("internal-secret", k_kdf_iters) + " read_write *\n";
}

auto encode(const std::vector<std::string>& argv) -> std::string {
    std::string out = "*" + std::to_string(argv.size()) + "\r\n";
    for (const auto& a : argv) {
        out += "$" + std::to_string(a.size()) + "\r\n" + a + "\r\n";
    }
    return out;
}

class resp_client {
public:
    explicit resp_client(std::uint16_t port) : _socket(_io) {
        _socket.connect({boost::asio::ip::make_address("127.0.0.1"), port});
        _socket.non_blocking(true);
    }

    auto send(const std::vector<std::string>& argv) -> void {
        _socket.non_blocking(false);
        boost::asio::write(_socket, boost::asio::buffer(encode(argv)));
        _socket.non_blocking(true);
    }

    /// The next reply or push, or nullopt after `wait`; throws once the
    /// server has closed the connection.
    auto read(std::chrono::milliseconds wait = 5s) -> std::optional<std::string> {
        const auto deadline = std::chrono::steady_clock::now() + wait;
        std::size_t len = 0;
        while ((len = kythira::resp_reply_length(_buffer)) == 0) {
            std::array<char, 65536> chunk{};
            boost::system::error_code ec;
            const auto n = _socket.read_some(boost::asio::buffer(chunk), ec);
            if (ec == boost::asio::error::would_block) {
                if (std::chrono::steady_clock::now() >= deadline) {
                    return std::nullopt;
                }
                std::this_thread::sleep_for(5ms);
                continue;
            }
            if (ec) {
                throw std::runtime_error("connection closed: " + ec.message());
            }
            _buffer.append(chunk.data(), n);
        }
        auto reply = _buffer.substr(0, len);
        _buffer.erase(0, len);
        return reply;
    }

    auto call(const std::vector<std::string>& argv) -> std::string {
        send(argv);
        auto r = read(10s);
        if (!r) {
            throw std::runtime_error("no reply to " + argv.front());
        }
        return *r;
    }

    /// Whether the server closes the connection within `wait`.
    auto closed_within(std::chrono::milliseconds wait) -> bool {
        const auto deadline = std::chrono::steady_clock::now() + wait;
        while (std::chrono::steady_clock::now() < deadline) {
            try {
                (void)read(100ms);
            } catch (const std::runtime_error&) {
                return true;
            }
        }
        return false;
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

auto push(std::initializer_list<std::string> elems) -> std::string {
    std::string out = ">" + std::to_string(elems.size()) + "\r\n";
    for (const auto& e : elems) {
        out += e;
    }
    return out;
}

struct options {
    bool pubsub = true;
    std::size_t max_output_buffer_bytes = 0;
    /// A catalog host per node, and the format gate raised to the
    /// catalog's level (keyspace notifications, task 30).
    bool catalog = false;
    /// `notify-keyspace-events` before the catalog holds it.
    std::string notify;
};

/// Three data nodes with co-located gateways and two groups. Each gateway
/// finds the others through its groups' members, the broadcast form.
class cluster {
public:
    explicit cluster(options opt = {}) {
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
        for (node_id_t id = 1; opt.catalog && id <= k_nodes; ++id) {
            cat::group_options o;
            o._election_timeout_min = 300ms;
            o._election_timeout_max = 600ms;
            o._heartbeat_interval = 50ms;
            o._log_level = kythira::log_level::warning;
            _catalogs.push_back(std::make_shared<catalog_type>(
                id, k_catalog_group, fabric_client{_catalog_fabric, id},
                fabric_server{_catalog_fabric, id},
                [](std::uint64_t) { return host_types::persistence_engine_type{}; },
                [](std::uint64_t) -> std::optional<descriptor_type> { return std::nullopt; }, o));
            _catalogs.back()->start();
        }
        for (node_id_t id = 1; id <= k_nodes; ++id) {
            kythira::redis_gateway_config cfg;
            cfg._listen = "127.0.0.1:0";
            cfg._internal_secret = "internal-secret";
            cfg._io_threads = 1;
            cfg._worker_threads = 4;
            cfg._command_timeout = 2000ms;
            cfg._allow_plaintext_forwarding = true;
            cfg._immutable_values = false;
            cfg._pubsub = opt.pubsub;
            if (opt.max_output_buffer_bytes != 0) {
                cfg._max_output_buffer_bytes = opt.max_output_buffer_bytes;
            }
            cfg._notify_keyspace_events = opt.notify;
            if (opt.catalog) {
                cfg._catalog = _catalogs[id - 1];
                cfg._catalog_peers = [this, id] {
                    std::vector<std::string> out;
                    for (node_id_t other = 1; other <= k_nodes; ++other) {
                        if (other != id) {
                            out.push_back("127.0.0.1:" + std::to_string(port(other)));
                        }
                    }
                    return out;
                };
            }
            _gateways.push_back(std::make_unique<gateway_type>(
                *_hosts[id - 1], _acl, _logger, _metrics, cfg,
                [this](const node_id_t& to) -> std::optional<std::string> {
                    {
                        std::lock_guard lock(_overrides_mu);
                        if (auto it = _overrides.find(to); it != _overrides.end()) {
                            return it->second;
                        }
                    }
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
        for (std::size_t i = 0; i < _hosts.size(); ++i) {
            _drivers.emplace_back([this, p = _hosts[i].get(),
                                   c = i < _catalogs.size() ? _catalogs[i].get() : nullptr] {
                while (_running.load()) {
                    p->tick();
                    if (c != nullptr) {
                        c->tick();
                    }
                    std::this_thread::sleep_for(5ms);
                }
            });
        }
        BOOST_REQUIRE(await([&] { return leader_of(1) != 0 && leader_of(2) != 0; }, 20s));
        if (opt.catalog) {
            auto ops = client(1, "ops");
            std::string r;
            for (int attempt = 0; attempt < 50 && r != "+OK\r\n"; ++attempt) {
                r = ops->call({"KYTHIRA.FORMAT", "UPGRADE",
                               std::to_string(kythira::redis_catalog::k_redis_catalog_level)});
                if (r != "+OK\r\n") {
                    std::this_thread::sleep_for(100ms);
                }
            }
            BOOST_REQUIRE_EQUAL(r, "+OK\r\n");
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
        for (auto& c : _catalogs) {
            c->stop();
        }
        for (auto& h : _hosts) {
            h->stop();
        }
    }

    cluster(const cluster&) = delete;
    auto operator=(const cluster&) -> cluster& = delete;

    [[nodiscard]] auto port(node_id_t id) -> std::uint16_t { return _gateways.at(id - 1)->port(); }

    /// Every node now reaches node `id`'s gateway at `endpoint`, and so
    /// does `id` itself when it names its own address to others.
    void set_endpoint(node_id_t id, std::string endpoint) {
        std::lock_guard lock(_overrides_mu);
        _overrides[id] = std::move(endpoint);
    }

    [[nodiscard]] auto leader_of(group_id_type g) -> node_id_t {
        for (node_id_t id = 1; id <= k_nodes; ++id) {
            auto* n = _hosts[id - 1]->group_node(g);
            if (n != nullptr && n->is_leader()) {
                return id;
            }
        }
        return 0;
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

    auto client(node_id_t id, const std::string& user = "farm") -> std::unique_ptr<resp_client> {
        auto c = std::make_unique<resp_client>(port(id));
        BOOST_REQUIRE_EQUAL(c->call({"AUTH", user, user + "-secret"}), "+OK\r\n");
        return c;
    }

    auto info(node_id_t id, const std::string& field) -> long {
        auto ops = client(id, "ops");
        const auto text = ops->call({"INFO"});
        const auto at = text.find(field + ":");
        if (at == std::string::npos) {
            return -1;
        }
        return std::stol(text.substr(at + field.size() + 1));
    }

    auto acl() -> kythira::redis_acl& { return _acl; }

    /// Runs every gateway's expiry and eviction pass now.
    void maintain() {
        for (auto& g : _gateways) {
            (void)g->run_maintenance();
        }
    }

    /// Hands `group`'s leadership to another node.
    auto move_leader(group_id_type group) -> bool {
        const auto from = leader_of(group);
        if (from == 0) {
            return false;
        }
        const node_id_t to = from % k_nodes + 1;
        auto f = _hosts[from - 1]->transfer_leadership(group, to, std::chrono::seconds{3});
        if (!f.wait(std::chrono::seconds{8})) {
            return false;
        }
        try {
            std::ignore = std::move(f).get();
        } catch (const std::exception& e) {
            BOOST_TEST_MESSAGE("refused: " << e.what());
            return false;
        }
        return await([&] { return leader_of(group) != 0 && leader_of(group) != from; }, 5s);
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
    message_fabric _catalog_fabric{4};
    std::vector<std::shared_ptr<catalog_type>> _catalogs;
    kythira::redis_acl _acl;
    kythira::console_logger _logger{kythira::log_level::warning};
    kythira::noop_metrics _metrics;
    std::vector<std::unique_ptr<host_type>> _hosts;
    std::vector<std::unique_ptr<gateway_type>> _gateways;
    std::vector<std::thread> _drivers;
    std::atomic<bool> _running{false};
    std::mutex _overrides_mu;
    std::map<node_id_t, std::string> _overrides;
};

/// Listens on `port` and relays every connection to `upstream`, both ways,
/// until destroyed. Until it starts, nothing listens on the port, so a
/// dial to it is refused before any byte is sent.
class tcp_relay {
public:
    tcp_relay(std::uint16_t port, std::uint16_t upstream)
        : _acceptor(_io, {boost::asio::ip::make_address("127.0.0.1"), port}), _upstream(upstream) {
        _thread = std::thread([this] { accept_loop(); });
    }

    ~tcp_relay() {
        _stopping = true;
        // A blocking accept() ignores close() from another thread; a
        // connection wakes it, and it sees _stopping.
        boost::system::error_code ec;
        {
            boost::asio::ip::tcp::socket wake(_io);
            std::ignore = wake.connect(_acceptor.local_endpoint(ec), ec);
            _thread.join();
        }
        std::ignore = _acceptor.close(ec);
        std::lock_guard lock(_mu);
        // Shutting a socket down wakes the pump blocked reading it; the
        // sockets close once both pumps are done with them.
        for (auto& s : _sockets) {
            std::ignore = s->shutdown(boost::asio::ip::tcp::socket::shutdown_both, ec);
        }
        for (auto& t : _pumps) {
            t.join();
        }
    }

    tcp_relay(const tcp_relay&) = delete;
    auto operator=(const tcp_relay&) -> tcp_relay& = delete;

private:
    using socket_ptr = std::shared_ptr<boost::asio::ip::tcp::socket>;

    void accept_loop() {
        while (!_stopping) {
            auto down = std::make_shared<boost::asio::ip::tcp::socket>(_io);
            boost::system::error_code ec;
            std::ignore = _acceptor.accept(*down, ec);
            if (ec || _stopping) {
                return;
            }
            auto up = std::make_shared<boost::asio::ip::tcp::socket>(_io);
            std::ignore = up->connect({boost::asio::ip::make_address("127.0.0.1"), _upstream}, ec);
            if (ec) {
                continue;
            }
            std::lock_guard lock(_mu);
            _sockets.push_back(down);
            _sockets.push_back(up);
            _pumps.emplace_back([down, up] { pump(down, up); });
            _pumps.emplace_back([down, up] { pump(up, down); });
        }
    }

    static void pump(const socket_ptr& from, const socket_ptr& to) {
        std::array<char, 16 * 1024> chunk{};
        boost::system::error_code ec;
        for (;;) {
            const auto n = from->read_some(boost::asio::buffer(chunk), ec);
            if (ec || boost::asio::write(*to, boost::asio::buffer(chunk.data(), n), ec) != n) {
                break;
            }
        }
        std::ignore = to->shutdown(boost::asio::ip::tcp::socket::shutdown_send, ec);
    }

    boost::asio::io_context _io;
    boost::asio::ip::tcp::acceptor _acceptor;
    std::uint16_t _upstream;
    std::atomic<bool> _stopping{false};
    std::thread _thread;
    std::mutex _mu;
    std::vector<socket_ptr> _sockets;
    std::vector<std::thread> _pumps;
};

auto message(const std::string& channel, const std::string& payload) -> std::string {
    return arr({bulk("message"), bulk(channel), bulk(payload)});
}

}  // namespace

BOOST_AUTO_TEST_CASE(a_message_reaches_subscribers_on_every_gateway,
                     *boost::unit_test::timeout(120)) {
    cluster c;
    auto one = c.client(1);
    auto three = c.client(3);
    auto publisher = c.client(2);
    BOOST_CHECK_EQUAL(one->call({"SUBSCRIBE", "news", "sport"}),
                      arr({bulk("subscribe"), bulk("news"), ":1\r\n"}));
    BOOST_CHECK_EQUAL(*one->read(), arr({bulk("subscribe"), bulk("sport"), ":2\r\n"}));
    BOOST_CHECK_EQUAL(three->call({"PSUBSCRIBE", "n*"}),
                      arr({bulk("psubscribe"), bulk("n*"), ":1\r\n"}));
    // The reply counts this gateway's receivers, as Redis Cluster's does.
    BOOST_CHECK_EQUAL(publisher->call({"PUBLISH", "news", "hello"}), ":0\r\n");
    BOOST_CHECK_EQUAL(one->read().value_or("timeout"), message("news", "hello"));
    BOOST_CHECK_EQUAL(three->read().value_or("timeout"),
                      arr({bulk("pmessage"), bulk("n*"), bulk("news"), bulk("hello")}));
    // Order from one publisher holds, and a local subscriber is counted.
    auto local = c.client(1);
    BOOST_CHECK_EQUAL(local->call({"PUBLISH", "sport", "1"}), ":1\r\n");
    BOOST_CHECK_EQUAL(local->call({"PUBLISH", "sport", "2"}), ":1\r\n");
    BOOST_CHECK_EQUAL(one->read().value_or("timeout"), message("sport", "1"));
    BOOST_CHECK_EQUAL(one->read().value_or("timeout"), message("sport", "2"));
    // A channel nobody wants reaches nobody.
    BOOST_CHECK_EQUAL(publisher->call({"PUBLISH", "weather", "rain"}), ":0\r\n");
    BOOST_CHECK(!one->read(300ms).has_value());
    BOOST_CHECK(!three->read(300ms).has_value());
    BOOST_CHECK(c.await([&] { return c.info(2, "kythira_pubsub_forwarded") >= 2; }, 5s));
    BOOST_CHECK_GE(c.info(2, "kythira_pubsub_published"), 2);
    BOOST_CHECK_EQUAL(c.info(1, "pubsub_channels"), 2);
    BOOST_CHECK_EQUAL(c.info(3, "pubsub_patterns"), 1);
}

BOOST_AUTO_TEST_CASE(resp2_subscriber_mode_takes_only_subscription_commands,
                     *boost::unit_test::timeout(120)) {
    cluster c;
    auto sub = c.client(1);
    BOOST_CHECK_EQUAL(sub->call({"UNSUBSCRIBE"}), arr({bulk("unsubscribe"), "$-1\r\n", ":0\r\n"}));
    BOOST_CHECK_EQUAL(sub->call({"SUBSCRIBE"}),
                      "-ERR wrong number of arguments for 'subscribe' command\r\n");
    BOOST_CHECK_EQUAL(sub->call({"SUBSCRIBE", "a"}), arr({bulk("subscribe"), bulk("a"), ":1\r\n"}));
    BOOST_CHECK_EQUAL(sub->call({"PSUBSCRIBE", "p*"}),
                      arr({bulk("psubscribe"), bulk("p*"), ":2\r\n"}));
    BOOST_CHECK_EQUAL(sub->call({"GET", "k"}),
                      "-ERR Can't execute 'get': only (P|S)SUBSCRIBE / (P|S)UNSUBSCRIBE / PING / "
                      "QUIT / RESET are allowed in this context\r\n");
    BOOST_CHECK_EQUAL(sub->call({"PING"}), arr({bulk("pong"), bulk("")}));
    BOOST_CHECK_EQUAL(sub->call({"PING", "hi"}), arr({bulk("pong"), bulk("hi")}));
    BOOST_CHECK_EQUAL(sub->call({"PUNSUBSCRIBE"}),
                      arr({bulk("punsubscribe"), bulk("p*"), ":1\r\n"}));
    BOOST_CHECK_EQUAL(sub->call({"UNSUBSCRIBE", "a", "b"}),
                      arr({bulk("unsubscribe"), bulk("a"), ":0\r\n"}));
    BOOST_CHECK_EQUAL(*sub->read(), arr({bulk("unsubscribe"), bulk("b"), ":0\r\n"}));
    // With no subscription left, every command runs again.
    BOOST_CHECK_EQUAL(sub->call({"GET", "k"}), "$-1\r\n");
    // RESET leaves every subscription.
    BOOST_CHECK_EQUAL(sub->call({"SUBSCRIBE", "a"}), arr({bulk("subscribe"), bulk("a"), ":1\r\n"}));
    BOOST_CHECK_EQUAL(sub->call({"RESET"}), "+RESET\r\n");
    BOOST_CHECK_EQUAL(sub->call({"AUTH", "farm", "farm-secret"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(sub->call({"GET", "k"}), "$-1\r\n");
    auto publisher = c.client(1);
    BOOST_CHECK_EQUAL(publisher->call({"PUBLISH", "a", "x"}), ":0\r\n");
}

BOOST_AUTO_TEST_CASE(resp3_subscribers_get_pushes_and_run_any_command,
                     *boost::unit_test::timeout(120)) {
    cluster c;
    auto sub = std::make_unique<resp_client>(c.port(1));
    BOOST_REQUIRE(sub->call({"HELLO", "3", "AUTH", "farm", "farm-secret"}).rfind('%', 0) == 0);
    BOOST_CHECK_EQUAL(sub->call({"SUBSCRIBE", "events"}),
                      push({bulk("subscribe"), bulk("events"), ":1\r\n"}));
    // RESP3 tells pushes from replies, so the connection is not restricted.
    BOOST_CHECK_EQUAL(sub->call({"SET", "k", "v"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(sub->call({"GET", "k"}), bulk("v"));
    // NUMSUB stays a flat array in RESP3, as in Redis (redis-py's cluster
    // client merges the pairs and fails on a map).
    BOOST_CHECK_EQUAL(sub->call({"PUBSUB", "NUMSUB", "events", "none"}),
                      arr({bulk("events"), ":1\r\n", bulk("none"), ":0\r\n"}));
    auto publisher = c.client(3);
    BOOST_CHECK_EQUAL(publisher->call({"PUBLISH", "events", "e1"}), ":0\r\n");
    BOOST_CHECK_EQUAL(sub->read().value_or("timeout"),
                      push({bulk("message"), bulk("events"), bulk("e1")}));
    BOOST_CHECK_EQUAL(sub->call({"UNSUBSCRIBE"}),
                      push({bulk("unsubscribe"), bulk("events"), ":0\r\n"}));
    BOOST_CHECK_EQUAL(sub->call({"UNSUBSCRIBE"}), push({bulk("unsubscribe"), "_\r\n", ":0\r\n"}));
}

BOOST_AUTO_TEST_CASE(pubsub_answers_for_this_gateway, *boost::unit_test::timeout(120)) {
    cluster c;
    auto a = c.client(2);
    auto b = c.client(2);
    (void)a->call({"SUBSCRIBE", "x", "y"});
    (void)a->read();
    (void)b->call({"SUBSCRIBE", "y"});
    (void)b->call({"PSUBSCRIBE", "z*"});
    auto q = c.client(2);
    BOOST_CHECK_EQUAL(q->call({"PUBSUB", "CHANNELS"}), arr({bulk("x"), bulk("y")}));
    BOOST_CHECK_EQUAL(q->call({"PUBSUB", "CHANNELS", "y*"}), arr({bulk("y")}));
    BOOST_CHECK_EQUAL(q->call({"PUBSUB", "NUMSUB", "x", "y", "w"}),
                      arr({bulk("x"), ":1\r\n", bulk("y"), ":2\r\n", bulk("w"), ":0\r\n"}));
    BOOST_CHECK_EQUAL(q->call({"PUBSUB", "NUMPAT"}), ":1\r\n");
    BOOST_CHECK_EQUAL(q->call({"PUBSUB", "SHARDCHANNELS"}), "*0\r\n");
    BOOST_CHECK(q->call({"PUBSUB", "NOPE"}).rfind("-ERR unknown subcommand", 0) == 0);
    // Another gateway holds none of them.
    auto other = c.client(1);
    BOOST_CHECK_EQUAL(other->call({"PUBSUB", "CHANNELS"}), "*0\r\n");
    // A closed connection leaves its subscriptions.
    a.reset();
    BOOST_CHECK(c.await([&] { return q->call({"PUBSUB", "CHANNELS"}) == arr({bulk("y")}); }, 5s));
}

BOOST_AUTO_TEST_CASE(shard_messages_go_through_the_channels_leader,
                     *boost::unit_test::timeout(120)) {
    cluster c;
    auto smessage = [](const std::string& channel, const std::string& payload) {
        return arr({bulk("smessage"), bulk(channel), bulk(payload)});
    };
    auto one = c.client(1);
    auto three = c.client(3);
    auto publisher = c.client(2);
    BOOST_CHECK_EQUAL(one->call({"SSUBSCRIBE", "alpha"}),
                      arr({bulk("ssubscribe"), bulk("alpha"), ":1\r\n"}));
    BOOST_CHECK_EQUAL(three->call({"SSUBSCRIBE", "alpha", "apple"}),
                      arr({bulk("ssubscribe"), bulk("alpha"), ":1\r\n"}));
    BOOST_CHECK_EQUAL(*three->read(), arr({bulk("ssubscribe"), bulk("apple"), ":2\r\n"}));
    // Channels of different groups cannot share one SSUBSCRIBE.
    BOOST_CHECK_EQUAL(publisher->call({"SSUBSCRIBE", "alpha", "zeta"}),
                      "-CROSSSLOT Keys in request don't hash to the same slot\r\n");
    // Registration finished before the confirmation, so both count now.
    BOOST_CHECK_EQUAL(publisher->call({"SPUBLISH", "alpha", "hi"}), ":2\r\n");
    BOOST_CHECK_EQUAL(one->read().value_or("timeout"), smessage("alpha", "hi"));
    BOOST_CHECK_EQUAL(three->read().value_or("timeout"), smessage("alpha", "hi"));
    // Shard and classic channels are separate namespaces.
    BOOST_CHECK_EQUAL(publisher->call({"PUBLISH", "alpha", "classic"}), ":0\r\n");
    BOOST_CHECK(!one->read(300ms).has_value());
    // A RESP2 shard subscriber is in subscriber mode too.
    BOOST_CHECK(one->call({"GET", "k"}).rfind("-ERR Can't execute 'get'", 0) == 0);
    auto q = c.client(3);
    BOOST_CHECK_EQUAL(q->call({"PUBSUB", "SHARDCHANNELS"}), arr({bulk("alpha"), bulk("apple")}));
    BOOST_CHECK_EQUAL(q->call({"PUBSUB", "SHARDCHANNELS", "al*"}), arr({bulk("alpha")}));
    BOOST_CHECK_EQUAL(q->call({"PUBSUB", "SHARDNUMSUB", "alpha", "beta"}),
                      arr({bulk("alpha"), ":1\r\n", bulk("beta"), ":0\r\n"}));
    BOOST_CHECK_EQUAL(q->call({"PUBSUB", "CHANNELS"}), "*0\r\n");
    // The other group's leader serves its channels.
    auto z = c.client(2);
    BOOST_CHECK_EQUAL(z->call({"SSUBSCRIBE", "zeta"}),
                      arr({bulk("ssubscribe"), bulk("zeta"), ":1\r\n"}));
    BOOST_CHECK_EQUAL(c.client(1)->call({"SPUBLISH", "zeta", "z1"}), ":1\r\n");
    BOOST_CHECK_EQUAL(z->read().value_or("timeout"), smessage("zeta", "z1"));
    // Leaving withdraws the registration through the sender thread.
    BOOST_CHECK_EQUAL(three->call({"SUNSUBSCRIBE"}),
                      arr({bulk("sunsubscribe"), bulk("alpha"), ":1\r\n"}));
    BOOST_CHECK_EQUAL(*three->read(), arr({bulk("sunsubscribe"), bulk("apple"), ":0\r\n"}));
    BOOST_CHECK_EQUAL(three->call({"GET", "k"}), "$-1\r\n");
    BOOST_CHECK(
        c.await([&] { return publisher->call({"SPUBLISH", "alpha", "x"}) == ":1\r\n"; }, 5s));
    BOOST_CHECK(!three->read(300ms).has_value());
    // A closed connection withdraws as well.
    one.reset();
    BOOST_CHECK(
        c.await([&] { return publisher->call({"SPUBLISH", "alpha", "y"}) == ":0\r\n"; }, 5s));
}

BOOST_AUTO_TEST_CASE(shard_subscriptions_follow_a_new_leader, *boost::unit_test::timeout(120)) {
    cluster c;
    auto sub = c.client(1);
    BOOST_CHECK_EQUAL(sub->call({"SSUBSCRIBE", "alpha"}),
                      arr({bulk("ssubscribe"), bulk("alpha"), ":1\r\n"}));
    auto publisher = c.client(3);
    BOOST_CHECK_EQUAL(publisher->call({"SPUBLISH", "alpha", "before"}), ":1\r\n");
    BOOST_CHECK_EQUAL(sub->read().value_or("timeout"),
                      arr({bulk("smessage"), bulk("alpha"), bulk("before")}));
    BOOST_REQUIRE(c.move_leader(1));
    // The new leader starts with an empty table; the gateway sees the move
    // and registers again, after which messages flow.
    BOOST_CHECK(
        c.await([&] { return publisher->call({"SPUBLISH", "alpha", "x"}) == ":1\r\n"; }, 10s));
    std::optional<std::string> got;
    while ((got = sub->read(300ms)) && *got == arr({bulk("smessage"), bulk("alpha"), bulk("x")})) {
    }
    BOOST_CHECK(!got.has_value());
    BOOST_CHECK_EQUAL(publisher->call({"SPUBLISH", "alpha", "after"}), ":1\r\n");
    BOOST_CHECK_EQUAL(sub->read().value_or("timeout"),
                      arr({bulk("smessage"), bulk("alpha"), bulk("after")}));
}

// A leader's first batch for a gateway it never dialled used to be lost
// when the dial missed the sender's 500 ms budget: under rootless Podman a
// cold lookup of the gateway's name took that long, and both shard
// subscribers on that gateway missed the first SPUBLISHes (client suites'
// pubsub.sharded, Redis Module run 49468317167). Here the subscriber's
// gateway is unreachable at first, so the leader's sends never leave; once
// it can be reached, every message arrives, in order.
BOOST_AUTO_TEST_CASE(shard_messages_wait_out_a_gateway_that_cannot_be_dialled_yet,
                     *boost::unit_test::timeout(120)) {
    cluster c;
    // "alpha" is in group 1 (the range below "m").
    const auto leader = c.leader_of(1);
    BOOST_REQUIRE(leader != 0);
    const node_id_t far = leader % k_nodes + 1;
    const auto relay_port = kythira::testing::free_port();
    c.set_endpoint(far, "127.0.0.1:" + std::to_string(relay_port));
    auto sub = c.client(far);
    BOOST_CHECK_EQUAL(sub->call({"SSUBSCRIBE", "alpha"}),
                      arr({bulk("ssubscribe"), bulk("alpha"), ":1\r\n"}));
    const auto retries_before = c.info(leader, "kythira_pubsub_forward_retries");
    auto publisher = c.client(leader);
    for (int i = 0; i < 10; ++i) {
        BOOST_CHECK_EQUAL(publisher->call({"SPUBLISH", "alpha", "s" + std::to_string(i)}),
                          ":1\r\n");
    }
    // The leader is retrying a batch that never left.
    BOOST_CHECK(c.await(
        [&] { return c.info(leader, "kythira_pubsub_forward_retries") > retries_before; }, 3s));
    BOOST_CHECK(!sub->read(100ms).has_value());
    tcp_relay relay(relay_port, c.port(far));
    for (int i = 0; i < 10; ++i) {
        BOOST_CHECK_EQUAL(sub->read().value_or("timeout"),
                          arr({bulk("smessage"), bulk("alpha"), bulk("s" + std::to_string(i))}));
    }
    BOOST_CHECK(!sub->read(300ms).has_value());
}

BOOST_AUTO_TEST_CASE(channel_permissions_hold_and_revocation_disconnects,
                     *boost::unit_test::timeout(120)) {
    cluster c;
    const std::string noperm =
        "-NOPERM this user has no permissions to access one of the channels used as "
        "arguments\r\n";
    auto chat = c.client(1, "chat");
    BOOST_CHECK_EQUAL(chat->call({"SUBSCRIBE", "chat:1", "other"}), noperm);
    BOOST_CHECK_EQUAL(chat->call({"PUBLISH", "other", "x"}), noperm);
    // A pattern must be one of the user's own, not merely match one.
    BOOST_CHECK_EQUAL(chat->call({"PSUBSCRIBE", "chat:1*"}), noperm);
    BOOST_CHECK_EQUAL(chat->call({"PSUBSCRIBE", "chat:*"}),
                      arr({bulk("psubscribe"), bulk("chat:*"), ":1\r\n"}));
    BOOST_CHECK_EQUAL(chat->call({"SUBSCRIBE", "chat:1"}),
                      arr({bulk("subscribe"), bulk("chat:1"), ":2\r\n"}));
    auto quiet = c.client(1, "quiet");
    BOOST_CHECK(quiet->call({"PUBLISH", "chat:1", "x"}).rfind("-NOPERM", 0) == 0);
    BOOST_CHECK(quiet->call({"SUBSCRIBE", "chat:1"}).rfind("-NOPERM", 0) == 0);
    // An unrelated reload keeps the subscriber; revoking its channels
    // disconnects it, as Redis 7 does.
    c.acl().reload(acl_text());
    BOOST_CHECK(!chat->closed_within(600ms));
    c.acl().reload(acl_text(false));
    BOOST_CHECK(chat->closed_within(3s));
    BOOST_CHECK_GE(c.info(1, "kythira_pubsub_revoked"), 1);
}

BOOST_AUTO_TEST_CASE(a_subscriber_that_stops_reading_is_disconnected,
                     *boost::unit_test::timeout(180)) {
    options opt;
    opt.max_output_buffer_bytes = 256U * 1024U;
    cluster c{opt};
    auto slow = c.client(1);
    BOOST_REQUIRE_EQUAL(slow->call({"SUBSCRIBE", "flood"}),
                        arr({bulk("subscribe"), bulk("flood"), ":1\r\n"}));
    auto publisher = c.client(1);
    const std::string payload(64U * 1024U, 'x');
    // The kernel's socket buffers take the first megabytes; past them the
    // gateway's output buffer fills, and the subscriber is cut off.
    for (int i = 0; i < 2000; ++i) {
        (void)publisher->call({"PUBLISH", "flood", payload});
        if (i % 50 == 49 && c.info(1, "kythira_pubsub_slow_disconnects") >= 1) {
            break;
        }
    }
    BOOST_CHECK_GE(c.info(1, "kythira_pubsub_slow_disconnects"), 1);
    BOOST_CHECK(
        c.await([&] { return publisher->call({"PUBLISH", "flood", "x"}) == ":0\r\n"; }, 5s));
}

BOOST_AUTO_TEST_CASE(pubsub_off_answers_as_unknown, *boost::unit_test::timeout(120)) {
    options opt;
    opt.pubsub = false;
    cluster c{opt};
    auto farm = c.client(1);
    BOOST_CHECK(farm->call({"SUBSCRIBE", "a"}).rfind("-ERR unknown command", 0) == 0);
    BOOST_CHECK(farm->call({"PUBLISH", "a", "b"}).rfind("-ERR unknown command", 0) == 0);
}

// ---- keyspace notifications (task 30) ------------------------------------------

namespace {

auto pmessage(const std::string& pattern, const std::string& channel, const std::string& payload)
    -> std::string {
    return arr({bulk("pmessage"), bulk(pattern), bulk(channel), bulk(payload)});
}

/// Writes `probe` until `sub` sees its event: the flags reach every node
/// within a sender tick of the catalog change.
auto until_notified(resp_client& writer, resp_client& sub, const std::string& probe) -> bool {
    for (int attempt = 0; attempt < 50; ++attempt) {
        (void)writer.call({"SET", probe, "x"});
        if (sub.read(200ms).has_value()) {
            while (sub.read(300ms).has_value()) {
            }
            return true;
        }
    }
    return false;
}

}  // namespace

BOOST_AUTO_TEST_CASE(config_set_turns_keyspace_events_on_cluster_wide,
                     *boost::unit_test::timeout(180)) {
    cluster c(options{.catalog = true});
    auto ops = c.client(1, "ops");
    BOOST_CHECK_EQUAL(ops->call({"CONFIG", "GET", "notify-keyspace-events"}),
                      arr({bulk("notify-keyspace-events"), bulk("")}));
    BOOST_CHECK_EQUAL(ops->call({"CONFIG", "GET", "nomatch*"}), "*0\r\n");
    {
        // RESP3: a map of name to value, the name written once.
        auto r3 = c.client(1, "ops");
        BOOST_REQUIRE(r3->call({"HELLO", "3"}).rfind('%', 0) == 0);
        BOOST_CHECK_EQUAL(r3->call({"CONFIG", "GET", "notify-keyspace-events"}),
                          "%1\r\n" + bulk("notify-keyspace-events") + bulk(""));
    }
    BOOST_CHECK_EQUAL(
        ops->call({"CONFIG", "SET", "notify-keyspace-events", "KEq"}),
        "-ERR CONFIG SET failed (possibly related to argument 'notify-keyspace-events') - "
        "Invalid event class character. Use 'Ag$lshzxeKEtmdn'.\r\n");
    BOOST_CHECK_EQUAL(ops->call({"CONFIG", "SET", "no-such-parameter", "1"}),
                      "-ERR Unknown option or number of arguments for CONFIG SET - "
                      "'no-such-parameter'\r\n");
    BOOST_CHECK(c.client(1)->call({"CONFIG", "GET", "*"}).rfind("-NOPERM", 0) == 0);
    // Nothing is published while it is off.
    auto writer = c.client(1);
    (void)writer->call({"SET", "a0", "v"});
    BOOST_CHECK_EQUAL(c.info(1, "kythira_notify_events"), 0);

    BOOST_CHECK_EQUAL(ops->call({"CONFIG", "SET", "notify-keyspace-events", "KEA"}), "+OK\r\n");
    // Every node answers from the catalog.
    BOOST_CHECK_EQUAL(c.client(3, "ops")->call({"CONFIG", "GET", "notify*"}),
                      arr({bulk("notify-keyspace-events"), bulk("AKE")}));

    const std::string pattern = "__key*__:*";
    auto sub = c.client(3);
    BOOST_CHECK_EQUAL(sub->call({"PSUBSCRIBE", pattern}),
                      arr({bulk("psubscribe"), bulk(pattern), ":1\r\n"}));
    BOOST_REQUIRE(until_notified(*writer, *sub, "a-probe"));

    // A string write: the keyspace event, then the keyevent one.
    BOOST_CHECK_EQUAL(writer->call({"SET", "a1", "v"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(sub->read().value_or("timeout"),
                      pmessage(pattern, "__keyspace@0__:a1", "set"));
    BOOST_CHECK_EQUAL(sub->read().value_or("timeout"),
                      pmessage(pattern, "__keyevent@0__:set", "a1"));
    // A pop that empties the list adds del; the other group's keys too.
    auto other = c.client(2);
    BOOST_CHECK_EQUAL(other->call({"RPUSH", "zl", "x"}), ":1\r\n");
    BOOST_CHECK_EQUAL(other->call({"LPOP", "zl"}), bulk("x"));
    std::vector<std::string> got;
    for (int i = 0; i < 6; ++i) {
        got.push_back(sub->read().value_or("timeout"));
    }
    BOOST_CHECK_EQUAL(got[0], pmessage(pattern, "__keyspace@0__:zl", "rpush"));
    BOOST_CHECK_EQUAL(got[1], pmessage(pattern, "__keyevent@0__:rpush", "zl"));
    BOOST_CHECK_EQUAL(got[2], pmessage(pattern, "__keyspace@0__:zl", "lpop"));
    BOOST_CHECK_EQUAL(got[3], pmessage(pattern, "__keyevent@0__:lpop", "zl"));
    BOOST_CHECK_EQUAL(got[4], pmessage(pattern, "__keyspace@0__:zl", "del"));
    BOOST_CHECK_EQUAL(got[5], pmessage(pattern, "__keyevent@0__:del", "zl"));
    // A write that changes nothing raises nothing.
    BOOST_CHECK_EQUAL(writer->call({"SET", "a1", "w", "NX"}), "$-1\r\n");
    BOOST_CHECK(!sub->read(300ms).has_value());
    BOOST_CHECK_GE(c.info(c.leader_of(1), "kythira_notify_events"), 2);

    // Only the keyevent kind and the generic class.
    BOOST_CHECK_EQUAL(ops->call({"CONFIG", "SET", "notify-keyspace-events", "Eg"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(ops->call({"CONFIG", "GET", "notify-keyspace-events"}),
                      arr({bulk("notify-keyspace-events"), bulk("gE")}));
    BOOST_CHECK(c.await(
        [&] {
            (void)writer->call({"SET", "a2", "v"});
            (void)writer->call({"DEL", "a2"});
            auto m = sub->read(300ms);
            while (m && *m != pmessage(pattern, "__keyevent@0__:del", "a2")) {
                m = sub->read(300ms);
            }
            return m.has_value();
        },
        10s));
    BOOST_CHECK_EQUAL(writer->call({"SET", "a3", "v"}), "+OK\r\n");  // $: not selected
    BOOST_CHECK(!sub->read(300ms).has_value());
}

BOOST_AUTO_TEST_CASE(expired_keys_and_shard_subscribers, *boost::unit_test::timeout(180)) {
    cluster c(options{.catalog = true, .notify = "Kx$"});
    auto writer = c.client(1);
    // A shard subscriber of one key's keyspace channel registers with the
    // key's leader, which sends it the key's events directly.
    auto shard = c.client(2);
    BOOST_CHECK_EQUAL(shard->call({"SSUBSCRIBE", "__keyspace@0__:a-key"}),
                      arr({bulk("ssubscribe"), bulk("__keyspace@0__:a-key"), ":1\r\n"}));
    BOOST_CHECK_EQUAL(writer->call({"SET", "a-key", "v"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(shard->read().value_or("timeout"),
                      arr({bulk("smessage"), bulk("__keyspace@0__:a-key"), bulk("set")}));
    // The sweep's expiry is an event of class x.
    auto sub = c.client(3);
    (void)sub->call({"SUBSCRIBE", "__keyspace@0__:a-short"});
    BOOST_CHECK_EQUAL(writer->call({"SET", "a-short", "v", "PX", "50"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(sub->read().value_or("timeout"), message("__keyspace@0__:a-short", "set"));
    std::this_thread::sleep_for(200ms);
    std::optional<std::string> expired;
    BOOST_CHECK(c.await(
        [&] {
            c.maintain();
            expired = sub->read(200ms);
            return expired.has_value();
        },
        10s));
    BOOST_CHECK_EQUAL(expired.value_or("timeout"), message("__keyspace@0__:a-short", "expired"));
}

BOOST_AUTO_TEST_CASE(the_daemon_default_applies_before_the_catalog,
                     *boost::unit_test::timeout(120)) {
    // No catalog: the configured flags hold, and CONFIG SET has nowhere to
    // store a change.
    cluster c(options{.notify = "Eg$"});
    auto ops = c.client(1, "ops");
    BOOST_CHECK_EQUAL(ops->call({"CONFIG", "GET", "notify-keyspace-events"}),
                      arr({bulk("notify-keyspace-events"), bulk("g$E")}));
    BOOST_CHECK(ops->call({"CONFIG", "SET", "notify-keyspace-events", ""}).rfind("-ERR", 0) == 0);
    auto sub = c.client(2);
    (void)sub->call({"SUBSCRIBE", "__keyevent@0__:set"});
    (void)sub->read(50ms);
    auto writer = c.client(3);
    BOOST_CHECK_EQUAL(writer->call({"SET", "k1", "v"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(sub->read().value_or("timeout"), message("__keyevent@0__:set", "k1"));
}

// Task 42: the leader's field sweep reclaims a hash field past its
// deadline and raises Redis's `hexpired`, then `del` when the field was
// the hash's last.
BOOST_AUTO_TEST_CASE(expired_hash_fields_are_swept_with_hexpired, *boost::unit_test::timeout(180)) {
    if constexpr (kythira::k_redis_format_level < kythira::k_redis_hash_ttl_level) {
        return;
    }
    cluster c(options{.catalog = true, .notify = "Kgh"});
    auto ops = c.client(1, "ops");
    BOOST_REQUIRE_EQUAL(
        ops->call({"KYTHIRA.FORMAT", "UPGRADE", std::to_string(kythira::k_redis_hash_ttl_level)}),
        "+OK\r\n");
    auto writer = c.client(1);
    auto sub = c.client(3);
    (void)sub->call({"SUBSCRIBE", "__keyspace@0__:a-h"});
    BOOST_CHECK_EQUAL(writer->call({"HSET", "a-h", "f", "1", "g", "2"}), ":2\r\n");
    BOOST_CHECK_EQUAL(sub->read().value_or("timeout"), message("__keyspace@0__:a-h", "hset"));
    BOOST_CHECK_EQUAL(writer->call({"HPEXPIRE", "a-h", "50", "FIELDS", "1", "f"}), "*1\r\n:1\r\n");
    BOOST_CHECK_EQUAL(sub->read().value_or("timeout"), message("__keyspace@0__:a-h", "hexpire"));
    std::this_thread::sleep_for(200ms);
    std::optional<std::string> swept;
    BOOST_CHECK(c.await(
        [&] {
            c.maintain();
            swept = sub->read(200ms);
            return swept.has_value();
        },
        10s));
    BOOST_CHECK_EQUAL(swept.value_or("timeout"), message("__keyspace@0__:a-h", "hexpired"));
    BOOST_CHECK_EQUAL(writer->call({"HGETALL", "a-h"}), "*2\r\n$1\r\ng\r\n$1\r\n2\r\n");
    // The last field: hexpired, then del.
    BOOST_CHECK_EQUAL(writer->call({"HPEXPIRE", "a-h", "50", "FIELDS", "1", "g"}), "*1\r\n:1\r\n");
    BOOST_CHECK_EQUAL(sub->read().value_or("timeout"), message("__keyspace@0__:a-h", "hexpire"));
    std::this_thread::sleep_for(200ms);
    BOOST_CHECK(c.await(
        [&] {
            c.maintain();
            swept = sub->read(200ms);
            return swept.has_value();
        },
        10s));
    BOOST_CHECK_EQUAL(swept.value_or("timeout"), message("__keyspace@0__:a-h", "hexpired"));
    BOOST_CHECK_EQUAL(sub->read().value_or("timeout"), message("__keyspace@0__:a-h", "del"));
    BOOST_CHECK_EQUAL(writer->call({"EXISTS", "a-h"}), ":0\r\n");
}
