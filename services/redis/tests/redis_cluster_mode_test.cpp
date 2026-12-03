// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

/// The Cluster protocol compatibility mode on a running cluster
/// (.kiro/specs/redis-general-data-types/ task 32, Requirement 34): each
/// gateway answers CLUSTER SLOTS/SHARDS/NODES/INFO/MYID as a one-node
/// cluster naming itself or its announced address, READONLY, READWRITE
/// and ASKING, Redis's one-slot rule for multi-key commands, and Redis's
/// "cluster support disabled" when the mode is off.

#define BOOST_TEST_MODULE redis_cluster_mode_test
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

#if !defined(KYTHIRA_FUTURE_BACKEND_STDEXEC) && !defined(KYTHIRA_FUTURE_BACKEND_BOOST)
#include <folly/init/Init.h>
#endif

#include <boost/asio.hpp>

#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <sstream>
#include <string>
#include <thread>
#include <tuple>
#include <vector>

#if !defined(KYTHIRA_FUTURE_BACKEND_STDEXEC) && !defined(KYTHIRA_FUTURE_BACKEND_BOOST)
namespace {
struct folly_init_fixture {
    folly_init_fixture() {
        int argc = 1;
        char* argv_data[] = {const_cast<char*>("redis_cluster_mode_test"), nullptr};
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

struct host_types {
    using future_type = kythira::future_default<std::vector<std::byte>>;
    using promise_type = kythira::promise_default<std::vector<std::byte>>;
    using try_type = kythira::try_default<std::vector<std::byte>>;
    using node_id_type = std::uint64_t;
    using term_id_type = std::uint64_t;
    using log_index_type = std::uint64_t;
    using group_id_type = std::uint64_t;
    using serialized_data_type = std::vector<std::byte>;
    using serializer_type = kythira::json_rpc_serializer<serialized_data_type>;
    using network_client_type = fabric_client;
    using network_server_type = fabric_server;
    using persistence_engine_type =
        kythira::memory_persistence_engine<node_id_type, term_id_type, log_index_type>;
    using logger_type = kythira::console_logger;
    using metrics_type = kythira::noop_metrics;
    using membership_manager_type = kythira::default_membership_manager<node_id_type>;
    using state_machine_type = kythira::redis_kv_state_machine<log_index_type>;
    using configuration_type = kythira::raft_configuration;
    using log_entry_type = kythira::log_entry<term_id_type, log_index_type>;
    using cluster_configuration_type = kythira::cluster_configuration<node_id_type>;
    using snapshot_type = kythira::snapshot<node_id_type, term_id_type, log_index_type>;
    using request_vote_request_type =
        kythira::request_vote_request<node_id_type, term_id_type, log_index_type, group_id_type>;
    using request_vote_response_type = kythira::request_vote_response<term_id_type, group_id_type>;
    using append_entries_request_type =
        kythira::append_entries_request<node_id_type, term_id_type, log_index_type, log_entry_type,
                                        group_id_type>;
    using append_entries_response_type =
        kythira::append_entries_response<term_id_type, log_index_type, group_id_type>;
    using install_snapshot_request_type =
        kythira::install_snapshot_request<node_id_type, term_id_type, log_index_type,
                                          group_id_type>;
    using install_snapshot_response_type =
        kythira::install_snapshot_response<term_id_type, group_id_type>;
};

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
/// The internal user, which each daemon makes from its secret.
auto internal_line() -> std::string {
    return "user kythira-internal " +
           kythira::redis_acl::hash_secret("internal-secret", k_kdf_iters) + " read_write *\n";
}

/// `ops` administers; `chat` reads and reaches only `chat:*` channels.
auto acl_text() -> std::string {
    return user_line("ops", "admin * allchannels") + user_line("farm", "read_write * allchannels") +
           user_line("chat", "read_only * &chat:*") + internal_line();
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

struct options {
    bool cluster_mode = true;
    std::string announce;
};

/// Three data nodes with co-located gateways, two data groups and a
/// catalog replica on each node. Every gateway has its own ACL table,
/// loaded from the same text, as each daemon reads its own copy of the
/// file.
class cluster {
public:
    explicit cluster(const options& opt) {
        for (node_id_t id = 1; id <= k_nodes; ++id) {
            _acls.push_back(std::make_unique<kythira::redis_acl>());
            _acls.back()->reload(acl_text());
        }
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
            cfg._pubsub = true;
            cfg._cluster_compat_mode = opt.cluster_mode;
            cfg._cluster_announce = opt.announce;
            {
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
                *_hosts[id - 1], *_acls[id - 1], _logger, _metrics, cfg,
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
        {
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

    /// Node `id`'s own table.
    auto acl(node_id_t id) -> kythira::redis_acl& { return *_acls.at(id - 1); }

    /// Runs every gateway's expiry and eviction pass now.
    void maintain() {
        for (auto& g : _gateways) {
            (void)g->run_maintenance();
        }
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
    std::vector<std::unique_ptr<kythira::redis_acl>> _acls;
    kythira::console_logger _logger{kythira::log_level::warning};
    kythira::noop_metrics _metrics;
    std::vector<std::unique_ptr<host_type>> _hosts;
    std::vector<std::unique_ptr<gateway_type>> _gateways;
    std::vector<std::thread> _drivers;
    std::atomic<bool> _running{false};
};

auto starts(const std::string& reply, std::string_view prefix) -> bool {
    return reply.starts_with(prefix);
}

auto has(const std::string& reply, std::string_view part) -> bool {
    return reply.find(part) != std::string::npos;
}

auto integer(std::int64_t v) -> std::string {
    return ":" + std::to_string(v) + "\r\n";
}

}  // namespace

BOOST_AUTO_TEST_CASE(each_gateway_is_a_cluster_of_its_own, *boost::unit_test::timeout(180)) {
    cluster c(options{});
    for (node_id_t id = 1; id <= k_nodes; ++id) {
        auto farm = c.client(id, "farm");
        const auto self = kythira::redis_cluster::node_id_of(std::to_string(id));
        // Every slot, this gateway the primary, no replicas.
        BOOST_CHECK_EQUAL(farm->call({"CLUSTER", "SLOTS"}),
                          arr({arr({integer(0), integer(16383),
                                    arr({bulk("127.0.0.1"), integer(c.port(id)), bulk(self)})})}));
        BOOST_CHECK_EQUAL(farm->call({"CLUSTER", "MYID"}), bulk(self));
        BOOST_CHECK_EQUAL(farm->call({"CLUSTER", "MYSHARDID"}), bulk(self));
        const auto nodes = farm->call({"CLUSTER", "NODES"});
        BOOST_CHECK(has(nodes, self + " 127.0.0.1:" + std::to_string(c.port(id)) + "@"));
        BOOST_CHECK(has(nodes, "myself,master - 0 0 1 connected 0-16383\n"));
        const auto shards = farm->call({"CLUSTER", "SHARDS"});
        BOOST_CHECK(has(shards, bulk("slots") + arr({integer(0), integer(16383)})));
        BOOST_CHECK(has(shards, bulk("port") + integer(c.port(id))));
        BOOST_CHECK(has(shards, bulk("role") + bulk("master")));
    }
    auto chat = c.client(2, "chat");  // read_only reaches the topology too
    BOOST_CHECK(has(chat->call({"CLUSTER", "INFO"}), "cluster_state:ok\r\n"));
    BOOST_CHECK(has(chat->call({"CLUSTER", "INFO"}), "cluster_known_nodes:1\r\n"));
    BOOST_CHECK_EQUAL(chat->call({"CLUSTER", "KEYSLOT", "foo"}), integer(12182));
    BOOST_CHECK_EQUAL(chat->call({"CLUSTER", "KEYSLOT", "{user1000}.following"}),
                      chat->call({"CLUSTER", "KEYSLOT", "user1000"}));
    BOOST_CHECK_EQUAL(chat->call({"READONLY"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(chat->call({"READWRITE"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(chat->call({"ASKING"}), "+OK\r\n");
    auto ops = c.client(2, "ops");  // INFO is an admin command
    BOOST_CHECK(has(ops->call({"INFO", "cluster"}), "# Cluster\r\ncluster_enabled:1"));
    BOOST_CHECK(has(ops->call({"INFO", "server"}), "redis_mode:cluster"));
    // RESP3 shards are maps.
    BOOST_REQUIRE(starts(chat->call({"HELLO", "3"}), "%"));
    BOOST_CHECK(starts(chat->call({"CLUSTER", "SHARDS"}), "*1\r\n%2\r\n$5\r\nslots\r\n"));
    // The refusals: Kythira keeps its own topology, and the per-slot
    // counts need the slot keyspace.
    BOOST_CHECK(has(chat->call({"CLUSTER", "ADDSLOTS", "1"}), "manages the cluster topology"));
    BOOST_CHECK(has(chat->call({"CLUSTER", "MEET", "127.0.0.1", "7000"}), "manages"));
    BOOST_CHECK(has(chat->call({"CLUSTER", "COUNTKEYSINSLOT", "1"}), "slot keyspace"));
    BOOST_CHECK(has(chat->call({"CLUSTER", "COUNTKEYSINSLOT", "16384"}), "Invalid slot"));
    BOOST_CHECK(has(chat->call({"CLUSTER"}), "wrong number of arguments"));
    BOOST_CHECK(starts(chat->call({"READONLY", "x"}), "-ERR wrong number"));
}

BOOST_AUTO_TEST_CASE(multi_key_commands_keep_to_one_slot, *boost::unit_test::timeout(180)) {
    cluster c(options{});
    auto farm = c.client(1, "farm");
    BOOST_CHECK(starts(farm->call({"MSET", "foo", "1", "bar", "2"}), "-CROSSSLOT"));
    BOOST_CHECK(starts(farm->call({"MGET", "foo", "bar"}), "-CROSSSLOT"));
    BOOST_CHECK(starts(farm->call({"DEL", "foo", "bar"}), "-CROSSSLOT"));
    BOOST_CHECK(starts(farm->call({"EVAL", "return 1", "2", "foo", "bar"}), "-CROSSSLOT"));
    // Keys sharing a hashtag share a slot.
    BOOST_CHECK_EQUAL(farm->call({"SET", "{u}a", "1"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(farm->call({"SET", "{u}b", "2"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(farm->call({"EXISTS", "{u}a", "{u}b"}), integer(2));
    BOOST_CHECK_EQUAL(farm->call({"DEL", "{u}a", "{u}b"}), integer(2));
    // One key is one slot.
    BOOST_CHECK_EQUAL(farm->call({"SET", "foo", "v"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(farm->call({"GET", "foo"}), bulk("v"));
}

BOOST_AUTO_TEST_CASE(an_announced_address_and_the_mode_off, *boost::unit_test::timeout(180)) {
    {
        cluster c(options{.cluster_mode = true, .announce = "cache.example:7000"});
        auto farm = c.client(3, "farm");
        BOOST_CHECK_EQUAL(farm->call({"CLUSTER", "SLOTS"}),
                          arr({arr({integer(0), integer(16383),
                                    arr({bulk("cache.example"), integer(7000),
                                         bulk(kythira::redis_cluster::node_id_of("3"))})})}));
    }
    cluster c(options{.cluster_mode = false});
    auto farm = c.client(1, "farm");
    for (const auto& argv : std::vector<std::vector<std::string>>{
             {"CLUSTER", "SLOTS"}, {"CLUSTER", "KEYSLOT", "a"}, {"READONLY"}, {"ASKING"}}) {
        BOOST_CHECK_EQUAL(farm->call(argv), "-ERR This instance has cluster support disabled\r\n");
    }
    auto ops = c.client(1, "ops");
    BOOST_CHECK(has(ops->call({"INFO", "cluster"}), "# Cluster\r\ncluster_enabled:0"));
    // Off, keys of several slots in one group are one command, as before.
    BOOST_CHECK_EQUAL(farm->call({"EXISTS", "foo", "bar"}), integer(0));
    // And HELLO and INFO say standalone again.
    BOOST_CHECK(has(ops->call({"INFO", "server"}), "redis_mode:standalone"));
}
