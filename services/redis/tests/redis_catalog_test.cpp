// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

/// The Redis catalog group on a running cluster
/// (.kiro/specs/redis-general-data-types/ task 23, design Component 15):
/// founded by `KYTHIRA.FORMAT UPGRADE 4`, read and written through
/// `KYTHIRA.CATALOG` from every node (with a replica or without), a write
/// visible everywhere before it replies, its leader killed, and its
/// replicas moved by `KYTHIRA.EVACUATE` onto a node that joined.

#define BOOST_TEST_MODULE redis_catalog_test
#include <boost/test/unit_test.hpp>

#include "multi_raft_test_fabric.hpp"

#include <raft/console_logger.hpp>
#include <raft/future_default.hpp>
#include <raft/metrics.hpp>
#include <raft/multi_raft_impl.hpp>
#include <raft/persistence.hpp>

#include <kythira/redis/redis_catalog_group.hpp>
#include <kythira/redis/redis_evacuation.hpp>
#include <kythira/redis/redis_gateway_impl.hpp>
#include <kythira/redis/redis_kv_state_machine.hpp>
#include "support/redis_cluster_nodes.hpp"
#include "support/redis_raft_bundles.hpp"
#include "test_ports.hpp"

#if !defined(KYTHIRA_FUTURE_BACKEND_STDEXEC) && !defined(KYTHIRA_FUTURE_BACKEND_BOOST)
#include <folly/init/Init.h>
#endif

#include <boost/asio.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <future>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <sstream>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#if !defined(KYTHIRA_FUTURE_BACKEND_STDEXEC) && !defined(KYTHIRA_FUTURE_BACKEND_BOOST)
namespace {
struct folly_init_fixture {
    folly_init_fixture() {
        int argc = 1;
        char* argv_data[] = {const_cast<char*>("redis_catalog_test"), nullptr};
        char** argv = argv_data;
        _init = std::make_unique<folly::Init>(&argc, &argv);
    }
    std::unique_ptr<folly::Init> _init;
};
}  // namespace
BOOST_GLOBAL_FIXTURE(folly_init_fixture);
#endif

using namespace std::chrono_literals;
namespace ev = kythira::redis_evacuation;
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
using controller_type = ev::controller<host_type>;
namespace cat = kythira::redis_catalog;
using catalog_types =
    cat::group_types<node_id_t, fabric_client, fabric_server, host_types::persistence_engine_type>;
using catalog_type = cat::catalog_group_impl<catalog_types>;
constexpr group_id_type k_catalog_group = 999;

constexpr std::uint32_t k_kdf_iters = 1000;
constexpr node_id_t k_nodes = 4;

auto acl_text() -> std::string {
    return "user ops " + kythira::redis_acl::hash_secret("ops-secret", k_kdf_iters) +
           " admin * allchannels\n" + "user farm " +
           kythira::redis_acl::hash_secret("farm-secret", k_kdf_iters) + " read_write *\n" +
           "user kythira-internal " +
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
        return read();
    }
    /// The next reply or push, with nothing sent.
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

private:
    boost::asio::io_context _io;
    boost::asio::ip::tcp::socket _socket;
    std::string _buffer;
};

auto bulk(const std::string& s) -> std::string {
    return "$" + std::to_string(s.size()) + "\r\n" + s + "\r\n";
}

/// Nodes 1-3 found two groups split at "m"; node 4 is a data node that
/// joined: it founds nothing and takes groups only when they add it. Every
/// node runs a co-located gateway, an evacuation controller and a catalog
/// host (on a fabric of its own, as a node gives it a view of its own id),
/// holding no catalog group until the upgrade founds it.
class data_cluster {
public:
    /// `bus_base`: each gateway gets two cluster bus ports from
    /// `bus_base + 2 * (id - 1)` (redis-migration-tooling task 13); 0, none.
    /// `any_replica`: gateways read from whichever replica they hold.
    /// `pubsub_and_flush`: gateways serve pub/sub and FLUSHALL/FLUSHDB.
    explicit data_cluster(std::uint16_t bus_base = 0, bool any_replica = false,
                          bool pubsub_and_flush = false) {
        _acl.reload(acl_text());
        for (node_id_t id = 1; id <= k_nodes; ++id) {
            _hosts.push_back(std::make_unique<host_type>(make_config(id)));
            if (id <= 3) {
                for (const auto& d : founding_groups()) {
                    _hosts.back()->create_group(d);
                }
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
                [this, id](std::uint64_t g) -> std::optional<descriptor_type> {
                    if (!_ready.load()) {
                        return std::nullopt;
                    }
                    return _controllers.at(id - 1)->lookup_descriptor(g);
                },
                o));
            _catalogs.back()->start();
        }
        for (node_id_t id = 1; id <= k_nodes; ++id) {
            kythira::redis_gateway_config cfg;
            cfg._listen = "127.0.0.1:0";
            cfg._internal_secret = "internal-secret";
            cfg._io_threads = 1;
            cfg._worker_threads = 4;
            cfg._command_timeout = 3000ms;
            cfg._allow_plaintext_forwarding = true;
            if (any_replica) {
                cfg._read_consistency = kythira::redis_read_consistency::any_replica;
            }
            if (bus_base != 0) {
                cfg._cluster_bus_port = static_cast<std::uint16_t>(bus_base + 2 * (id - 1));
                cfg._cluster_bus_ports = 2;
            }
            // Migration secrets (task 11e): every node shares the passphrase.
            cfg._migration_kms = kythira::kms_provider::key_provider(
                kythira::kms_provider::local_kms_provider("migration-test-passphrase"));
            cfg._migration_kms_key_id = "migration-test";
            cfg._evacuate = [this, id](const std::vector<std::string>& args, bool internal) {
                return _controllers.at(id - 1)->handle(args, internal);
            };
            cfg._pubsub = pubsub_and_flush;
            cfg._allow_flush = pubsub_and_flush;
            cfg._catalog = _catalogs[id - 1];
            // Databases 1-15 (task 44): each key space's hosts on a fabric
            // of their own, as a node's take a mux view each.
            cfg._database_host = [this, id](std::uint32_t space) -> void* {
                return database_host(id, space);
            };
            cfg._catalog_peers = [this, id] {
                std::vector<std::string> out;
                for (node_id_t other = 1; other <= k_nodes; ++other) {
                    if (other != id) {
                        out.push_back(endpoint(other));
                    }
                }
                return out;
            };
            _gateways.push_back(std::make_unique<gateway_type>(
                *_hosts[id - 1], _acl, _logger, _metrics, cfg,
                [this](const node_id_t& to) -> std::optional<std::string> {
                    if (to < 1 || to > _gateways.size() || !_gateways[to - 1]) {
                        return std::nullopt;
                    }
                    return endpoint(to);
                }));
        }
        for (node_id_t id = 1; id <= k_nodes; ++id) {
            controller_type::hooks h;
            h._call = [this, id](const std::string& ep, const std::vector<std::string>& argv) {
                return _gateways.at(id - 1)->data_call(ep, argv);
            };
            h._peers = [this, id] {
                std::vector<std::pair<node_id_t, std::string>> out;
                for (node_id_t other = 1; other <= k_nodes; ++other) {
                    if (other != id) {
                        out.emplace_back(other, endpoint(other));
                    }
                }
                return out;
            };
            h._release = [this, id] {
                _released[id - 1] = true;
                return true;
            };
            h._unrelease = [this, id] { _released[id - 1] = false; };
            h._catalog = _catalogs[id - 1];
            _controllers.push_back(std::make_unique<controller_type>(*_hosts[id - 1], 3, h));
        }
        for (auto& g : _gateways) {
            g->start();
        }
        _ready = true;
        _running = true;
        for (std::size_t i = 0; i < _hosts.size(); ++i) {
            _drivers.emplace_back([this, i, h = _hosts[i].get(), c = _catalogs[i].get()] {
                while (_running.load()) {
                    h->tick();
                    c->tick();
                    {
                        const std::lock_guard lock(_database_mu);
                        for (auto& [key, dh] : _database_hosts) {
                            if (key.first == i + 1) {
                                dh->tick();
                            }
                        }
                    }
                    std::this_thread::sleep_for(5ms);
                }
            });
        }
    }

    ~data_cluster() {
        _running = false;
        for (auto& t : _drivers) {
            t.join();
        }
        if (_migration) {
            _migration->stop();
            _migration_host->stop();
        }
        for (auto& c : _controllers) {
            c->stop();
        }
        for (auto& g : _gateways) {
            g->stop();
        }
        for (auto& c : _catalogs) {
            c->stop();
        }
        for (auto& [key, dh] : _database_hosts) {
            dh->stop();
        }
        for (auto& h : _hosts) {
            h->stop();
        }
    }

    data_cluster(const data_cluster&) = delete;
    auto operator=(const data_cluster&) -> data_cluster& = delete;

    [[nodiscard]] auto host(node_id_t id) -> host_type& { return *_hosts.at(id - 1); }
    [[nodiscard]] auto port(node_id_t id) -> std::uint16_t { return _gateways.at(id - 1)->port(); }
    [[nodiscard]] auto gateway(node_id_t id) -> gateway_type& { return *_gateways.at(id - 1); }
    [[nodiscard]] auto released(node_id_t id) const -> bool { return _released[id - 1]; }
    [[nodiscard]] auto catalog(node_id_t id) -> cat::catalog_group& {
        return *_catalogs.at(id - 1);
    }

    /// A migration node (redis-migration-tooling Requirement 8.2): its own
    /// host, in no group and outside the catalog, whose gateway runs only
    /// migration workers and reaches nodes 1-3 over `KYTHIRA.DATA`. Its
    /// host ticks on a driver of its own. One per cluster.
    auto add_migration_node() -> gateway_type& {
        const node_id_t id = k_nodes + 1;
        auto hc = make_config(id);
        hc.lookup_descriptor = {};
        _migration_host = std::make_unique<host_type>(std::move(hc));
        _migration_host->start();
        kythira::redis_gateway_config cfg;
        cfg._listen = "127.0.0.1:0";
        cfg._internal_secret = "internal-secret";
        cfg._insecure_plaintext = true;
        cfg._allow_plaintext_forwarding = true;
        cfg._io_threads = 1;
        cfg._worker_threads = 4;
        cfg._command_timeout = 3000ms;
        cfg._layer_roles = kythira::k_redis_migration_role;
        for (node_id_t n = 1; n <= 3; ++n) {
            cfg._data_nodes.push_back(endpoint(n));
        }
        _migration = std::make_unique<gateway_type>(
            *_migration_host, _acl, _logger, _metrics, cfg,
            [this](const node_id_t& to) -> std::optional<std::string> {
                if (to < 1 || to > k_nodes) {
                    return std::nullopt;
                }
                return endpoint(to);
            });
        _migration->start();
        _drivers.emplace_back([this, h = _migration_host.get()] {
            while (_running.load()) {
                h->tick();
                std::this_thread::sleep_for(5ms);
            }
        });
        return *_migration;
    }

    /// The catalog's leader and its sorted voters, or 0 and none.
    [[nodiscard]] auto catalog_leader() -> node_id_t {
        for (node_id_t id = 1; id <= k_nodes; ++id) {
            if (!_isolated[id - 1].load() && _catalogs[id - 1]->leading()) {
                return id;
            }
        }
        return 0;
    }
    [[nodiscard]] auto catalog_voters() -> std::vector<std::string> {
        const auto l = catalog_leader();
        if (l == 0) {
            return {};
        }
        auto v = _catalogs[l - 1]->voters();
        std::sort(v.begin(), v.end());
        return v;
    }
    /// Cuts a node's Raft traffic both ways on both fabrics; its gateway
    /// stays up.
    void isolate(node_id_t id) {
        _isolated[id - 1] = true;
        for (node_id_t other = 1; other <= k_nodes; ++other) {
            if (other != id) {
                for (auto* f : {&_fabric, &_catalog_fabric}) {
                    f->partition(id, other);
                    f->partition(other, id);
                }
            }
        }
    }
    void rejoin(node_id_t id) {
        for (node_id_t other = 1; other <= k_nodes; ++other) {
            if (other != id) {
                for (auto* f : {&_fabric, &_catalog_fabric}) {
                    f->heal(id, other);
                    f->heal(other, id);
                }
            }
        }
        _isolated[id - 1] = false;
    }

    /// Whether every group has a leader and `id` is not a voter of any.
    [[nodiscard]] auto voters_of(group_id_type g) -> std::vector<node_id_t> {
        for (node_id_t id = 1; id <= k_nodes; ++id) {
            auto* n = _hosts[id - 1]->group_node(g);
            if (n != nullptr && n->is_leader()) {
                auto v = n->current_membership().voters;
                std::sort(v.begin(), v.end());
                return v;
            }
        }
        return {};
    }

    auto await(const std::function<bool()>& f, std::chrono::milliseconds budget) -> bool {
        const auto deadline = std::chrono::steady_clock::now() + budget;
        while (std::chrono::steady_clock::now() < deadline) {
            if (f()) {
                return true;
            }
            std::this_thread::sleep_for(50ms);
        }
        return f();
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

    auto endpoint(node_id_t id) -> std::string {
        return "127.0.0.1:" + std::to_string(_gateways.at(id - 1)->port());
    }

    /// Node `id`'s host of key space `space`, made and started on first
    /// need (the gateway's `_database_host`).
    auto database_host(node_id_t id, std::uint32_t space) -> host_type* {
        const std::lock_guard lock(_database_mu);
        auto& h = _database_hosts[{id, space}];
        if (!h) {
            auto& f = _database_fabrics[space];
            if (!f) {
                f = std::make_unique<message_fabric>(8);
            }
            auto cfg = make_config(id, *f);
            cfg.lookup_descriptor = nullptr;
            h = std::make_unique<host_type>(std::move(cfg));
            h->start();
        }
        return h.get();
    }

    auto make_config(node_id_t id) -> config_type { return make_config(id, _fabric); }
    auto make_config(node_id_t id, message_fabric& fabric) -> config_type {
        config_type cfg{
            .node_id = id,
            .network_client = fabric_client{fabric, id},
            .network_server = fabric_server{fabric, id},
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
        cfg.unknown_group_lookup_interval = 100ms;
        // As the node wires it: a group adding this node is learned from a
        // peer's `KYTHIRA.EVACUATE DESCRIPTOR`.
        cfg.lookup_descriptor = [this,
                                 id](const group_id_type& g) -> std::optional<descriptor_type> {
            if (!_ready.load()) {
                return std::nullopt;
            }
            return _controllers.at(id - 1)->lookup_descriptor(g);
        };
        return cfg;
    }

    message_fabric _fabric{8};
    message_fabric _catalog_fabric{4};
    std::mutex _database_mu;
    std::map<std::uint32_t, std::unique_ptr<message_fabric>> _database_fabrics;
    std::map<std::pair<node_id_t, std::uint32_t>, std::unique_ptr<host_type>> _database_hosts;
    std::vector<std::shared_ptr<catalog_type>> _catalogs;
    /// Nodes cut off: one may still believe it leads.
    std::array<std::atomic<bool>, k_nodes> _isolated{};
    kythira::redis_acl _acl;
    kythira::console_logger _logger{kythira::log_level::warning};
    kythira::noop_metrics _metrics;
    std::vector<std::unique_ptr<host_type>> _hosts;
    std::vector<std::unique_ptr<gateway_type>> _gateways;
    std::vector<std::unique_ptr<controller_type>> _controllers;
    std::unique_ptr<host_type> _migration_host;
    std::unique_ptr<gateway_type> _migration;
    std::array<bool, k_nodes> _released{};
    std::vector<std::thread> _drivers;
    std::atomic<bool> _running{false};
    std::atomic<bool> _ready{false};
};

/// `KYTHIRA.EVACUATE STATUS` until it reports done.
auto await_done(data_cluster& c, resp_client& ops) -> bool {
    return c.await(
        [&] {
            const auto r = ops.call({"KYTHIRA.EVACUATE", "STATUS"});
            return r.find(bulk("done 1")) != std::string::npos;
        },
        60s);
}

auto admin(data_cluster& c, node_id_t id) -> std::unique_ptr<resp_client> {
    auto ops = std::make_unique<resp_client>(c.port(id));
    BOOST_REQUIRE_EQUAL(ops->call({"AUTH", "ops", "ops-secret"}), "+OK\r\n");
    return ops;
}

/// A catalog write, retried through a leader change.
auto catalog_set(resp_client& ops, const std::string& name, const std::string& value)
    -> std::string {
    std::string r;
    for (int attempt = 0; attempt < 60; ++attempt) {
        r = ops.call({"KYTHIRA.CATALOG", "SET", name, value});
        if (r == "+OK\r\n") {
            break;
        }
        std::this_thread::sleep_for(100ms);
    }
    return r;
}

}  // namespace

BOOST_AUTO_TEST_SUITE(catalog_group)

BOOST_AUTO_TEST_CASE(nothing_runs_until_the_upgrade_founds_it, *boost::unit_test::timeout(120)) {
    data_cluster c;
    BOOST_REQUIRE(c.await([&] { return !c.voters_of(1).empty() && !c.voters_of(2).empty(); }, 20s));
    auto ops = admin(c, 2);
    BOOST_TEST(ops->call({"KYTHIRA.CATALOG", "VERSION"}).find("no catalog yet") !=
               std::string::npos);
    BOOST_TEST(ops->call({"KYTHIRA.CATALOG", "SET", "a", "1"}).find("no catalog yet") !=
               std::string::npos);
    for (node_id_t id = 1; id <= k_nodes; ++id) {
        BOOST_TEST(!c.catalog(id).held());
    }
    // Clients may not call it, nor the internal form.
    resp_client farm(c.port(1));
    BOOST_REQUIRE_EQUAL(farm.call({"AUTH", "farm", "farm-secret"}), "+OK\r\n");
    BOOST_TEST(farm.call({"KYTHIRA.CATALOG", "LIST"}).rfind("-NOPERM", 0) == 0);
    BOOST_TEST(farm.call({"KYTHIRA.DATA", "CATALOG", "SINCE", "0"}).rfind("-NOPERM", 0) == 0);
    // A level this build does not have (5 is the scripts level in a build
    // with Lua).
    BOOST_TEST(
        ops->call({"KYTHIRA.FORMAT", "UPGRADE", std::to_string(kythira::k_redis_format_level + 1)})
            .rfind("-ERR", 0) == 0);
}

BOOST_AUTO_TEST_CASE(the_upgrade_founds_it_and_every_node_sees_a_write_before_it_replies,
                     *boost::unit_test::timeout(240)) {
    data_cluster c;
    BOOST_REQUIRE(c.await([&] { return !c.voters_of(1).empty() && !c.voters_of(2).empty(); }, 20s));
    auto ops = admin(c, 2);
    BOOST_REQUIRE_EQUAL(ops->call({"KYTHIRA.FORMAT", "UPGRADE", "4"}), "+OK\r\n");
    // Founded on the groups' voters; the node that joined holds none.
    for (node_id_t id = 1; id <= 3; ++id) {
        BOOST_TEST(c.catalog(id).held());
    }
    BOOST_TEST(!c.catalog(4).held());
    BOOST_TEST((c.catalog_voters() == std::vector<std::string>{"1", "2", "3"}));
    // The upgrade recorded the cluster's level.
    BOOST_TEST(ops->call({"KYTHIRA.CATALOG", "GET", "format-level"}) == bulk("4"));
    const auto status = ops->call({"KYTHIRA.FORMAT", "STATUS"});
    BOOST_TEST(status.find("gate=4") != std::string::npos, status);
    // Idempotent.
    BOOST_TEST(ops->call({"KYTHIRA.FORMAT", "UPGRADE", "4"}) == "+OK\r\n");
    BOOST_TEST((c.catalog_voters() == std::vector<std::string>{"1", "2", "3"}));

    // A write on any node, read back at once on every node, including the
    // one without a replica: the writer waited for each to refresh.
    for (node_id_t writer = 1; writer <= k_nodes; ++writer) {
        auto w = admin(c, writer);
        const auto name = "setting-" + std::to_string(writer);
        BOOST_REQUIRE_EQUAL(catalog_set(*w, name, "v" + std::to_string(writer)), "+OK\r\n");
        for (node_id_t reader = 1; reader <= k_nodes; ++reader) {
            auto r = admin(c, reader);
            BOOST_TEST(
                r->call({"KYTHIRA.CATALOG", "GET", name}) == bulk("v" + std::to_string(writer)),
                name << " on node " << reader);
        }
    }
    auto four = admin(c, 4);
    const auto version = four->call({"KYTHIRA.CATALOG", "VERSION"});
    BOOST_TEST(version == ":5\r\n", version);
    const auto list = four->call({"KYTHIRA.CATALOG", "LIST"});
    BOOST_TEST(list.rfind("*10\r\n", 0) == 0, list);
    BOOST_TEST(four->call({"KYTHIRA.CATALOG", "DEL", "setting-4"}) == ":1\r\n");
    BOOST_TEST(four->call({"KYTHIRA.CATALOG", "DEL", "setting-4"}) == ":0\r\n");
    BOOST_TEST(ops->call({"KYTHIRA.CATALOG", "GET", "setting-4"}) == "$-1\r\n");
    const auto st = four->call({"KYTHIRA.CATALOG", "STATUS"});
    BOOST_TEST(st.find("replica:no") != std::string::npos, st);
    BOOST_TEST(st.find("version:6") != std::string::npos, st);
    // Node 4's copy is a cached one: STATUS says how fresh it is.
    BOOST_TEST(st.find("cache-age-ms:") != std::string::npos, st);
    BOOST_TEST(st.find("cache-leader:") != std::string::npos, st);
}

BOOST_AUTO_TEST_CASE(a_new_leader_takes_writes_after_the_old_one_is_cut_off,
                     *boost::unit_test::timeout(240)) {
    data_cluster c;
    BOOST_REQUIRE(c.await([&] { return !c.voters_of(1).empty() && !c.voters_of(2).empty(); }, 20s));
    // The upgrade runs where the groups' routes are known; the writes go
    // through the node that joined, which holds no replica.
    BOOST_REQUIRE_EQUAL(admin(c, 2)->call({"KYTHIRA.FORMAT", "UPGRADE", "4"}), "+OK\r\n");
    auto ops = admin(c, 4);
    BOOST_REQUIRE_EQUAL(catalog_set(*ops, "before", "1"), "+OK\r\n");
    BOOST_REQUIRE(c.await([&] { return c.catalog_leader() != 0; }, 20s));
    const auto old = c.catalog_leader();
    c.isolate(old);
    BOOST_REQUIRE(
        c.await([&] { return c.catalog_leader() != 0 && c.catalog_leader() != old; }, 20s));
    // The cut-off node's gateway still answers, so the write waits for it
    // to confirm and cannot: TRYAGAIN, naming it, with the change applied.
    const auto r = ops->call({"KYTHIRA.CATALOG", "SET", "after", "2"});
    BOOST_TEST((r == "+OK\r\n" || r.rfind("-TRYAGAIN the change applied", 0) == 0), r);
    BOOST_TEST(ops->call({"KYTHIRA.CATALOG", "GET", "after"}) == bulk("2"));
    c.rejoin(old);
    // Back, it catches up and serves the change from its own replica.
    BOOST_REQUIRE(c.await(
        [&] {
            auto s = c.catalog(old).read();
            return s && s->get(cat::section::setting, "after") == std::optional<std::string>("2");
        },
        20s));
    auto back = admin(c, old);
    BOOST_TEST(back->call({"KYTHIRA.CATALOG", "GET", "before"}) == bulk("1"));
}

BOOST_AUTO_TEST_CASE(evacuation_moves_the_catalog_to_a_joined_node_and_back,
                     *boost::unit_test::timeout(300)) {
    data_cluster c;
    BOOST_REQUIRE(c.await([&] { return !c.voters_of(1).empty() && !c.voters_of(2).empty(); }, 20s));
    auto ops = admin(c, 2);
    BOOST_REQUIRE_EQUAL(ops->call({"KYTHIRA.FORMAT", "UPGRADE", "4"}), "+OK\r\n");
    BOOST_REQUIRE_EQUAL(catalog_set(*ops, "kept", "yes"), "+OK\r\n");

    BOOST_REQUIRE_EQUAL(ops->call({"KYTHIRA.EVACUATE", "START", "1", "TO", "4"}), "+OK\r\n");
    BOOST_TEST(await_done(c, *ops));
    BOOST_TEST((c.catalog_voters() == std::vector<std::string>{"2", "3", "4"}));
    BOOST_REQUIRE(c.await(
        [&] {
            auto s = c.catalog(4).read();
            return s && s->get(cat::section::setting, "kept") == std::optional<std::string>("yes");
        },
        20s));
    // Writes go on through the moved group.
    BOOST_TEST(catalog_set(*ops, "moved", "1") == "+OK\r\n");
    auto ops1 = admin(c, 1);
    BOOST_TEST(ops1->call({"KYTHIRA.EVACUATE", "RELEASE"}) == "+OK\r\n");

    // And back.
    BOOST_REQUIRE_EQUAL(ops->call({"KYTHIRA.EVACUATE", "START", "4", "TO", "1"}), "+OK\r\n");
    BOOST_TEST(await_done(c, *ops));
    BOOST_TEST((c.catalog_voters() == std::vector<std::string>{"1", "2", "3"}));
    BOOST_TEST(ops1->call({"KYTHIRA.CATALOG", "GET", "moved"}) == bulk("1"));
    BOOST_TEST(ops->call({"KYTHIRA.EVACUATE", "CANCEL"}) == "+OK\r\n");
}

namespace {
/// A field of a RESP2 `KYTHIRA.MIGRATE STATUS <id>` map, as text.
auto job_field(const std::string& reply, const std::string& name) -> std::string {
    const auto key = bulk(name);
    const auto at = reply.find(key);
    if (at == std::string::npos) {
        return {};
    }
    auto pos = at + key.size();
    if (reply[pos] == ':') {
        return reply.substr(pos + 1, reply.find("\r\n", pos) - pos - 1);
    }
    const auto eol = reply.find("\r\n", pos);
    const auto len = std::stoul(reply.substr(pos + 1, eol - pos - 1));
    return reply.substr(eol + 2, len);
}
}  // namespace

// redis-migration-tooling Requirement 11.3: job state lives in the catalog,
// so every front end answers for every job and any of them can take a job
// over. A verification (against a second cluster) started on node 1 is
// paused from node 4 (no replica), resumed there, and claimed and finished
// by node 3.
BOOST_AUTO_TEST_CASE(migration_jobs_live_in_the_catalog, *boost::unit_test::timeout(300)) {
    data_cluster c;
    BOOST_REQUIRE(c.await([&] { return !c.voters_of(1).empty() && !c.voters_of(2).empty(); }, 20s));
    BOOST_REQUIRE_EQUAL(admin(c, 2)->call({"KYTHIRA.FORMAT", "UPGRADE", "4"}), "+OK\r\n");
    ::setenv("KYTHIRA_MIGRATE_CATALOG_OPS", "ops-secret", 1);
    struct unset {
        ~unset() { ::unsetenv("KYTHIRA_MIGRATE_CATALOG_OPS"); }
    } guard;
    // The other side: a second cluster holding the same keys.
    data_cluster other;
    BOOST_REQUIRE(other.await(
        [&] { return !other.voters_of(1).empty() && !other.voters_of(2).empty(); }, 20s));
    auto one = admin(c, 1);
    auto four = admin(c, 4);
    auto there = admin(other, 1);
    for (int i = 0; i < 20; ++i) {
        BOOST_REQUIRE_EQUAL(one->call({"SET", "k" + std::to_string(i), "v"}), "+OK\r\n");
        BOOST_REQUIRE_EQUAL(there->call({"SET", "k" + std::to_string(i), "v"}), "+OK\r\n");
    }
    const auto id_reply =
        one->call({"KYTHIRA.MIGRATE", "VERIFY", "127.0.0.1:" + std::to_string(other.port(2)),
                   "USER", "ops", "PASSWORD-ENV", "KYTHIRA_MIGRATE_CATALOG_OPS", "RATE", "4"});
    BOOST_REQUIRE_MESSAGE(id_reply.starts_with("$"), id_reply);
    const auto id =
        id_reply.substr(id_reply.find("\r\n") + 2, id_reply.size() - id_reply.find("\r\n") - 4);
    const auto status = [&](resp_client& r) { return r.call({"KYTHIRA.MIGRATE", "STATUS", id}); };

    // Node 4 sees node 1's job and asks it to pause; node 1's worker hears.
    BOOST_TEST(job_field(status(*four), "lease-owner") == "gateway-1");
    BOOST_REQUIRE(four->call({"KYTHIRA.MIGRATE", "PAUSE", id}).starts_with("+OK"));
    BOOST_REQUIRE(c.await([&] { return job_field(status(*four), "state") == "paused"; }, 30s));
    BOOST_TEST(four->call({"KYTHIRA.MIGRATE", "STATUS"}).find(id) != std::string::npos);

    // Resumed from node 4; only node 3 runs its maintenance pass here, so
    // node 3 claims it, from the checkpoint, under the next epoch.
    BOOST_REQUIRE(four->call({"KYTHIRA.MIGRATE", "RESUME", id}).starts_with("+OK"));
    std::string owner;
    std::string state;
    BOOST_REQUIRE(c.await(
        [&] {
            (void)c.gateway(3).run_maintenance();
            const auto r = status(*four);
            state = job_field(r, "state");
            if (state == "running") {
                owner = job_field(r, "lease-owner");
            }
            return state == "done" || state == "failed";
        },
        120s));
    const auto done = status(*admin(c, 2));
    BOOST_TEST(state == "done", done);
    BOOST_TEST(owner == "gateway-3");
    BOOST_TEST(job_field(done, "lease-epoch") == "2");
    // The same keys on both sides: nothing differs.
    BOOST_TEST(done.find(bulk("refusals") + "*0\r\n") != std::string::npos, done);
    BOOST_TEST(std::stoul(job_field(done, "keys-checked")) >= 20U, done);
    BOOST_TEST(done.find("ops-secret") == std::string::npos);
}

// redis-migration-tooling task 13 (Requirements 15.1, 15.3, 15.6): with
// KYTHIRA_REDIS_SERVER naming a server of a pinned version, two members
// join a six-node Redis Cluster from node 1, which runs both; node 1 is
// cut off from the catalog, its members stop for want of a lease, and
// nodes 2 and 3 take them over from their records at their own bus ports
// before any Redis node marks them FAIL; LEAVE from node 2 makes every
// node forget them.
BOOST_AUTO_TEST_CASE(cluster_members_join_move_between_gateways_and_leave,
                     *boost::unit_test::timeout(400)) {
    namespace rn = kythira::testing::redis_nodes;
    const char* bin = std::getenv("KYTHIRA_REDIS_SERVER");
    if (bin == nullptr || *bin == '\0') {
        BOOST_TEST_MESSAGE("KYTHIRA_REDIS_SERVER unset: skipped");
        return;
    }
    const auto base = kythira::testing::free_port_block(6);
    std::vector<std::string> ids;
    auto nodes = rn::start_cluster(bin, base, ids, 6000);
    const auto bus_base = kythira::testing::free_port_block(2 * k_nodes);
    data_cluster c(bus_base);
    BOOST_REQUIRE(c.await([&] { return !c.voters_of(1).empty() && !c.voters_of(2).empty(); }, 20s));
    BOOST_REQUIRE_EQUAL(admin(c, 2)->call({"KYTHIRA.FORMAT", "UPGRADE", "4"}), "+OK\r\n");
    auto one = admin(c, 1);
    const auto joined =
        one->call({"KYTHIRA.CLUSTER", "JOIN", "127.0.0.1:" + std::to_string(base), "MEMBERS", "2"});
    if (joined.find("not a supported cluster bus version") != std::string::npos) {
        BOOST_TEST_MESSAGE("not a pinned version: skipped (" + joined + ")");
        return;
    }
    BOOST_REQUIRE_MESSAGE(joined.starts_with("*2\r\n"), joined);
    std::vector<std::string> members;
    for (std::size_t at = joined.find("$40\r\n"); at != std::string::npos;
         at = joined.find("$40\r\n", at + 1)) {
        members.push_back(joined.substr(at + 5, 40));
    }
    BOOST_REQUIRE_EQUAL(members.size(), 2U);
    // The same JOIN again is refused: the cluster is a member already.
    BOOST_TEST(one->call({"KYTHIRA.CLUSTER", "JOIN", "127.0.0.1:" + std::to_string(base)})
                   .find("already a member") != std::string::npos);

    // Every node lists both members, connected, at one of `gateway`'s bus
    // ports; never FAIL (PFAIL, `fail?`, may come and go).
    const auto on_gateways = [&](const std::vector<node_id_t>& gateways) {
        for (auto& n : nodes) {
            for (const auto& m : members) {
                const auto line = rn::nodes_line(*n, m);
                std::istringstream fields(line);
                std::string id;
                std::string address;
                std::string flags;
                fields >> id >> address >> flags;
                if (line.empty() || !line.ends_with("connected") ||
                    ("," + flags + ",").find(",fail,") != std::string::npos ||
                    address.find(",kythira-") == std::string::npos) {
                    return false;
                }
                bool at_one = false;
                for (const auto g : gateways) {
                    for (int p = 0; p < 2; ++p) {
                        const auto bus = std::to_string(bus_base + 2 * (g - 1) + p);
                        at_one = at_one || line.find("@" + bus + ",") != std::string::npos;
                    }
                }
                if (!at_one) {
                    return false;
                }
            }
        }
        return true;
    };
    BOOST_REQUIRE_MESSAGE(c.await([&] { return on_gateways({1}); }, 30s),
                          nodes[0]->call({"CLUSTER", "NODES"}));
    // Task 13c: gateway 1 is its members to its clients. CLUSTER answers
    // what they see (the six nodes and both members), and a key in a slot
    // a Redis node owns is MOVED where that node would send it.
    BOOST_TEST(one->call({"INFO", "cluster"}).find("cluster_enabled:1") != std::string::npos);
    const auto myid = one->call({"CLUSTER", "MYID"});
    BOOST_TEST((myid == "$40\r\n" + members[0] + "\r\n" || myid == "$40\r\n" + members[1] + "\r\n"),
               myid);
    BOOST_REQUIRE_MESSAGE(c.await(
                              [&] {
                                  const auto text = one->call({"CLUSTER", "NODES"});
                                  for (const auto& id : ids) {
                                      if (text.find(id + " 127.0.0.1:") == std::string::npos) {
                                          return false;
                                      }
                                  }
                                  for (const auto& m : members) {
                                      if (text.find(m + " ") == std::string::npos) {
                                          return false;
                                      }
                                  }
                                  return text.find("myself,master") != std::string::npos &&
                                         text.find("handshake") == std::string::npos;
                              },
                              10s),
                          one->call({"CLUSTER", "NODES"}));
    BOOST_TEST(one->call({"CLUSTER", "INFO"}).find("cluster_state:ok") != std::string::npos);
    BOOST_TEST(one->call({"CLUSTER", "SLOTS"}).starts_with("*3\r\n"));   // three primaries
    BOOST_TEST(one->call({"CLUSTER", "SHARDS"}).starts_with("*5\r\n"));  // and two members
    for (const std::string key : {"alpha", "beta", "gamma{x}"}) {
        // Where a Redis node sends the key: MOVED from a node that does not
        // own it, else that node's own address.
        std::string expected;
        for (std::size_t i = 0; i < nodes.size() && expected.empty(); ++i) {
            const auto r = nodes[i]->call({"GET", key});
            if (r.starts_with("-MOVED ")) {
                expected = r;
            }
        }
        BOOST_REQUIRE(!expected.empty());
        while (expected.ends_with('\n') || expected.ends_with('\r')) {
            expected.pop_back();
        }
        BOOST_TEST(one->call({"GET", key}) == expected + "\r\n");
        BOOST_TEST(one->call({"SET", key, "v"}) == expected + "\r\n");
    }
    BOOST_TEST(one->call({"MSET", "alpha", "1", "beta", "2"}).starts_with("-CROSSSLOT"));
    BOOST_TEST(one->call({"PING"}) == "+PONG\r\n");

    auto three = admin(c, 3);
    const auto listed = three->call({"KYTHIRA.CLUSTER", "MEMBERS"});
    BOOST_TEST(listed.starts_with("*2\r\n"), listed);
    BOOST_TEST(job_field(listed, "lease-owner") == "gateway-1");
    BOOST_TEST(
        job_field(listed, "dialect")
            .starts_with(nodes[0]->call({"INFO", "server"}).find("valkey") != std::string::npos
                             ? "valkey "
                             : "redis "));

    // Node 1 is cut off: its members cannot renew their leases, so they
    // stop their bus before the leases run out, and nodes 2 and 3 claim
    // them (whichever scans first may take both: each has two bus ports)
    // and take over, all within the node timeout.
    c.isolate(1);
    const auto moved_at = std::chrono::steady_clock::now();
    BOOST_REQUIRE_MESSAGE(c.await(
                              [&] {
                                  (void)c.gateway(2).run_maintenance();
                                  (void)c.gateway(3).run_maintenance();
                                  return on_gateways({2, 3});
                              },
                              30s),
                          nodes[0]->call({"CLUSTER", "NODES"}));
    BOOST_TEST_MESSAGE("members moved in " +
                       std::to_string(std::chrono::duration_cast<std::chrono::milliseconds>(
                                          std::chrono::steady_clock::now() - moved_at)
                                          .count()) +
                       " ms");
    for (auto& n : nodes) {
        BOOST_TEST(n->call({"CLUSTER", "INFO"}).find("cluster_state:ok") != std::string::npos);
    }

    // LEAVE from node 2: both members stop and every node forgets them.
    auto two = admin(c, 2);
    const auto left = two->call({"KYTHIRA.CLUSTER", "LEAVE"});
    BOOST_TEST(left == ":12\r\n", left);
    BOOST_TEST(c.await(
        [&] {
            for (auto& n : nodes) {
                for (const auto& m : members) {
                    if (!rn::nodes_line(*n, m).empty()) {
                        return false;
                    }
                }
            }
            return true;
        },
        10s));
    // Each member's worker ends its job as cancelled (or, if it stopped
    // for want of a lease, the next claim does).
    BOOST_TEST(c.await(
        [&] {
            (void)c.gateway(2).run_maintenance();
            (void)c.gateway(3).run_maintenance();
            return two->call({"KYTHIRA.CLUSTER", "MEMBERS"}) == "*0\r\n";
        },
        30s));
    const auto again = two->call({"KYTHIRA.CLUSTER", "LEAVE"});
    BOOST_TEST(again.find("not a member") != std::string::npos, again);
    c.rejoin(1);
}

/// Task 14: KYTHIRA.CLUSTER IMPORT moves a slot with keys, and an unowned
/// one, from a real Redis Cluster into a Kythira member: afterwards every
/// Redis node sends the slot's clients to the member, the keys are read
/// through Kythira, and the cluster is still ok. EXPORT gives both back to
/// a Redis primary, with the keys, and the member can then leave.
BOOST_AUTO_TEST_CASE(cluster_member_imports_and_exports_slots, *boost::unit_test::timeout(400)) {
    namespace rn = kythira::testing::redis_nodes;
    const char* found = std::getenv("KYTHIRA_REDIS_SERVER");
    if (found == nullptr || *found == '\0') {
        BOOST_TEST_MESSAGE("KYTHIRA_REDIS_SERVER unset: skipped");
        return;
    }
    // Copied before setenv: setenv may invalidate getenv's pointer.
    const std::string bin = found;
    ::setenv("KYTHIRA_MIGRATE_IMPORT_OPS", "ops-secret", 1);
    struct unset {
        unset() = default;
        unset(const unset&) = delete;
        auto operator=(const unset&) -> unset& = delete;
        unset(unset&&) = delete;
        auto operator=(unset&&) -> unset& = delete;
        ~unset() { ::unsetenv("KYTHIRA_MIGRATE_IMPORT_OPS"); }
    } const unset_env;
    const auto base = kythira::testing::free_port_block(6);
    std::vector<std::string> ids;
    auto nodes = rn::start_cluster(bin, base, ids, 6000);
    const auto bus_base = kythira::testing::free_port_block(2 * k_nodes);
    data_cluster c(bus_base);
    BOOST_REQUIRE(c.await([&] { return !c.voters_of(1).empty() && !c.voters_of(2).empty(); }, 20s));
    BOOST_REQUIRE_EQUAL(admin(c, 2)->call({"KYTHIRA.FORMAT", "UPGRADE", "4"}), "+OK\r\n");
    auto one = admin(c, 1);
    const auto joined = one->call({"KYTHIRA.CLUSTER", "JOIN", "127.0.0.1:" + std::to_string(base)});
    if (joined.find("not a supported cluster bus version") != std::string::npos) {
        BOOST_TEST_MESSAGE("not a pinned version: skipped (" + joined + ")");
        return;
    }
    BOOST_REQUIRE_MESSAGE(joined.starts_with("*1\r\n$40\r\n"), joined);
    const auto member = joined.substr(9, 40);
    BOOST_REQUIRE(c.await(
        [&] {
            for (auto& n : nodes) {
                if (!rn::nodes_line(*n, member).ends_with("connected")) {
                    return false;
                }
            }
            return true;
        },
        30s));

    // 120 keys of one slot, written to the node that owns it.
    const std::uint16_t slot = kythira::redis_cluster::key_slot("{imp}");
    std::size_t owner = 0;
    for (std::size_t i = 0; i < nodes.size(); ++i) {
        const auto r = nodes[i]->call({"SET", "{imp}:probe", "x"});
        if (r == "+OK") {
            owner = i;
            break;
        }
    }
    for (int k = 0; k < 120; ++k) {
        BOOST_REQUIRE_EQUAL(
            nodes[owner]->call({"SET", "{imp}:" + std::to_string(k), "v" + std::to_string(k)}),
            "+OK");
    }
    BOOST_REQUIRE_EQUAL(nodes[owner]->call({"DEL", "{imp}:probe"}), ":1");
    // Free a second slot of the same node first, so it has no owner.
    const std::uint16_t empty = slot == 0 ? 1 : static_cast<std::uint16_t>(slot - 1);
    const std::string empty_text = std::to_string(empty);
    for (auto& n : nodes) {
        (void)n->call({"CLUSTER", "DELSLOTS", empty_text});
    }

    const auto imported =
        one->call({"KYTHIRA.CLUSTER", "IMPORT", empty_text + "," + std::to_string(slot), "BATCH",
                   "50", "AUTH-USER", "ops", "AUTH-PASSWORD-ENV", "KYTHIRA_MIGRATE_IMPORT_OPS"});
    BOOST_REQUIRE_MESSAGE(imported.starts_with("$"), imported);
    // A password given inline is refused: another gateway could not read it.
    BOOST_TEST(one->call({"KYTHIRA.CLUSTER", "IMPORT", "5", "AUTH-PASSWORD", "x"})
                   .find("AUTH-PASSWORD-ENV") != std::string::npos);

    // Every node gives both slots to the member, and the source has no
    // key left in the slot.
    const auto slot_text = std::to_string(slot);
    BOOST_REQUIRE_MESSAGE(
        c.await(
            [&] {
                for (auto& n : nodes) {
                    std::istringstream fields(rn::nodes_line(*n, member));
                    std::string f;
                    kythira::redis_bus_slot_bitmap owned{};
                    for (int at = 1; fields >> f; ++at) {
                        if (at > 8 && !f.starts_with('[')) {
                            if (auto bits = kythira::redis_member_slots_parse(f)) {
                                for (std::size_t b = 0; b < owned.size(); ++b) {
                                    owned[b] = static_cast<std::uint8_t>(owned[b] | (*bits)[b]);
                                }
                            }
                        }
                    }
                    if (!kythira::redis_bus_slot_owned(owned, slot) ||
                        !kythira::redis_bus_slot_owned(owned, empty)) {
                        return false;
                    }
                }
                return true;
            },
            60s),
        nodes[0]->call({"CLUSTER", "NODES"}) + "\n" + one->call({"KYTHIRA.CLUSTER", "MEMBERS"}));
    BOOST_TEST(nodes[owner]->call({"CLUSTER", "COUNTKEYSINSLOT", slot_text}) == ":0");
    for (int k = 0; k < 120; k += 17) {
        const auto key = "{imp}:" + std::to_string(k);
        const auto v = "v" + std::to_string(k);
        BOOST_TEST(one->call({"GET", key}) == "$" + std::to_string(v.size()) + "\r\n" + v + "\r\n");
        const auto r = nodes[owner]->call({"GET", key});
        BOOST_TEST(r.starts_with("-MOVED " + slot_text + " "), r);
    }
    // The other slots still go to their Redis owners.
    BOOST_TEST(one->call({"GET", "alpha"}).starts_with("-MOVED "));
    BOOST_TEST(c.await(
        [&] {
            for (auto& n : nodes) {
                if (n->call({"CLUSTER", "INFO"}).find("cluster_state:ok") == std::string::npos) {
                    return false;
                }
            }
            return true;
        },
        20s));
    // Nothing is left to import, and a member with slots cannot leave.
    BOOST_TEST(c.await(
        [&] { return job_field(one->call({"KYTHIRA.CLUSTER", "MEMBERS"}), "import").empty(); },
        10s));
    BOOST_TEST(one->call({"KYTHIRA.CLUSTER", "LEAVE"}).find("EXPORT them first") !=
               std::string::npos);

    // A key written through Kythira while the member owns the slot goes
    // back with the others.
    BOOST_REQUIRE_EQUAL(one->call({"SET", "{imp}:new", "kythira"}), "+OK\r\n");
    const auto owner_id = nodes[owner]->call({"CLUSTER", "MYID"}).substr(0, 40);
    BOOST_TEST(one->call({"KYTHIRA.CLUSTER", "EXPORT", empty_text + "," + slot_text, "TO", member})
                   .find("Redis node") != std::string::npos);
    const auto exported = one->call(
        {"KYTHIRA.CLUSTER", "EXPORT", empty_text + "," + slot_text, "TO", owner_id, "BATCH", "40"});
    BOOST_REQUIRE_MESSAGE(exported.starts_with("$"), exported);
    BOOST_REQUIRE_MESSAGE(
        c.await(
            [&] {
                for (auto& n : nodes) {
                    const auto line = rn::nodes_line(*n, member);
                    if (line.empty() || !line.ends_with("connected")) {
                        return false;
                    }
                }
                return nodes[owner]->call({"CLUSTER", "COUNTKEYSINSLOT", slot_text}) == ":121";
            },
            60s),
        nodes[owner]->call({"CLUSTER", "NODES"}) + "\n" +
            one->call({"KYTHIRA.CLUSTER", "MEMBERS"}));
    BOOST_REQUIRE(c.await(
        [&] {
            for (auto& n : nodes) {
                if (n->call({"CLUSTER", "INFO"}).find("cluster_state:ok") == std::string::npos) {
                    return false;
                }
                // The member owns nothing in any node's view.
                std::istringstream fields(rn::nodes_line(*n, member));
                std::string f;
                for (int at = 1; fields >> f; ++at) {
                    if (at > 8 && !f.starts_with('[')) {
                        return false;
                    }
                }
            }
            return true;
        },
        20s));
    BOOST_TEST(nodes[owner]->call({"GET", "{imp}:new"}) == "kythira");
    BOOST_TEST(nodes[owner]->call({"GET", "{imp}:7"}) == "v7");
    // The member's own view follows within a tick.
    std::string moved_reply;
    BOOST_TEST(c.await(
                   [&] {
                       moved_reply = one->call({"GET", "{imp}:7"});
                       return moved_reply.starts_with("-MOVED " + slot_text + " ");
                   },
                   10s),
               moved_reply + "\n" + one->call({"CLUSTER", "NODES"}));
    BOOST_TEST(c.await(
        [&] {
            return job_field(one->call({"KYTHIRA.CLUSTER", "MEMBERS"}), "export").empty() &&
                   job_field(one->call({"KYTHIRA.CLUSTER", "MEMBERS"}), "slots").empty();
        },
        10s));
    const auto left = one->call({"KYTHIRA.CLUSTER", "LEAVE"});
    BOOST_TEST(left.starts_with(":"), left);
}

/// Task 15a: every slot of a Redis Cluster into one Kythira member and back
/// with `STEP`, so a whole cluster moves in seconds rather than the hour
/// one slot at a time takes. Keys written across all slots read back
/// through Kythira after the import and from the Redis primary after the
/// export.
BOOST_AUTO_TEST_CASE(cluster_member_moves_every_slot_in_steps, *boost::unit_test::timeout(700)) {
    namespace rn = kythira::testing::redis_nodes;
    const char* found = std::getenv("KYTHIRA_REDIS_SERVER");
    if (found == nullptr || *found == '\0') {
        BOOST_TEST_MESSAGE("KYTHIRA_REDIS_SERVER unset: skipped");
        return;
    }
    // Copied before setenv: setenv may invalidate getenv's pointer.
    const std::string bin = found;
    ::setenv("KYTHIRA_MIGRATE_IMPORT_OPS", "ops-secret", 1);
    struct unset {
        unset() = default;
        unset(const unset&) = delete;
        auto operator=(const unset&) -> unset& = delete;
        unset(unset&&) = delete;
        auto operator=(unset&&) -> unset& = delete;
        ~unset() { ::unsetenv("KYTHIRA_MIGRATE_IMPORT_OPS"); }
    } const unset_env;
    const auto base = kythira::testing::free_port_block(6);
    std::vector<std::string> ids;
    auto nodes = rn::start_cluster(bin, base, ids, 6000);
    const auto bus_base = kythira::testing::free_port_block(2 * k_nodes);
    data_cluster c(bus_base);
    BOOST_REQUIRE(c.await([&] { return !c.voters_of(1).empty() && !c.voters_of(2).empty(); }, 20s));
    BOOST_REQUIRE_EQUAL(admin(c, 2)->call({"KYTHIRA.FORMAT", "UPGRADE", "4"}), "+OK\r\n");
    auto one = admin(c, 1);
    const auto joined = one->call({"KYTHIRA.CLUSTER", "JOIN", "127.0.0.1:" + std::to_string(base)});
    if (joined.find("not a supported cluster bus version") != std::string::npos) {
        BOOST_TEST_MESSAGE("not a pinned version: skipped (" + joined + ")");
        return;
    }
    BOOST_REQUIRE_MESSAGE(joined.starts_with("*1\r\n$40\r\n"), joined);
    const auto member = joined.substr(9, 40);
    BOOST_REQUIRE(c.await(
        [&] {
            for (auto& n : nodes) {
                if (!rn::nodes_line(*n, member).ends_with("connected")) {
                    return false;
                }
            }
            return true;
        },
        30s));
    // How many slots a node's view gives the member.
    const auto member_slots = [&](rn::node_process& n) {
        std::istringstream fields(rn::nodes_line(n, member));
        std::string f;
        kythira::redis_bus_slot_bitmap owned{};
        for (int at = 1; fields >> f; ++at) {
            if (at > 8 && !f.starts_with('[')) {
                if (auto bits = kythira::redis_member_slots_parse(f)) {
                    for (std::size_t b = 0; b < owned.size(); ++b) {
                        owned[b] = static_cast<std::uint8_t>(owned[b] | (*bits)[b]);
                    }
                }
            }
        }
        std::size_t count = 0;
        for (std::uint32_t s = 0; s < kythira::redis_bus_slots; ++s) {
            count += kythira::redis_bus_slot_owned(owned, static_cast<std::uint16_t>(s)) ? 1 : 0;
        }
        return count;
    };

    // 400 keys over every primary, each written where its slot lives.
    constexpr int k_keys = 400;
    for (int k = 0; k < k_keys; ++k) {
        const auto key = "step:" + std::to_string(k);
        bool written = false;
        for (std::size_t i = 0; i < 3 && !written; ++i) {
            written = nodes[i]->call({"SET", key, "v" + std::to_string(k)}) == "+OK";
        }
        BOOST_REQUIRE_MESSAGE(written, key);
    }

    const auto started = std::chrono::steady_clock::now();
    const auto imported =
        one->call({"KYTHIRA.CLUSTER", "IMPORT", "0-16383", "STEP", "512", "AUTH-USER", "ops",
                   "AUTH-PASSWORD-ENV", "KYTHIRA_MIGRATE_IMPORT_OPS"});
    BOOST_REQUIRE_MESSAGE(imported.starts_with("$"), imported);
    BOOST_TEST(one->call({"KYTHIRA.CLUSTER", "IMPORT", "1", "STEP", "0"}).find("STEP must be") !=
               std::string::npos);
    BOOST_TEST(one->call({"KYTHIRA.CLUSTER", "IMPORT", "1", "STEP", "5000"}).find("STEP must be") !=
               std::string::npos);
    BOOST_REQUIRE_MESSAGE(
        c.await(
            [&] {
                for (auto& n : nodes) {
                    if (member_slots(*n) != kythira::redis_bus_slots) {
                        return false;
                    }
                }
                return true;
            },
            240s),
        nodes[0]->call({"CLUSTER", "NODES"}) + "\n" + one->call({"KYTHIRA.CLUSTER", "MEMBERS"}));
    const auto import_s = std::chrono::duration_cast<std::chrono::milliseconds>(
                              std::chrono::steady_clock::now() - started)
                              .count();
    BOOST_TEST_MESSAGE("every slot imported in " << import_s << " ms");
    for (std::size_t i = 0; i < 3; ++i) {
        BOOST_TEST(nodes[i]->call({"DBSIZE"}) == ":0");
    }
    // The emptied primaries stay primaries, and no node replicates from the
    // member (which could not feed it).
    for (std::size_t i = 0; i < nodes.size(); ++i) {
        const auto line = rn::nodes_line(*nodes[i], ids[i]);
        BOOST_TEST(line.find(member) == std::string::npos, line);
        if (i < 3) {
            BOOST_TEST(line.find("master") != std::string::npos, line);
        }
    }
    for (int k = 0; k < k_keys; k += 7) {
        const auto key = "step:" + std::to_string(k);
        const auto v = "v" + std::to_string(k);
        BOOST_TEST(one->call({"GET", key}) == "$" + std::to_string(v.size()) + "\r\n" + v + "\r\n",
                   key);
    }
    BOOST_REQUIRE(c.await(
        [&] {
            for (auto& n : nodes) {
                if (n->call({"CLUSTER", "INFO"}).find("cluster_state:ok") == std::string::npos) {
                    return false;
                }
            }
            return true;
        },
        20s));

    // Everything back to the first primary.
    const auto target = ids[0];
    const auto exported = one->call(
        {"KYTHIRA.CLUSTER", "EXPORT", "0-16383", "TO", target, "STEP", "512", "BATCH", "100"});
    BOOST_REQUIRE_MESSAGE(exported.starts_with("$"), exported);
    BOOST_REQUIRE_MESSAGE(
        c.await(
            [&] {
                for (auto& n : nodes) {
                    if (member_slots(*n) != 0) {
                        return false;
                    }
                }
                return nodes[0]->call({"DBSIZE"}) == ":" + std::to_string(k_keys);
            },
            240s),
        nodes[0]->call({"CLUSTER", "NODES"}) + "\n" + one->call({"KYTHIRA.CLUSTER", "MEMBERS"}));
    for (int k = 0; k < k_keys; k += 7) {
        const auto key = "step:" + std::to_string(k);
        BOOST_TEST(nodes[0]->call({"GET", key}) == "v" + std::to_string(k), key);
    }
    BOOST_REQUIRE(c.await(
        [&] {
            for (auto& n : nodes) {
                if (n->call({"CLUSTER", "INFO"}).find("cluster_state:ok") == std::string::npos) {
                    return false;
                }
            }
            return true;
        },
        20s));
    BOOST_TEST(c.await(
        [&] {
            return job_field(one->call({"KYTHIRA.CLUSTER", "MEMBERS"}), "slots").empty() &&
                   job_field(one->call({"KYTHIRA.CLUSTER", "MEMBERS"}), "export").empty();
        },
        10s));
    const auto left = one->call({"KYTHIRA.CLUSTER", "LEAVE"});
    BOOST_TEST(left.starts_with(":"), left);
}

// redis-migration-tooling Requirement 8.3: a job moves between a
// co-located front end and a migration node, both ways, by draining the
// worker running it (what a drain in the layer membership group does to
// the workers) and letting the other claim it under the next lease.
BOOST_AUTO_TEST_CASE(a_job_moves_between_a_front_end_and_a_migration_node,
                     *boost::unit_test::timeout(300)) {
    data_cluster c;
    BOOST_REQUIRE(c.await([&] { return !c.voters_of(1).empty() && !c.voters_of(2).empty(); }, 20s));
    BOOST_REQUIRE_EQUAL(admin(c, 2)->call({"KYTHIRA.FORMAT", "UPGRADE", "4"}), "+OK\r\n");
    ::setenv("KYTHIRA_MIGRATE_CATALOG_OPS", "ops-secret", 1);
    struct unset {
        unset() = default;
        unset(const unset&) = delete;
        auto operator=(const unset&) -> unset& = delete;
        unset(unset&&) = delete;
        auto operator=(unset&&) -> unset& = delete;
        ~unset() { ::unsetenv("KYTHIRA_MIGRATE_CATALOG_OPS"); }
    } const guard;
    data_cluster other;
    BOOST_REQUIRE(other.await(
        [&] { return !other.voters_of(1).empty() && !other.voters_of(2).empty(); }, 20s));
    auto one = admin(c, 1);
    auto there = admin(other, 1);
    constexpr int k_keys = 60;
    for (int i = 0; i < k_keys; ++i) {
        BOOST_REQUIRE_EQUAL(one->call({"SET", "k" + std::to_string(i), "v"}), "+OK\r\n");
        BOOST_REQUIRE_EQUAL(there->call({"SET", "k" + std::to_string(i), "v"}), "+OK\r\n");
    }
    auto& m = c.add_migration_node();

    // It serves no clients.
    resp_client direct(m.port());
    BOOST_REQUIRE_EQUAL(direct.call({"AUTH", "ops", "ops-secret"}), "+OK\r\n");
    BOOST_TEST(
        direct.call({"KYTHIRA.MIGRATE", "STATUS"}).starts_with("-ERR this node runs no gateway"));

    const auto id_reply =
        one->call({"KYTHIRA.MIGRATE", "VERIFY", "127.0.0.1:" + std::to_string(other.port(2)),
                   "USER", "ops", "PASSWORD-ENV", "KYTHIRA_MIGRATE_CATALOG_OPS", "RATE", "4"});
    BOOST_REQUIRE_MESSAGE(id_reply.starts_with("$"), id_reply);
    const auto id =
        id_reply.substr(id_reply.find("\r\n") + 2, id_reply.size() - id_reply.find("\r\n") - 4);
    const auto status = [&] { return one->call({"KYTHIRA.MIGRATE", "STATUS", id}); };
    BOOST_TEST(job_field(status(), "lease-owner") == "gateway-1");

    // Node 1 drains: its worker hands the job back, and the migration node
    // (the only one running maintenance here) claims it under epoch 2.
    c.gateway(1).set_migration_workers(false);
    const auto moved_to = [&](const std::string& owner, gateway_type& worker,
                              const std::string& epoch) {
        return c.await(
            [&] {
                (void)worker.run_maintenance();
                const auto r = status();
                return job_field(r, "state") == "running" && job_field(r, "lease-owner") == owner &&
                       job_field(r, "lease-epoch") == epoch;
            },
            60s);
    };
    BOOST_REQUIRE_MESSAGE(moved_to("migration-5", m, "2"), status());

    // The migration node drains in turn; node 3 takes the job back.
    m.set_migration_workers(false);
    BOOST_REQUIRE_MESSAGE(moved_to("gateway-3", c.gateway(3), "3"), status());
    std::string done;
    BOOST_REQUIRE(c.await(
        [&] {
            done = status();
            const auto state = job_field(done, "state");
            return state == "done" || state == "failed";
        },
        120s));
    BOOST_TEST(job_field(done, "state") == "done", done);
    BOOST_TEST(done.find(bulk("refusals") + "*0\r\n") != std::string::npos, done);
    BOOST_TEST(std::stoul(job_field(done, "keys-checked")) >= static_cast<unsigned long>(k_keys),
               done);
}

// redis-migration-tooling task 11e: a password kept in the catalog, sealed
// under the cluster's KMS provider, named by jobs as SECRET <name>; the
// plain value is in no reply and no catalog record, and a job whose secret
// was deleted fails saying so.
BOOST_AUTO_TEST_CASE(migration_secrets_are_sealed_in_the_catalog, *boost::unit_test::timeout(300)) {
    data_cluster c;
    BOOST_REQUIRE(c.await([&] { return !c.voters_of(1).empty() && !c.voters_of(2).empty(); }, 20s));
    BOOST_REQUIRE_EQUAL(admin(c, 2)->call({"KYTHIRA.FORMAT", "UPGRADE", "4"}), "+OK\r\n");
    data_cluster other;
    BOOST_REQUIRE(other.await(
        [&] { return !other.voters_of(1).empty() && !other.voters_of(2).empty(); }, 20s));
    auto one = admin(c, 1);
    auto four = admin(c, 4);
    auto there = admin(other, 1);
    for (int i = 0; i < 10; ++i) {
        BOOST_REQUIRE_EQUAL(one->call({"SET", "k" + std::to_string(i), "v"}), "+OK\r\n");
        BOOST_REQUIRE_EQUAL(there->call({"SET", "k" + std::to_string(i), "v"}), "+OK\r\n");
    }
    // Bad shapes and names.
    BOOST_TEST(one->call({"KYTHIRA.MIGRATE", "SECRET", "SET", "x"}).rfind("-ERR Try", 0) == 0);
    BOOST_TEST(one->call({"KYTHIRA.MIGRATE", "SECRET", "SET", "a b", "v"}).rfind("-ERR", 0) == 0);
    // Clients may not.
    resp_client farm(c.port(1));
    BOOST_REQUIRE_EQUAL(farm.call({"AUTH", "farm", "farm-secret"}), "+OK\r\n");
    BOOST_TEST(farm.call({"KYTHIRA.MIGRATE", "SECRET", "LIST"}).rfind("-NOPERM", 0) == 0);

    BOOST_REQUIRE_EQUAL(one->call({"KYTHIRA.MIGRATE", "SECRET", "SET", "other-ops", "ops-secret"}),
                        "+OK\r\n");
    // Every node lists it (name, key, when), node 4 with no catalog replica
    // included; the value is nowhere.
    const auto list = four->call({"KYTHIRA.MIGRATE", "SECRET", "LIST"});
    BOOST_TEST(list.find(bulk("other-ops")) != std::string::npos, list);
    BOOST_TEST(list.find(bulk("migration-test")) != std::string::npos, list);
    BOOST_TEST(list.find("ops-secret") == std::string::npos, list);
    const auto raw = one->call({"KYTHIRA.CATALOG", "LIST"});
    BOOST_TEST(raw.find("ops-secret") == std::string::npos);

    const auto verify = [&](resp_client& r) {
        const auto reply =
            r.call({"KYTHIRA.MIGRATE", "VERIFY", "127.0.0.1:" + std::to_string(other.port(2)),
                    "USER", "ops", "SECRET", "other-ops"});
        BOOST_REQUIRE_MESSAGE(reply.starts_with("$"), reply);
        return reply.substr(reply.find("\r\n") + 2, reply.size() - reply.find("\r\n") - 4);
    };
    const auto await_end = [&](const std::string& id) {
        std::string r;
        BOOST_REQUIRE(c.await(
            [&] {
                for (node_id_t n = 1; n < k_nodes; ++n) {
                    (void)c.gateway(n).run_maintenance();
                }
                r = one->call({"KYTHIRA.MIGRATE", "STATUS", id});
                const auto st = job_field(r, "state");
                return st == "done" || st == "failed";
            },
            120s));
        return r;
    };
    // A job started on node 2, which did not seal it, opens it (any worker
    // may run it; node 4 holds no shard, so it runs none of these).
    const auto done = await_end(verify(*admin(c, 2)));
    BOOST_TEST(job_field(done, "state") == "done", done);
    BOOST_TEST(done.find("ops-secret") == std::string::npos);

    // ROTATE re-seals each secret; the job still opens it after.
    BOOST_TEST(one->call({"KYTHIRA.MIGRATE", "SECRET", "ROTATE"}) == ":1\r\n");
    BOOST_TEST(job_field(await_end(verify(*one)), "state") == "done");

    // Deleted under a paused job: it fails on resume, saying why.
    const auto slow =
        one->call({"KYTHIRA.MIGRATE", "VERIFY", "127.0.0.1:" + std::to_string(other.port(2)),
                   "USER", "ops", "SECRET", "other-ops", "RATE", "1"});
    BOOST_REQUIRE_MESSAGE(slow.starts_with("$"), slow);
    const auto slow_id = slow.substr(slow.find("\r\n") + 2, slow.size() - slow.find("\r\n") - 4);
    BOOST_REQUIRE(one->call({"KYTHIRA.MIGRATE", "PAUSE", slow_id}).starts_with("+OK"));
    BOOST_REQUIRE(c.await(
        [&] {
            const auto r = one->call({"KYTHIRA.MIGRATE", "STATUS", slow_id});
            const auto st = job_field(r, "state");
            return st == "paused" || st == "done";
        },
        30s));
    BOOST_TEST(one->call({"KYTHIRA.MIGRATE", "SECRET", "DEL", "other-ops"}) == ":1\r\n");
    if (job_field(one->call({"KYTHIRA.MIGRATE", "STATUS", slow_id}), "state") == "paused") {
        BOOST_REQUIRE(one->call({"KYTHIRA.MIGRATE", "RESUME", slow_id}).starts_with("+OK"));
        const auto failed = await_end(slow_id);
        BOOST_TEST(job_field(failed, "state") == "failed", failed);
        BOOST_TEST(job_field(failed, "error").find("secret 'other-ops' is not in the catalog") !=
                       std::string::npos,
                   failed);
    }

    // Deleted: a new job is refused and says why.
    BOOST_TEST(one->call({"KYTHIRA.MIGRATE", "SECRET", "DEL", "other-ops"}) == ":0\r\n");
    const auto refused =
        one->call({"KYTHIRA.MIGRATE", "VERIFY", "127.0.0.1:" + std::to_string(other.port(2)),
                   "USER", "ops", "SECRET", "other-ops"});
    BOOST_TEST(refused.find("secret 'other-ops' is not in the catalog") != std::string::npos,
               refused);
}

// redis-migration-tooling task 11c: one CLIENT PAUSE holds clients on every
// gateway, the node without a catalog replica included; UNPAUSE anywhere
// lifts it, and a pause also ends by itself at its deadline.
BOOST_AUTO_TEST_CASE(client_pause_holds_clients_on_every_gateway, *boost::unit_test::timeout(240)) {
    data_cluster c;
    BOOST_REQUIRE(c.await([&] { return !c.voters_of(1).empty() && !c.voters_of(2).empty(); }, 20s));
    BOOST_REQUIRE_EQUAL(admin(c, 2)->call({"KYTHIRA.FORMAT", "UPGRADE", "4"}), "+OK\r\n");
    auto one = admin(c, 1);
    auto two = admin(c, 2);
    BOOST_REQUIRE_EQUAL(one->call({"SET", "p", "before"}), "+OK\r\n");
    // Clients may not pause; bad arguments answer as Redis does.
    resp_client farm3(c.port(3));
    BOOST_REQUIRE_EQUAL(farm3.call({"AUTH", "farm", "farm-secret"}), "+OK\r\n");
    BOOST_TEST(farm3.call({"CLIENT", "PAUSE", "1000"}).rfind("-NOPERM", 0) == 0);
    BOOST_TEST(one->call({"CLIENT", "PAUSE", "x"}) ==
               "-ERR timeout is not an integer or out of range\r\n");
    BOOST_TEST(one->call({"CLIENT", "PAUSE", "-1"}) == "-ERR timeout is negative\r\n");
    BOOST_TEST(one->call({"CLIENT", "PAUSE", "10", "SOME"}) == "-ERR syntax error\r\n");

    // Node 4 joined later and holds no catalog replica: it learns of the
    // pause through the writer's refresh, like the others.
    for (node_id_t id = 1; id <= k_nodes; ++id) {
        BOOST_REQUIRE_EQUAL(one->call({"CLIENT", "PAUSE", "60000", "WRITE"}), "+OK\r\n");
        resp_client farm(c.port(id));
        BOOST_REQUIRE_EQUAL(farm.call({"AUTH", "farm", "farm-secret"}), "+OK\r\n");
        // Reads and PING go on under a WRITE pause (node 4 owns no shard,
        // so a read there answers whatever it answers, at once).
        if (id != k_nodes) {
            BOOST_TEST(farm.call({"GET", "p"}) == bulk("before"), "node " << id);
        }
        BOOST_TEST(farm.call({"PING"}) == "+PONG\r\n");
        // A write is held: no answer, not an error.
        auto held = std::async(std::launch::async, [&farm, id] {
            return farm.call({"SET", "p-" + std::to_string(id), "node-" + std::to_string(id)});
        });
        BOOST_TEST((held.wait_for(400ms) == std::future_status::timeout), "node " << id);
        // UNPAUSE on another gateway frees it at once.
        BOOST_REQUIRE_EQUAL(two->call({"CLIENT", "UNPAUSE"}), "+OK\r\n");
        BOOST_REQUIRE((held.wait_for(5s) == std::future_status::ready));
        const auto reply = held.get();
        if (id != k_nodes) {
            BOOST_TEST(reply == "+OK\r\n", "node " << id);
        }
    }
    BOOST_TEST(one->call({"GET", "p-3"}) == bulk("node-3"));

    // ALL holds reads too, and lapses by itself at the deadline.
    BOOST_REQUIRE_EQUAL(one->call({"CLIENT", "PAUSE", "1500", "ALL"}), "+OK\r\n");
    {
        resp_client farm(c.port(3));
        BOOST_REQUIRE_EQUAL(farm.call({"AUTH", "farm", "farm-secret"}), "+OK\r\n");
        const auto start = std::chrono::steady_clock::now();
        BOOST_TEST(farm.call({"GET", "p-3"}) == bulk("node-3"));
        BOOST_TEST((std::chrono::steady_clock::now() - start >= 700ms));
    }
}

// Task 45: CONFIG SET checks a value as Redis 7.4 does, stores it in the
// catalog, and every gateway reports and honours it before the writer's
// reply; nothing is stored when one value of a SET fails.
BOOST_AUTO_TEST_CASE(config_set_reaches_every_gateway, *boost::unit_test::timeout(240)) {
    data_cluster c;
    BOOST_REQUIRE(c.await([&] { return !c.voters_of(1).empty() && !c.voters_of(2).empty(); }, 20s));
    BOOST_REQUIRE_EQUAL(admin(c, 2)->call({"KYTHIRA.FORMAT", "UPGRADE", "4"}), "+OK\r\n");
    auto one = admin(c, 1);
    const auto get = [](const std::string& name, const std::string& value) {
        return "*2\r\n" + bulk(name) + bulk(value);
    };
    BOOST_TEST(one->call({"CONFIG", "GET", "maxmemory"}) == get("maxmemory", "0"));
    BOOST_TEST(one->call({"CONFIG", "SET", "maxmemory", "1mb", "maxmemory-policy",
                          "ALLKEYS-LRU"}) == "+OK\r\n");
    for (node_id_t id = 1; id <= k_nodes; ++id) {
        auto n = admin(c, id);
        BOOST_TEST(n->call({"CONFIG", "GET", "maxmemory"}) == get("maxmemory", "1048576"),
                   "node " << id);
        BOOST_TEST(n->call({"CONFIG", "GET", "MAXMEMORY-policy"}) ==
                       get("MAXMEMORY-policy", "allkeys-lru"),
                   "node " << id);
    }

    // Redis's refusals, in its order; a failed SET stores nothing.
    const auto failed = [](const std::string& name, const std::string& why) {
        return "-ERR CONFIG SET failed (possibly related to argument '" + name + "') - " + why +
               "\r\n";
    };
    BOOST_TEST(one->call({"CONFIG", "SET", "maxmemory", "5", "hz", "x"}) ==
               failed("hz", "argument couldn't be parsed into an integer"));
    BOOST_TEST(one->call({"CONFIG", "GET", "maxmemory"}) == get("maxmemory", "1048576"));
    BOOST_TEST(one->call({"CONFIG", "SET", "no-such", "1"}) ==
               "-ERR Unknown option or number of arguments for CONFIG SET - 'no-such'\r\n");
    BOOST_TEST(one->call({"CONFIG", "SET", "Daemonize", "yes"}) ==
               failed("Daemonize", "can't set immutable config"));
    BOOST_TEST(one->call({"CONFIG", "SET", "port", "7000"}) ==
               failed("port", "can't set immutable config"));
    BOOST_TEST(one->call({"CONFIG", "SET", "dir", "/tmp"}) ==
               failed("dir", "can't set protected config"));
    BOOST_TEST(one->call({"CONFIG", "SET", "hz", "5", "HZ", "6"}) ==
               failed("HZ", "duplicate parameter"));
    BOOST_TEST(one->call({"CONFIG", "SET", "hz", "5", "x"}) == "-ERR syntax error\r\n");
    BOOST_TEST(one->call({"CONFIG", "SET", "hz"}) ==
               "-ERR wrong number of arguments for 'config|set' command\r\n");
    BOOST_TEST(one->call({"CONFIG", "SET", "maxmemory-clients", "200%"}) ==
               failed("maxmemory-clients", "percentage argument must be less or equal to 100"));

    // Aliases answer under the asker's name; patterns skip hidden
    // parameters, which an exact name still finds.
    BOOST_TEST(one->call({"CONFIG", "GET", "hash-max-ziplist-entries"}) ==
               get("hash-max-ziplist-entries", "512"));
    BOOST_TEST(one->call({"CONFIG", "GET", "key-load-delay"}) == get("key-load-delay", "0"));
    BOOST_TEST(one->call({"CONFIG", "GET", "key-load-del*"}) == "*0\r\n");
    const auto all = one->call({"CONFIG", "GET", "*"});
    BOOST_TEST(all.find(bulk("maxmemory-policy") + bulk("allkeys-lru")) != std::string::npos);
    BOOST_TEST(all.find(bulk("databases") + bulk("1")) != std::string::npos);

    // Honoured at run time: the slow log's threshold, and maxclients.
    auto three = admin(c, 3);
    BOOST_TEST(three->call({"SLOWLOG", "RESET"}) == "+OK\r\n");
    BOOST_TEST(one->call({"CONFIG", "SET", "slowlog-log-slower-than", "0"}) == "+OK\r\n");
    BOOST_TEST(three->call({"PING"}) == "+PONG\r\n");
    BOOST_TEST(three->call({"SLOWLOG", "LEN"}) != ":0\r\n");
    BOOST_TEST(one->call({"CONFIG", "SET", "maxclients", "1"}) == "+OK\r\n");
    {
        resp_client late(c.port(3));
        BOOST_TEST(late.call({"PING"}) == "-ERR max number of clients reached\r\n");
    }
    BOOST_TEST(one->call({"CONFIG", "SET", "maxclients", "1000"}) == "+OK\r\n");
    {
        resp_client late(c.port(3));
        BOOST_TEST(late.call({"AUTH", "farm", "farm-secret"}) == "+OK\r\n");
        // Clients may not read or change the configuration.
        BOOST_TEST(late.call({"CONFIG", "GET", "*"}).rfind("-NOPERM", 0) == 0);
    }

    // RESETSTAT clears this node's counters; REWRITE has nothing to write.
    BOOST_TEST(three->call({"CONFIG", "RESETSTAT"}) == "+OK\r\n");
    BOOST_TEST(three->call({"INFO", "stats"}).find("total_commands_processed:1\r\n") !=
               std::string::npos);
    BOOST_TEST(one->call({"CONFIG", "REWRITE"}) == "+OK\r\n");
    BOOST_TEST(one->call({"CONFIG", "NOPE"}) ==
               "-ERR unknown subcommand 'NOPE'. Try CONFIG HELP.\r\n");
}

// Memory policies (task 47, Requirement 46): with maxmemory set, each
// leader keeps its groups within their share of the node's budget by the
// policy: LRU keeps what was read, volatile policies take only keys with
// a deadline, and the LFU policies answer OBJECT FREQ.
BOOST_AUTO_TEST_CASE(maxmemory_evicts_by_the_policy, *boost::unit_test::timeout(240)) {
    data_cluster c;
    BOOST_REQUIRE(c.await([&] { return !c.voters_of(1).empty() && !c.voters_of(2).empty(); }, 20s));
    BOOST_REQUIRE_EQUAL(admin(c, 2)->call({"KYTHIRA.FORMAT", "UPGRADE", "4"}), "+OK\r\n");
    auto one = admin(c, 1);
    const std::string value(1000, 'v');
    for (int i = 0; i < 100; ++i) {
        BOOST_REQUIRE_EQUAL(one->call({"SET", "a" + std::to_string(i), value}), "+OK\r\n");
        BOOST_REQUIRE_EQUAL(one->call({"SET", "z" + std::to_string(i), value}), "+OK\r\n");
    }
    const auto dbsize = [&] {
        const auto r = one->call({"DBSIZE"});
        return std::stol(r.substr(1));
    };
    const auto tick = [&] {
        for (node_id_t id = 1; id <= 3; ++id) {
            (void)c.gateway(id).run_maintenance();
        }
    };
    BOOST_TEST(dbsize() == 200);
    // No policy: nothing goes, however far over.
    BOOST_TEST(one->call({"CONFIG", "SET", "maxmemory", "30000"}) == "+OK\r\n");
    tick();
    BOOST_TEST(dbsize() == 200);
    BOOST_TEST(one->call({"INFO", "memory"})
                   .find("maxmemory:30000\r\nmaxmemory_human:29.30K\r\n"
                         "maxmemory_policy:noeviction\r\n") != std::string::npos);

    // allkeys-lru: the keys read last stay. The reads go to the group's
    // leader's gateway, whose statistics choose.
    const auto leader_of = [&](std::uint64_t g) -> node_id_t {
        for (node_id_t id = 1; id <= 3; ++id) {
            auto* n = c.host(id).group_node(g);
            if (n != nullptr && n->is_leader()) {
                return id;
            }
        }
        return 1;
    };
    auto lead = admin(c, leader_of(1));
    for (int i = 0; i < 5; ++i) {
        BOOST_TEST(lead->call({"GET", "a" + std::to_string(i)}).size() > 1000U);
    }
    BOOST_TEST(one->call({"CONFIG", "SET", "maxmemory-policy", "allkeys-lru"}) == "+OK\r\n");
    BOOST_REQUIRE(c.await(
        [&] {
            tick();
            return dbsize() <= 60;
        },
        60s));
    for (int i = 0; i < 5; ++i) {
        BOOST_TEST(one->call({"EXISTS", "a" + std::to_string(i)}) == ":1\r\n", i);
    }
    // Counted where the leader evicted.
    long evicted = 0;
    for (node_id_t id = 1; id <= 3; ++id) {
        const auto info = admin(c, id)->call({"INFO", "stats"});
        evicted += std::stol(info.substr(info.find("evicted_keys:") + 13));
    }
    BOOST_TEST(evicted >= 140);
    BOOST_TEST(one->call({"OBJECT", "FREQ", "a1"}) ==
               "-ERR An LFU maxmemory policy is not selected, access frequency not tracked. Please "
               "note that when switching between policies at runtime LRU and LFU data will take "
               "some time to adjust.\r\n");

    // volatile-ttl: keys without a deadline are never taken; the nearest
    // deadline goes first.
    BOOST_TEST(one->call({"CONFIG", "SET", "maxmemory", "0"}) == "+OK\r\n");
    for (int i = 0; i < 100; ++i) {
        (void)one->call({"DEL", "a" + std::to_string(i)});
        (void)one->call({"DEL", "z" + std::to_string(i)});
    }
    BOOST_TEST(dbsize() == 0);
    for (int i = 0; i < 40; ++i) {
        const auto k = "t" + std::to_string(i);
        BOOST_REQUIRE_EQUAL(one->call({"SET", k, value, "EX", std::to_string(1000 + i)}),
                            "+OK\r\n");
        BOOST_REQUIRE_EQUAL(one->call({"SET", "p" + std::to_string(i), value}), "+OK\r\n");
    }
    BOOST_TEST(one->call({"CONFIG", "SET", "maxmemory", "60000", "maxmemory-policy",
                          "volatile-ttl"}) == "+OK\r\n");
    BOOST_REQUIRE(c.await(
        [&] {
            tick();
            return dbsize() < 80;
        },
        60s));
    for (int i = 0; i < 40; ++i) {
        BOOST_TEST(one->call({"EXISTS", "p" + std::to_string(i)}) == ":1\r\n", i);
    }
    BOOST_TEST(one->call({"EXISTS", "t39"}) == ":1\r\n");

    // allkeys-lfu: OBJECT FREQ answers the counter, IDLETIME is refused.
    BOOST_TEST(one->call({"CONFIG", "SET", "maxmemory-policy", "allkeys-lfu"}) == "+OK\r\n");
    auto plead = admin(c, leader_of(2));
    BOOST_TEST(plead->call({"GET", "p1"}).size() > 1000U);
    const auto freq = plead->call({"OBJECT", "FREQ", "p1"});
    BOOST_TEST((freq.starts_with(":") && std::stol(freq.substr(1)) >= 5), freq);
    BOOST_TEST(plead->call({"OBJECT", "IDLETIME", "p1"}) ==
               "-ERR An LFU maxmemory policy is selected, idle time not tracked. Please note that "
               "when switching between policies at runtime LRU and LFU data will take some time "
               "to adjust.\r\n");
    BOOST_TEST(one->call({"CONFIG", "SET", "maxmemory", "0", "maxmemory-policy", "noeviction"}) ==
               "+OK\r\n");
}

// noeviction (task 47): past maxmemory a write is refused with -OOM, on
// every gateway, while reads and deletes go on; the budget is the group's
// state, so it holds whichever replica applies the write.
BOOST_AUTO_TEST_CASE(maxmemory_noeviction_refuses_writes_with_oom,
                     *boost::unit_test::timeout(240)) {
    if constexpr (kythira::k_redis_format_level < kythira::k_redis_memory_level) {
        return;
    }
    data_cluster c;
    BOOST_REQUIRE(c.await([&] { return !c.voters_of(1).empty() && !c.voters_of(2).empty(); }, 20s));
    BOOST_REQUIRE_EQUAL(admin(c, 2)->call({"KYTHIRA.FORMAT", "UPGRADE", "4"}), "+OK\r\n");
    BOOST_REQUIRE_EQUAL(admin(c, 2)->call({"KYTHIRA.FORMAT", "UPGRADE",
                                           std::to_string(kythira::k_redis_memory_level)}),
                        "+OK\r\n");
    auto one = admin(c, 1);
    const std::string value(1000, 'v');
    for (int i = 0; i < 40; ++i) {
        BOOST_REQUIRE_EQUAL(one->call({"SET", "a" + std::to_string(i), value}), "+OK\r\n");
        BOOST_REQUIRE_EQUAL(one->call({"SET", "z" + std::to_string(i), value}), "+OK\r\n");
    }
    const auto tick = [&] {
        for (node_id_t id = 1; id <= 3; ++id) {
            (void)c.gateway(id).run_maintenance();
        }
    };
    const std::string oom = "-OOM command not allowed when used memory > 'maxmemory'.\r\n";
    BOOST_TEST(one->call({"CONFIG", "SET", "maxmemory", "20000"}) == "+OK\r\n");
    std::string last;
    const bool refused = c.await(
        [&] {
            tick();
            last = one->call({"SET", "fresh", "v"});
            return last == oom;
        },
        30s);
    BOOST_REQUIRE_MESSAGE(refused, "SET answered " << last);
    // Refused on every gateway, whichever group; nothing evicted, and
    // reads go on. (This cluster's strings are write-once, so each write
    // names a new key.)
    for (node_id_t id = 1; id <= 3; ++id) {
        auto g = admin(c, id);
        BOOST_TEST(g->call({"SET", "b" + std::to_string(id), "x"}) == oom, id);
        BOOST_TEST(g->call({"SET", "y" + std::to_string(id), "x"}) == oom, id);
        BOOST_TEST(g->call({"GET", "a2"}).size() > 1000U, id);
    }
    BOOST_TEST(one->call({"DBSIZE"}) == ":80\r\n");
    // Deletes free memory, so they go on; once under, writes land again.
    for (int i = 0; i < 35; ++i) {
        BOOST_REQUIRE_EQUAL(one->call({"DEL", "a" + std::to_string(i)}), ":1\r\n");
        BOOST_REQUIRE_EQUAL(one->call({"DEL", "z" + std::to_string(i)}), ":1\r\n");
    }
    BOOST_REQUIRE(c.await(
        [&] {
            tick();
            return one->call({"SET", "n", "v"}) == "+OK\r\n";
        },
        30s));
    // maxmemory 0 takes the budget away.
    for (int i = 0; i < 40; ++i) {
        (void)one->call({"SET", "b" + std::to_string(i), value});
    }
    BOOST_TEST(one->call({"CONFIG", "SET", "maxmemory", "0"}) == "+OK\r\n");
    BOOST_REQUIRE(c.await(
        [&] {
            tick();
            return one->call({"SET", "c0", value}) == "+OK\r\n";
        },
        30s));
}

// Requirement 46.4: reads a follower serves reach the leader's statistics
// in its advisory batches, OBJECT FREQ asks the leader, and a CLIENT
// NO-TOUCH connection's reads leave the statistics alone (TOUCH aside).
BOOST_AUTO_TEST_CASE(follower_reads_and_no_touch_feed_the_memory_policies,
                     *boost::unit_test::timeout(240)) {
    data_cluster c(0, true);
    BOOST_REQUIRE(c.await([&] { return !c.voters_of(1).empty() && !c.voters_of(2).empty(); }, 20s));
    BOOST_REQUIRE_EQUAL(admin(c, 2)->call({"KYTHIRA.FORMAT", "UPGRADE", "4"}), "+OK\r\n");
    auto one = admin(c, 1);
    BOOST_REQUIRE_EQUAL(one->call({"SET", "a", "v"}), "+OK\r\n");
    BOOST_REQUIRE_EQUAL(one->call({"SET", "b", "v"}), "+OK\r\n");
    // Every access counts one: LFU's log factor 0 makes the increment sure.
    BOOST_REQUIRE_EQUAL(one->call({"CONFIG", "SET", "maxmemory", "100000000"}), "+OK\r\n");
    BOOST_REQUIRE_EQUAL(one->call({"CONFIG", "SET", "maxmemory-policy", "allkeys-lfu"}), "+OK\r\n");
    BOOST_REQUIRE_EQUAL(one->call({"CONFIG", "SET", "lfu-log-factor", "0"}), "+OK\r\n");
    const auto leader_of = [&](std::uint64_t g) -> node_id_t {
        for (node_id_t id = 1; id <= 3; ++id) {
            auto* n = c.host(id).group_node(g);
            if (n != nullptr && n->is_leader()) {
                return id;
            }
        }
        return 0;
    };
    const auto lead = leader_of(1);
    BOOST_REQUIRE(lead != 0);
    node_id_t follower = 0;
    for (node_id_t id = 1; id <= 3 && follower == 0; ++id) {
        if (id != lead && c.host(id).group_node(1) != nullptr) {
            follower = id;
        }
    }
    BOOST_REQUIRE(follower != 0);
    const auto freq = [&](node_id_t id, const std::string& key) {
        const auto r = admin(c, id)->call({"OBJECT", "FREQ", key});
        BOOST_REQUIRE_MESSAGE(r.rfind(':', 0) == 0, r);
        return std::stol(r.substr(1));
    };
    const auto tick = [&] {
        for (node_id_t id = 1; id <= 3; ++id) {
            (void)c.gateway(id).run_maintenance();
        }
    };
    tick();
    const auto before = freq(lead, "a");
    // The follower serves these itself and reports them in a batch: one
    // touch per key per batch.
    auto reader = admin(c, follower);
    for (int i = 0; i < 3; ++i) {
        for (int j = 0; j < 5; ++j) {
            BOOST_REQUIRE_EQUAL(reader->call({"GET", "a"}), "$1\r\nv\r\n");
        }
        tick();
    }
    BOOST_TEST(freq(lead, "a") >= before + 3);
    // Asked on the follower, the answer is the leader's.
    BOOST_TEST(freq(follower, "a") == freq(lead, "a"));

    // NO-TOUCH: reads on the leader's gateway leave the counter alone.
    auto quiet = admin(c, lead);
    BOOST_REQUIRE_EQUAL(quiet->call({"CLIENT", "NO-TOUCH", "on"}), "+OK\r\n");
    const auto b_before = freq(lead, "b");
    for (int i = 0; i < 5; ++i) {
        BOOST_REQUIRE_EQUAL(quiet->call({"GET", "b"}), "$1\r\nv\r\n");
    }
    BOOST_TEST(freq(lead, "b") == b_before);
    // TOUCH still touches, as in Redis.
    BOOST_REQUIRE_EQUAL(quiet->call({"TOUCH", "b"}), ":1\r\n");
    BOOST_TEST(freq(lead, "b") == b_before + 1);
    // And off again, a read counts.
    BOOST_REQUIRE_EQUAL(quiet->call({"CLIENT", "NO-TOUCH", "off"}), "+OK\r\n");
    BOOST_REQUIRE_EQUAL(quiet->call({"GET", "b"}), "$1\r\nv\r\n");
    BOOST_TEST(freq(lead, "b") == b_before + 2);
}

/// Databases (task 44): `SELECT` of a database other than 0 founds its
/// key space on first use, once the cluster is at the databases' level;
/// each database holds its own keys, on every gateway, and a command in
/// one reaches the key's leader in that database.
BOOST_AUTO_TEST_CASE(select_serves_each_database_apart, *boost::unit_test::timeout(240)) {
    if constexpr (kythira::k_redis_format_level < kythira::k_redis_database_level) {
        return;
    }
    data_cluster c;
    BOOST_REQUIRE(c.await([&] { return !c.voters_of(1).empty() && !c.voters_of(2).empty(); }, 20s));
    auto one = admin(c, 1);
    BOOST_TEST(one->call({"SELECT", "0"}) == "+OK\r\n");
    BOOST_TEST(one->call({"SELECT", "16"}) == "-ERR DB index is out of range\r\n");
    BOOST_TEST(one->call({"SELECT", "-1"}) == "-ERR DB index is out of range\r\n");
    BOOST_TEST(one->call({"SELECT", "one"}) == "-ERR value is not an integer or out of range\r\n");
    // Below the level, database 0 only.
    BOOST_REQUIRE_EQUAL(admin(c, 2)->call({"KYTHIRA.FORMAT", "UPGRADE", "4"}), "+OK\r\n");
    BOOST_TEST(
        one->call({"SELECT", "1"}).rfind("-ERR databases other than 0 need format level", 0) == 0);
    BOOST_TEST(one->call({"CONFIG", "GET", "databases"}) ==
               "*2\r\n" + bulk("databases") + bulk("1"));
    BOOST_REQUIRE_EQUAL(admin(c, 2)->call({"KYTHIRA.FORMAT", "UPGRADE",
                                           std::to_string(kythira::k_redis_database_level)}),
                        "+OK\r\n");
    BOOST_TEST(one->call({"CONFIG", "GET", "databases"}) ==
               "*2\r\n" + bulk("databases") + bulk("16"));
    BOOST_REQUIRE_EQUAL(one->call({"SET", "k", "zero"}), "+OK\r\n");
    BOOST_REQUIRE_EQUAL(one->call({"SELECT", "1"}), "+OK\r\n");
    BOOST_TEST(one->call({"GET", "k"}) == "$-1\r\n");
    BOOST_TEST(one->call({"DBSIZE"}) == ":0\r\n");
    BOOST_REQUIRE_EQUAL(one->call({"SET", "k", "one"}), "+OK\r\n");
    BOOST_TEST(one->call({"GET", "k"}) == "$3\r\none\r\n");
    BOOST_TEST(one->call({"CLIENT", "INFO"}).find(" db=1 ") != std::string::npos);
    // Every gateway of the groups' nodes (node 4 joined and routes no
    // key until a group adds it): each database apart, whichever node
    // leads its group.
    for (node_id_t id = 1; id <= 3; ++id) {
        auto g = admin(c, id);
        const auto zero = g->call({"GET", "k"});
        BOOST_TEST(zero == "$4\r\nzero\r\n", id << ": " << zero);
        BOOST_REQUIRE_EQUAL(g->call({"SELECT", "1"}), "+OK\r\n");
        BOOST_TEST(g->call({"GET", "k"}) == "$3\r\none\r\n", id);
        const auto key = "n" + std::to_string(id);
        BOOST_TEST(g->call({"SET", key, "v"}) == "+OK\r\n", id);
        BOOST_REQUIRE_EQUAL(g->call({"SELECT", "2"}), "+OK\r\n");
        BOOST_TEST(g->call({"GET", key}) == "$-1\r\n", id);
        BOOST_TEST(g->call({"SET", key, "two"}) == "+OK\r\n", id);
    }
    BOOST_TEST(one->call({"DBSIZE"}) == ":4\r\n");
    BOOST_TEST(one->call({"KEYS", "n*"}).find("n3") != std::string::npos);
    BOOST_TEST(one->call({"SELECT", "2"}) == "+OK\r\n");
    BOOST_TEST(one->call({"DBSIZE"}) == ":3\r\n");
    BOOST_TEST(one->call({"GET", "n3"}) == "$3\r\ntwo\r\n");
    // RESET goes back to database 0.
    BOOST_TEST(one->call({"RESET"}) == "+RESET\r\n");
    BOOST_REQUIRE_EQUAL(one->call({"AUTH", "ops", "ops-secret"}), "+OK\r\n");
    BOOST_TEST(one->call({"DBSIZE"}) == ":1\r\n");
    BOOST_TEST(one->call({"GET", "n1"}) == "$-1\r\n");
}

// SWAPDB (task 44) swaps two databases' key spaces in one catalog write:
// every gateway serves each database's keys under the other's number from
// its next catalog refresh, database 0 included.
BOOST_AUTO_TEST_CASE(swapdb_swaps_databases_on_every_gateway, *boost::unit_test::timeout(240)) {
    if constexpr (kythira::k_redis_format_level < kythira::k_redis_database_level) {
        return;
    }
    data_cluster c;
    BOOST_REQUIRE(c.await([&] { return !c.voters_of(1).empty() && !c.voters_of(2).empty(); }, 20s));
    auto one = admin(c, 1);
    BOOST_REQUIRE_EQUAL(
        one->call({"KYTHIRA.FORMAT", "UPGRADE", std::to_string(kythira::k_redis_database_level)}),
        "+OK\r\n");
    BOOST_TEST(one->call({"SWAPDB", "x", "1"}) == "-ERR invalid first DB index\r\n");
    BOOST_TEST(one->call({"SWAPDB", "1", "x"}) == "-ERR invalid second DB index\r\n");
    BOOST_TEST(one->call({"SWAPDB", "1", "16"}) == "-ERR DB index is out of range\r\n");
    BOOST_TEST(one->call({"SWAPDB", "3", "3"}) == "+OK\r\n");
    BOOST_REQUIRE_EQUAL(one->call({"SET", "k", "zero"}), "+OK\r\n");
    BOOST_REQUIRE_EQUAL(one->call({"SELECT", "1"}), "+OK\r\n");
    BOOST_REQUIRE_EQUAL(one->call({"SET", "k", "one"}), "+OK\r\n");
    BOOST_REQUIRE_EQUAL(one->call({"SET", "only1", "x"}), "+OK\r\n");
    // A database never used swaps too: database 2 is empty.
    BOOST_TEST(one->call({"SWAPDB", "1", "2"}) == "+OK\r\n");
    BOOST_TEST(one->call({"GET", "k"}) == "$-1\r\n");
    BOOST_REQUIRE_EQUAL(one->call({"SELECT", "2"}), "+OK\r\n");
    BOOST_TEST(one->call({"GET", "k"}) == "$3\r\none\r\n");
    // Database 0 with database 2 (which holds database 1's old keys).
    BOOST_TEST(one->call({"SWAPDB", "0", "2"}) == "+OK\r\n");
    BOOST_TEST(one->call({"GET", "k"}) == "$4\r\nzero\r\n");
    BOOST_TEST(one->call({"DBSIZE"}) == ":1\r\n");
    for (node_id_t id = 1; id <= 3; ++id) {
        auto g = admin(c, id);
        BOOST_TEST(c.await(
                       [&] {
                           (void)c.gateway(id).run_maintenance();
                           return g->call({"GET", "only1"}) == "$1\r\nx\r\n";
                       },
                       10s),
                   id);
        BOOST_TEST(g->call({"GET", "k"}) == "$3\r\none\r\n", id);
        BOOST_REQUIRE_EQUAL(g->call({"SELECT", "2"}), "+OK\r\n");
        BOOST_TEST(g->call({"GET", "k"}) == "$4\r\nzero\r\n", id);
        BOOST_REQUIRE_EQUAL(g->call({"SELECT", "1"}), "+OK\r\n");
        BOOST_TEST(g->call({"DBSIZE"}) == ":0\r\n", id);
        BOOST_TEST(g->call({"CLIENT", "INFO"}).find(" db=1 ") != std::string::npos, id);
    }
    // INFO keyspace names each database by its new number.
    BOOST_TEST(one->call({"INFO", "keyspace"}).find("db0:keys=2") != std::string::npos);
}

/// Databases (task 44, second part): the leader's expiry sweep runs in
/// each database's key space, keyspace notifications name the database,
/// INFO keyspace counts each database, and FLUSHALL empties them all while
/// FLUSHDB empties one.
BOOST_AUTO_TEST_CASE(each_database_sweeps_notifies_and_flushes, *boost::unit_test::timeout(240)) {
    if constexpr (kythira::k_redis_format_level < kythira::k_redis_database_level) {
        return;
    }
    data_cluster c(0, false, true);
    BOOST_REQUIRE(c.await([&] { return !c.voters_of(1).empty() && !c.voters_of(2).empty(); }, 20s));
    BOOST_REQUIRE_EQUAL(admin(c, 2)->call({"KYTHIRA.FORMAT", "UPGRADE", "4"}), "+OK\r\n");
    BOOST_REQUIRE_EQUAL(admin(c, 2)->call({"KYTHIRA.FORMAT", "UPGRADE",
                                           std::to_string(kythira::k_redis_database_level)}),
                        "+OK\r\n");
    auto one = admin(c, 1);
    BOOST_REQUIRE_EQUAL(one->call({"SET", "z", "0"}), "+OK\r\n");
    BOOST_REQUIRE_EQUAL(one->call({"SELECT", "1"}), "+OK\r\n");
    BOOST_REQUIRE_EQUAL(one->call({"SET", "a", "1"}), "+OK\r\n");
    BOOST_REQUIRE_EQUAL(one->call({"SET", "b", "1", "PX", "200"}), "+OK\r\n");
    BOOST_REQUIRE_EQUAL(one->call({"SELECT", "2"}), "+OK\r\n");
    BOOST_REQUIRE_EQUAL(one->call({"SET", "c", "2"}), "+OK\r\n");
    const auto info = one->call({"INFO", "keyspace"});
    BOOST_TEST(info.find("db0:keys=1,expires=0") != std::string::npos, info);
    BOOST_TEST(info.find("db1:keys=2,expires=1") != std::string::npos, info);
    BOOST_TEST(info.find("db2:keys=1,expires=0") != std::string::npos, info);
    BOOST_TEST(info.find("db3:") == std::string::npos, info);

    // The sweep: DBSIZE counts a key past its deadline until it is swept.
    BOOST_REQUIRE_EQUAL(one->call({"SELECT", "1"}), "+OK\r\n");
    std::this_thread::sleep_for(300ms);
    BOOST_REQUIRE(c.await(
        [&] {
            for (node_id_t id = 1; id <= 3; ++id) {
                (void)c.gateway(id).run_maintenance();
            }
            return one->call({"DBSIZE"}) == ":1\r\n";
        },
        20s));

    // Notifications name the database the write was in.
    BOOST_REQUIRE_EQUAL(one->call({"CONFIG", "SET", "notify-keyspace-events", "KA"}), "+OK\r\n");
    std::vector<std::unique_ptr<resp_client>> subs;
    for (node_id_t id = 1; id <= 3; ++id) {
        subs.push_back(admin(c, id));
        const auto r = subs.back()->call({"PSUBSCRIBE", "__keyspace@*"});
        BOOST_REQUIRE_MESSAGE(r.find("psubscribe") != std::string::npos, r);
    }
    BOOST_REQUIRE_EQUAL(one->call({"SET", "d", "1"}), "+OK\r\n");
    // The leader's gateway publishes before the write answers, so on it
    // the message comes before the pong of a PING sent afterwards.
    bool heard = false;
    for (auto& sub : subs) {
        for (auto reply = sub->call({"PING"}); reply.find("pong") == std::string::npos;
             reply = sub->read()) {
            heard = heard || reply.find("__keyspace@1__:d") != std::string::npos;
            BOOST_TEST(reply.find("__keyspace@0__") == std::string::npos, reply);
        }
    }
    BOOST_TEST(heard);

    // FLUSHDB empties this database alone; FLUSHALL every one.
    BOOST_REQUIRE_EQUAL(one->call({"SELECT", "2"}), "+OK\r\n");
    BOOST_TEST(one->call({"FLUSHDB"}) == "+OK\r\n");
    BOOST_TEST(one->call({"DBSIZE"}) == ":0\r\n");
    BOOST_REQUIRE_EQUAL(one->call({"SELECT", "1"}), "+OK\r\n");
    BOOST_TEST(one->call({"DBSIZE"}) == ":2\r\n");
    BOOST_REQUIRE_EQUAL(one->call({"SELECT", "0"}), "+OK\r\n");
    BOOST_TEST(one->call({"FLUSHALL"}) == "+OK\r\n");
    BOOST_TEST(one->call({"DBSIZE"}) == ":0\r\n");
    BOOST_REQUIRE_EQUAL(one->call({"SELECT", "1"}), "+OK\r\n");
    BOOST_TEST(one->call({"DBSIZE"}) == ":0\r\n");
}

BOOST_AUTO_TEST_SUITE_END()
