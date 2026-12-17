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
#include <cstdlib>
#include <future>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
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
    return "user ops " + kythira::redis_acl::hash_secret("ops-secret", k_kdf_iters) + " admin *\n" +
           "user farm " + kythira::redis_acl::hash_secret("farm-secret", k_kdf_iters) +
           " read_write *\n" + "user kythira-internal " +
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
    data_cluster() {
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
            // Migration secrets (task 11e): every node shares the passphrase.
            cfg._migration_kms = kythira::kms_provider::key_provider(
                kythira::kms_provider::local_kms_provider("migration-test-passphrase"));
            cfg._migration_kms_key_id = "migration-test";
            cfg._evacuate = [this, id](const std::vector<std::string>& args, bool internal) {
                return _controllers.at(id - 1)->handle(args, internal);
            };
            cfg._catalog = _catalogs[id - 1];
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
            _drivers.emplace_back([this, h = _hosts[i].get(), c = _catalogs[i].get()] {
                while (_running.load()) {
                    h->tick();
                    c->tick();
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
        ~unset() { ::unsetenv("KYTHIRA_MIGRATE_CATALOG_OPS"); }
    } guard;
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

BOOST_AUTO_TEST_SUITE_END()
