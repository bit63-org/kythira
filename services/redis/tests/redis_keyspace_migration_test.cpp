// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

/// The keyspace migration on a running cluster (.kiro/specs/
/// redis-general-data-types/ task 33, Requirement 34.4): every node runs
/// the ordered and the slot keyspace's hosts, `KYTHIRA.KEYSPACE MIGRATE`
/// founds the target's groups and switches commands to it, each key moves
/// in one transaction (by a command touching it, or by the copier), the
/// cut-over retires the source's groups, and the same procedure runs back.

#define BOOST_TEST_MODULE redis_keyspace_migration_test
#include <boost/test/unit_test.hpp>

#include "multi_raft_test_fabric.hpp"

#include <raft/console_logger.hpp>
#include <raft/future_default.hpp>
#include <raft/metrics.hpp>
#include <raft/multi_raft_impl.hpp>
#include <raft/persistence.hpp>
#include <raft/txn_state_machine.hpp>

#include <kythira/redis/redis_catalog_group.hpp>
#include <kythira/redis/redis_gateway_impl.hpp>
#include <kythira/redis/redis_kv_state_machine.hpp>
#include "support/redis_raft_bundles.hpp"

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
#include <map>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <thread>
#include <tuple>
#include <vector>

#if !defined(KYTHIRA_FUTURE_BACKEND_STDEXEC) && !defined(KYTHIRA_FUTURE_BACKEND_BOOST)
namespace {
struct folly_init_fixture {
    folly_init_fixture() {
        int argc = 1;
        char* argv_data[] = {const_cast<char*>("redis_keyspace_migration_test"), nullptr};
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

using kv_type = kythira::redis_kv_state_machine<std::uint64_t>;
using txn_sm_type =
    kythira::transactional_state_machine<kv_type, key_type, kythira::redis_kv_partitioner>;

using host_types = kythira::test_bundles::fabric_redis_txn;
static_assert(std::is_same_v<host_types::state_machine_type, txn_sm_type>);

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
using ks = kythira::redis_keyspace;

auto user_line(const std::string& name, const std::string& rest) -> std::string {
    return "user " + name + " " + kythira::redis_acl::hash_secret(name + "-secret", k_kdf_iters) +
           " " + rest + "\n";
}

auto acl_text() -> std::string {
    return user_line("ops", "admin * allchannels") + user_line("farm", "read_write * allchannels") +
           "user kythira-internal " +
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

auto has(const std::string& text, const std::string& part) -> bool {
    return text.find(part) != std::string::npos;
}

/// Three data nodes, each with an ordered host (groups 1 and 2, cut at
/// "m") and an empty slot host on a fabric of its own, a catalog replica,
/// and a co-located gateway with transactions on that started in the
/// ordered keyspace.
class cluster {
public:
    /// With `front_end`, a fourth node (id 4) is a front end without data:
    /// two empty hosts and a gateway reaching the data nodes over
    /// KYTHIRA.DATA and KYTHIRA.TXN.
    explicit cluster(bool front_end = false) {
        for (node_id_t id = 1; id <= k_nodes; ++id) {
            _acls.push_back(std::make_unique<kythira::redis_acl>());
            _acls.back()->reload(acl_text());
            _ordered.push_back(std::make_unique<host_type>(make_config(id, ks::ordered)));
            _slot.push_back(std::make_unique<host_type>(make_config(id, ks::slot)));
            for (const auto& d : founding_groups()) {
                _ordered.back()->create_group(d);
            }
        }
        for (node_id_t id = 1; id <= k_nodes; ++id) {
            _ordered[id - 1]->start();
            _slot[id - 1]->start();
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
            cfg._command_timeout = 3000ms;
            cfg._allow_plaintext_forwarding = true;
            cfg._immutable_values = false;
            cfg._transactions = true;
            cfg._keyspace = ks::ordered;
            cfg._catalog = _catalogs[id - 1];
            // Databases 1-15 (task 44): each key space's hosts on a fabric
            // of their own.
            cfg._database_host = [this, id](std::uint32_t space) -> void* {
                return database_host(id, space);
            };
            cfg._catalog_peers = [this, id] {
                std::vector<std::string> out;
                for (node_id_t other = 1; other <= k_nodes; ++other) {
                    if (other != id) {
                        out.push_back("127.0.0.1:" + std::to_string(port(other)));
                    }
                }
                return out;
            };
            _gateways.push_back(std::make_unique<gateway_type>(
                *_ordered[id - 1], *_acls[id - 1], _logger, _metrics, cfg,
                [this](const node_id_t& to) -> std::optional<std::string> {
                    if (to < 1 || to > _gateways.size() || !_gateways[to - 1]) {
                        return std::nullopt;
                    }
                    return "127.0.0.1:" + std::to_string(_gateways[to - 1]->port());
                }));
            _gateways.back()->attach_keyspace(*_slot[id - 1], ks::slot);
        }
        for (auto& g : _gateways) {
            g->start();
        }
        _running = true;
        for (std::size_t i = 0; i < k_nodes; ++i) {
            _drivers.emplace_back(
                [this, i, o = _ordered[i].get(), s = _slot[i].get(), c = _catalogs[i].get()] {
                    while (_running.load()) {
                        o->tick();
                        s->tick();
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
        BOOST_REQUIRE(
            await([&] { return leader_of(ks::ordered, 1) && leader_of(ks::ordered, 2); }, 20s));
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
        if (front_end) {
            add_front_end();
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
        for (auto& [key, dh] : _database_hosts) {
            dh->stop();
        }
        for (std::size_t i = 0; i < _ordered.size(); ++i) {
            _ordered[i]->stop();
            _slot[i]->stop();
        }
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
            h = std::make_unique<host_type>(make_config(id, ks::ordered, *f));
            h->start();
        }
        return h.get();
    }

    /// Node 4: a front end without data, in the ordered keyspace.
    void add_front_end() {
        constexpr node_id_t id = k_nodes + 1;
        _acls.push_back(std::make_unique<kythira::redis_acl>());
        _acls.back()->reload(acl_text());
        _ordered.push_back(std::make_unique<host_type>(make_config(id, ks::ordered)));
        _slot.push_back(std::make_unique<host_type>(make_config(id, ks::slot)));
        _ordered.back()->start();
        _slot.back()->start();
        kythira::redis_gateway_config cfg;
        cfg._listen = "127.0.0.1:0";
        cfg._internal_secret = "internal-secret";
        cfg._io_threads = 1;
        cfg._worker_threads = 4;
        cfg._command_timeout = 3000ms;
        cfg._allow_plaintext_forwarding = true;
        cfg._insecure_plaintext = true;
        cfg._immutable_values = false;
        cfg._transactions = true;
        cfg._keyspace = ks::ordered;
        cfg._layer_roles = {kythira::layers::role::gateway, kythira::layers::role::front_end};
        for (node_id_t n = 1; n <= k_nodes; ++n) {
            cfg._data_nodes.push_back("127.0.0.1:" + std::to_string(port(n)));
        }
        _gateways.push_back(std::make_unique<gateway_type>(
            *_ordered.back(), *_acls.back(), _logger, _metrics, cfg,
            [this](const node_id_t& to) -> std::optional<std::string> {
                if (to < 1 || to > k_nodes) {
                    return std::nullopt;
                }
                return "127.0.0.1:" + std::to_string(_gateways[to - 1]->port());
            }));
        _gateways.back()->attach_keyspace(*_slot.back(), ks::slot);
        _gateways.back()->start();
        _drivers.emplace_back([this, o = _ordered.back().get(), s = _slot.back().get()] {
            while (_running.load()) {
                o->tick();
                s->tick();
                std::this_thread::sleep_for(5ms);
            }
        });
    }

    cluster(const cluster&) = delete;
    auto operator=(const cluster&) -> cluster& = delete;

    [[nodiscard]] auto port(node_id_t id) -> std::uint16_t { return _gateways.at(id - 1)->port(); }
    [[nodiscard]] auto host(ks k, node_id_t id) -> host_type& {
        return k == ks::ordered ? *_ordered.at(id - 1) : *_slot.at(id - 1);
    }
    [[nodiscard]] auto gateway(node_id_t id) -> gateway_type& { return *_gateways.at(id - 1); }

    [[nodiscard]] auto leader_of(ks k, group_id_type g) -> node_id_t {
        for (node_id_t id = 1; id <= k_nodes; ++id) {
            auto* n = host(k, id).group_node(g);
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

    /// Each gateway's maintenance pass: the copier, then the cut-over check.
    void maintain() {
        for (auto& g : _gateways) {
            (void)g->run_maintenance();
        }
    }

    /// Runs the copiers until `STATUS` on node 1 reports `active:<k>` with
    /// no migration left.
    auto finish(ks k) -> bool {
        auto ops = client(1, "ops");
        const std::string want =
            std::string("active:") + std::string(kythira::redis_keyspace_name(k));
        return await(
            [&] {
                maintain();
                const auto st = ops->call({"KYTHIRA.KEYSPACE", "STATUS"});
                return has(st, want) && has(st, "state:idle");
            },
            60s);
    }

    /// Keys the given host's local replicas hold, over every group.
    auto keys_in(ks k, node_id_t id) -> std::size_t {
        std::size_t n = 0;
        for (const auto g : host(k, id).group_ids()) {
            n +=
                host(k, id)
                    .with_group_state_machine(
                        g, [](auto& sm, const auto&) { return sm.inner().approximate_key_count(); })
                    .value_or(0);
        }
        return n;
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

    auto make_config(node_id_t id, ks k) -> config_type {
        return make_config(id, k, k == ks::ordered ? _ordered_fabric : _slot_fabric);
    }
    auto make_config(node_id_t id, ks k, message_fabric& fabric) -> config_type {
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
        cfg.resolver_interval = 200ms;
        cfg.partitioner =
            kythira::make_partitioner<key_type>(kythira::redis_kv_partitioner{._keyspace = k});
        if (k != ks::ordered) {
            cfg.routing_key = [k](const key_type& key) {
                return kythira::redis_routing_key(k, key);
            };
            cfg.state_machine_factory = [k](const group_id_type&) {
                return txn_sm_type(kv_type(k), kythira::redis_kv_partitioner{._keyspace = k});
            };
        }
        cfg.logger_factory = [](const group_id_type&) {
            return kythira::console_logger{kythira::log_level::warning};
        };
        return cfg;
    }

    message_fabric _ordered_fabric{8};
    message_fabric _slot_fabric{8};
    message_fabric _catalog_fabric{4};
    std::mutex _database_mu;
    std::map<std::uint32_t, std::unique_ptr<message_fabric>> _database_fabrics;
    std::map<std::pair<node_id_t, std::uint32_t>, std::unique_ptr<host_type>> _database_hosts;
    std::vector<std::shared_ptr<catalog_type>> _catalogs;
    std::vector<std::unique_ptr<kythira::redis_acl>> _acls;
    kythira::console_logger _logger{kythira::log_level::warning};
    kythira::noop_metrics _metrics;
    std::vector<std::unique_ptr<host_type>> _ordered;
    std::vector<std::unique_ptr<host_type>> _slot;
    std::vector<std::unique_ptr<gateway_type>> _gateways;
    std::vector<std::thread> _drivers;
    std::atomic<bool> _running{false};
};

/// What each test writes, and checks after every step.
void write_data(resp_client& c, int n) {
    for (int i = 0; i < n; ++i) {
        BOOST_REQUIRE_EQUAL(c.call({"SET", "k" + std::to_string(i), "v" + std::to_string(i)}),
                            "+OK\r\n");
    }
    BOOST_REQUIRE_EQUAL(c.call({"HSET", "h", "f1", "a", "f2", "b"}), ":2\r\n");
    BOOST_REQUIRE_EQUAL(c.call({"RPUSH", "l", "x", "y", "z"}), ":3\r\n");
    BOOST_REQUIRE_EQUAL(c.call({"SET", "ttl", "t", "EX", "1000"}), "+OK\r\n");
}

void check_data(resp_client& c, int n) {
    for (int i = 0; i < n; ++i) {
        const auto v = "v" + std::to_string(i);
        BOOST_CHECK_EQUAL(c.call({"GET", "k" + std::to_string(i)}),
                          "$" + std::to_string(v.size()) + "\r\n" + v + "\r\n");
    }
    BOOST_CHECK_EQUAL(c.call({"HGET", "h", "f2"}), "$1\r\nb\r\n");
    BOOST_CHECK_EQUAL(c.call({"LRANGE", "l", "0", "-1"}),
                      "*3\r\n$1\r\nx\r\n$1\r\ny\r\n$1\r\nz\r\n");
    const auto ttl = c.call({"TTL", "ttl"});
    BOOST_CHECK(ttl.starts_with(":9") || ttl.starts_with(":1000"));
}

/// The bulk strings of a flat RESP array reply, from `at`; `at` ends past
/// the array.
auto bulk_array(const std::string& r, std::size_t& at) -> std::vector<std::string> {
    std::vector<std::string> out;
    BOOST_REQUIRE(r.size() > at && r[at] == '*');
    auto eol = r.find("\r\n", at);
    const auto n = std::stoul(r.substr(at + 1, eol - at - 1));
    at = eol + 2;
    for (std::size_t i = 0; i < n; ++i) {
        BOOST_REQUIRE(r[at] == '$');
        eol = r.find("\r\n", at);
        const auto len = std::stoul(r.substr(at + 1, eol - at - 1));
        out.push_back(r.substr(eol + 2, len));
        at = eol + 2 + len + 2;
    }
    return out;
}

/// One SCAN call: the next cursor, and the keys it returned.
auto scan_once(resp_client& c, const std::string& cursor)
    -> std::pair<std::string, std::vector<std::string>> {
    const auto r = c.call({"SCAN", cursor, "COUNT", "3"});
    BOOST_REQUIRE(r.starts_with("*2\r\n"));
    std::size_t at = 4;
    auto eol = r.find("\r\n", at);
    const auto len = std::stoul(r.substr(at + 1, eol - at - 1));
    auto next = r.substr(eol + 2, len);
    at = eol + 2 + len + 2;
    return {std::move(next), bulk_array(r, at)};
}

/// The keys `write_data` wrote, plus `extra`.
auto data_keys(int n, std::initializer_list<std::string> extra = {}) -> std::set<std::string> {
    std::set<std::string> out{"h", "l", "ttl"};
    for (int i = 0; i < n; ++i) {
        out.insert("k" + std::to_string(i));
    }
    out.insert(extra.begin(), extra.end());
    return out;
}

/// A whole SCAN walk, from `cursor`, adding what it returns to `seen`.
void scan_rest(resp_client& c, std::string cursor, std::set<std::string>& seen) {
    for (int calls = 0; calls < 1000; ++calls) {
        auto [next, keys] = scan_once(c, cursor);
        seen.insert(keys.begin(), keys.end());
        if (next == "0") {
            return;
        }
        cursor = std::move(next);
    }
    BOOST_FAIL("SCAN did not finish");
}

}  // namespace

BOOST_AUTO_TEST_CASE(a_cluster_migrates_to_the_slot_keyspace_and_back,
                     *boost::unit_test::timeout(300)) {
    cluster c;
    auto farm = c.client(1);
    auto ops = c.client(2, "ops");
    constexpr int n = 40;
    write_data(*farm, n);

    BOOST_CHECK(has(ops->call({"KYTHIRA.KEYSPACE", "STATUS"}), "active:ordered"));
    BOOST_CHECK(has(ops->call({"KYTHIRA.KEYSPACE", "MIGRATE", "TO", "ordered"}), "already serves"));
    BOOST_CHECK(has(farm->call({"KYTHIRA.KEYSPACE", "STATUS"}), "NOPERM"));
    BOOST_REQUIRE_EQUAL(ops->call({"KYTHIRA.KEYSPACE", "MIGRATE", "TO", "slot", "GROUPS", "2"}),
                        "+OK\r\n");
    const auto st = ops->call({"KYTHIRA.KEYSPACE", "STATUS"});
    BOOST_CHECK(has(st, "state:copying"));
    BOOST_CHECK(has(st, "serving:slot"));
    for (node_id_t id = 1; id <= k_nodes; ++id) {
        BOOST_CHECK(c.gateway(id).serving_keyspace() == ks::slot);
        BOOST_CHECK_EQUAL(c.host(ks::slot, id).group_count(), 2u);
    }

    // Before any copier ran: a read moves its key, a write lands in the
    // target, and every key still reads as written.
    BOOST_CHECK_EQUAL(farm->call({"GET", "k1"}), "$2\r\nv1\r\n");
    BOOST_CHECK_EQUAL(farm->call({"SET", "new", "n"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(farm->call({"INCR", "counter"}), ":1\r\n");
    BOOST_CHECK(has(ops->call({"FLUSHALL"}), "TRYAGAIN"));
    check_data(*farm, n);
    BOOST_CHECK_GE(c.keys_in(ks::slot, 1), 4u);

    BOOST_REQUIRE(c.finish(ks::slot));
    check_data(*farm, n);
    BOOST_CHECK_EQUAL(farm->call({"GET", "new"}), "$1\r\nn\r\n");
    BOOST_CHECK_EQUAL(farm->call({"INCR", "counter"}), ":2\r\n");
    for (node_id_t id = 1; id <= k_nodes; ++id) {
        BOOST_CHECK(c.await([&] { return c.host(ks::ordered, id).group_count() == 0; }, 10s));
        BOOST_CHECK(c.gateway(id).serving_keyspace() == ks::slot);
        BOOST_CHECK(!c.gateway(id).moving_from());
    }
    BOOST_CHECK_EQUAL(c.keys_in(ks::slot, 2), static_cast<std::size_t>(n + 5));

    // And back.
    BOOST_REQUIRE_EQUAL(ops->call({"KYTHIRA.KEYSPACE", "MIGRATE", "TO", "ordered"}), "+OK\r\n");
    BOOST_REQUIRE(c.finish(ks::ordered));
    check_data(*farm, n);
    BOOST_CHECK_EQUAL(farm->call({"INCR", "counter"}), ":3\r\n");
    for (node_id_t id = 1; id <= k_nodes; ++id) {
        BOOST_CHECK(c.await([&] { return c.host(ks::slot, id).group_count() == 0; }, 10s));
        BOOST_CHECK(c.gateway(id).serving_keyspace() == ks::ordered);
    }
    BOOST_CHECK_EQUAL(c.keys_in(ks::ordered, 3), static_cast<std::size_t>(n + 5));
}

// ABORT pauses the copier; both keyspaces keep serving, and a later
// MIGRATE to the same target finishes the job.
BOOST_AUTO_TEST_CASE(an_aborted_migration_keeps_serving_and_resumes,
                     *boost::unit_test::timeout(300)) {
    cluster c;
    auto farm = c.client(3);
    auto ops = c.client(1, "ops");
    constexpr int n = 20;
    write_data(*farm, n);
    // A front end without data calls the data layer naming no keyspace;
    // the data nodes answer it until keys start to move.
    resp_client internal(c.port(2));
    BOOST_REQUIRE_EQUAL(internal.call({"AUTH", "kythira-internal", "internal-secret"}), "+OK\r\n");
    BOOST_CHECK(internal.call({"KYTHIRA.DATA", "ROUTE", "k1"}).starts_with("$"));
    BOOST_CHECK(has(ops->call({"KYTHIRA.KEYSPACE", "ABORT"}), "no keyspace migration"));
    BOOST_REQUIRE_EQUAL(ops->call({"KYTHIRA.KEYSPACE", "MIGRATE", "TO", "slot"}), "+OK\r\n");
    BOOST_REQUIRE_EQUAL(ops->call({"KYTHIRA.KEYSPACE", "ABORT"}), "+OK\r\n");
    BOOST_CHECK(has(ops->call({"KYTHIRA.KEYSPACE", "STATUS"}), "state:paused"));
    for (const std::vector<std::string>& call :
         {std::vector<std::string>{"KYTHIRA.DATA", "ROUTE", "k1"},
          {"KYTHIRA.DATA", "READ", "LEADER", "k1"},
          {"KYTHIRA.TXN", "READ", "k1"}}) {
        BOOST_CHECK(has(internal.call(call), "TRYAGAIN a keyspace migration is running"));
    }
    BOOST_CHECK(has(ops->call({"KYTHIRA.KEYSPACE", "MIGRATE", "TO", "ordered"}),
                    "migration to the slot keyspace is running"));
    // Paused: a few keys move by use, the rest stay in the source.
    BOOST_CHECK_EQUAL(farm->call({"GET", "k3"}), "$2\r\nv3\r\n");
    BOOST_CHECK_EQUAL(farm->call({"SET", "k4", "w"}), "+OK\r\n");
    c.maintain();
    c.maintain();
    BOOST_CHECK_GT(c.keys_in(ks::ordered, 1), 10u);
    BOOST_CHECK_EQUAL(farm->call({"GET", "k4"}), "$1\r\nw\r\n");
    BOOST_CHECK_EQUAL(farm->call({"GET", "k5"}), "$2\r\nv5\r\n");

    // With keys in both keyspaces, the whole-keyspace commands read both:
    // each key once from KEYS, every key from a SCAN walk, all in DBSIZE.
    const auto want = data_keys(n);
    BOOST_CHECK_GT(c.keys_in(ks::slot, 1), 0u);
    BOOST_CHECK_EQUAL(farm->call({"DBSIZE"}), ":" + std::to_string(want.size()) + "\r\n");
    std::size_t at = 0;
    const auto listed = bulk_array(ops->call({"KEYS", "*"}), at);
    BOOST_CHECK_EQUAL(listed.size(), want.size());
    BOOST_CHECK(std::set<std::string>(listed.begin(), listed.end()) == want);
    std::set<std::string> seen;
    scan_rest(*farm, "0", seen);
    BOOST_CHECK(seen == want);
    BOOST_CHECK(farm->call({"RANDOMKEY"}).starts_with("$"));

    // A walk started mid-copy and finished after the cut-over still sees
    // every key, though the keyspace it began in is gone.
    auto [cursor, first] = scan_once(*farm, "0");
    std::set<std::string> across(first.begin(), first.end());
    BOOST_REQUIRE_NE(cursor, "0");

    BOOST_REQUIRE_EQUAL(ops->call({"KYTHIRA.KEYSPACE", "MIGRATE", "TO", "slot"}), "+OK\r\n");
    BOOST_REQUIRE(c.finish(ks::slot));
    scan_rest(*farm, cursor, across);
    BOOST_CHECK(across == want);
    BOOST_CHECK(has(internal.call({"KYTHIRA.DATA", "ROUTE", "k1"}),
                    "restart front ends with KYTHIRA_REDIS_KEYSPACE=slot"));
    BOOST_CHECK_EQUAL(farm->call({"DBSIZE"}), ":" + std::to_string(want.size()) + "\r\n");
    BOOST_CHECK_EQUAL(farm->call({"GET", "k4"}), "$1\r\nw\r\n");
    BOOST_CHECK_EQUAL(farm->call({"GET", "k5"}), "$2\r\nv5\r\n");
    BOOST_CHECK_EQUAL(farm->call({"HGET", "h", "f1"}), "$1\r\na\r\n");
}

// Clients keep incrementing counters on every gateway while the cluster
// migrates there and back: no increment is lost or applied twice, so each
// counter ends at the number of increments that answered.
BOOST_AUTO_TEST_CASE(a_migration_under_load_loses_no_write, *boost::unit_test::timeout(300)) {
    cluster c;
    constexpr int counters = 12;
    std::atomic<bool> stop{false};
    std::vector<std::array<std::atomic<long>, counters>> acked(k_nodes);
    std::vector<std::thread> workers;
    for (node_id_t id = 1; id <= k_nodes; ++id) {
        workers.emplace_back([&, id] {
            auto farm = c.client(id);
            int i = 0;
            while (!stop.load()) {
                const int k = (i++ + static_cast<int>(id)) % counters;
                const auto r = farm->call({"INCR", "n" + std::to_string(k)});
                if (r.starts_with(":")) {
                    ++acked[id - 1][k];
                }
            }
        });
    }
    auto ops = c.client(1, "ops");
    std::this_thread::sleep_for(300ms);
    BOOST_REQUIRE_EQUAL(ops->call({"KYTHIRA.KEYSPACE", "MIGRATE", "TO", "slot"}), "+OK\r\n");
    BOOST_REQUIRE(c.finish(ks::slot));
    std::this_thread::sleep_for(300ms);
    BOOST_REQUIRE_EQUAL(ops->call({"KYTHIRA.KEYSPACE", "MIGRATE", "TO", "ordered"}), "+OK\r\n");
    BOOST_REQUIRE(c.finish(ks::ordered));
    std::this_thread::sleep_for(300ms);
    stop = true;
    for (auto& w : workers) {
        w.join();
    }
    auto farm = c.client(2);
    long total = 0;
    for (int k = 0; k < counters; ++k) {
        long want = 0;
        for (node_id_t id = 1; id <= k_nodes; ++id) {
            want += acked[id - 1][k].load();
        }
        total += want;
        BOOST_CHECK_EQUAL(farm->call({"GET", "n" + std::to_string(k)}),
                          want == 0 ? std::string("$-1\r\n") : bulk(std::to_string(want)));
    }
    BOOST_CHECK_GT(total, 100);
}

// A front end without data runs both keyspaces' hosts too: its commands
// move their keys and run on the target through the data nodes, so its
// clients' increments survive a migration there and back.
BOOST_AUTO_TEST_CASE(a_front_end_without_data_serves_through_a_migration,
                     *boost::unit_test::timeout(300)) {
    cluster c(true);
    constexpr node_id_t fe = k_nodes + 1;
    auto front = c.client(fe);
    constexpr int n = 10;
    write_data(*front, n);
    check_data(*front, n);

    constexpr int counters = 6;
    std::atomic<bool> stop{false};
    std::array<std::atomic<long>, counters> acked{};
    std::thread worker([&] {
        auto farm = c.client(fe);
        int i = 0;
        while (!stop.load()) {
            const int k = i++ % counters;
            if (farm->call({"INCR", "n" + std::to_string(k)}).starts_with(":")) {
                ++acked[k];
            }
        }
    });
    auto ops = c.client(1, "ops");
    BOOST_CHECK(
        has(c.client(fe, "ops")->call({"KYTHIRA.KEYSPACE", "MIGRATE", "TO", "slot"}), "data node"));
    std::this_thread::sleep_for(300ms);
    BOOST_REQUIRE_EQUAL(ops->call({"KYTHIRA.KEYSPACE", "MIGRATE", "TO", "slot"}), "+OK\r\n");
    // Within the catalog's maximum age, its next command finds the switch.
    BOOST_CHECK(c.await(
        [&] {
            std::ignore = front->call({"EXISTS", "probe"});
            return c.gateway(fe).serving_keyspace() == ks::slot;
        },
        10s));
    check_data(*front, n);
    BOOST_REQUIRE(c.finish(ks::slot));
    BOOST_CHECK(c.await([&] { return c.gateway(fe).serving_keyspace() == ks::slot; }, 10s));
    check_data(*front, n);
    std::this_thread::sleep_for(300ms);
    BOOST_REQUIRE_EQUAL(ops->call({"KYTHIRA.KEYSPACE", "MIGRATE", "TO", "ordered"}), "+OK\r\n");
    BOOST_REQUIRE(c.finish(ks::ordered));
    std::this_thread::sleep_for(300ms);
    stop = true;
    worker.join();
    check_data(*front, n);
    long total = 0;
    for (int k = 0; k < counters; ++k) {
        const long want = acked[k].load();
        total += want;
        BOOST_CHECK_EQUAL(front->call({"GET", "n" + std::to_string(k)}),
                          want == 0 ? std::string("$-1\r\n") : bulk(std::to_string(want)));
    }
    BOOST_CHECK_GT(total, 20);
}

// Databases (task 44, second part): with transactions on, MULTI/EXEC
// runs in the connection's database, and a cluster whose other
// databases hold key spaces does not migrate to the slot keyspace, which
// has database 0 only.
BOOST_AUTO_TEST_CASE(transactions_run_in_each_database, *boost::unit_test::timeout(300)) {
    if constexpr (kythira::k_redis_format_level < kythira::k_redis_database_level) {
        return;
    }
    cluster c;
    auto ops = c.client(1, "ops");
    BOOST_REQUIRE_EQUAL(
        ops->call({"KYTHIRA.FORMAT", "UPGRADE", std::to_string(kythira::k_redis_database_level)}),
        "+OK\r\n");
    auto farm = c.client(2);
    BOOST_REQUIRE_EQUAL(farm->call({"SET", "n", "0"}), "+OK\r\n");
    BOOST_REQUIRE_EQUAL(farm->call({"SELECT", "1"}), "+OK\r\n");
    BOOST_REQUIRE_EQUAL(farm->call({"MULTI"}), "+OK\r\n");
    BOOST_REQUIRE_EQUAL(farm->call({"SET", "a", "1"}), "+QUEUED\r\n");
    BOOST_REQUIRE_EQUAL(farm->call({"INCR", "n"}), "+QUEUED\r\n");
    BOOST_REQUIRE_EQUAL(farm->call({"SET", "z", "2"}), "+QUEUED\r\n");
    BOOST_TEST(farm->call({"EXEC"}) == "*3\r\n+OK\r\n:1\r\n+OK\r\n");
    BOOST_TEST(farm->call({"MGET", "a", "n", "z"}) == "*3\r\n$1\r\n1\r\n$1\r\n1\r\n$1\r\n2\r\n");
    // Another gateway sees database 1's keys.
    auto other = c.client(3);
    BOOST_REQUIRE_EQUAL(other->call({"SELECT", "1"}), "+OK\r\n");
    BOOST_TEST(other->call({"GET", "a"}) == "$1\r\n1\r\n");
    // Database 0 kept its own n.
    BOOST_REQUIRE_EQUAL(other->call({"SELECT", "0"}), "+OK\r\n");
    BOOST_TEST(other->call({"GET", "n"}) == "$1\r\n0\r\n");
    BOOST_TEST(other->call({"GET", "a"}) == "$-1\r\n");
    BOOST_TEST(has(ops->call({"KYTHIRA.KEYSPACE", "MIGRATE", "TO", "slot"}),
                   "the slot keyspace has database 0 only"));
}

// MOVE and COPY … DB (task 44) move a key between two databases' key
// spaces in one transaction: the value, its type and its deadline arrive,
// and the source goes only with MOVE.
BOOST_AUTO_TEST_CASE(move_and_copy_cross_databases, *boost::unit_test::timeout(300)) {
    if constexpr (kythira::k_redis_format_level < kythira::k_redis_database_level) {
        return;
    }
    cluster c;
    auto ops = c.client(1, "ops");
    BOOST_REQUIRE_EQUAL(
        ops->call({"KYTHIRA.FORMAT", "UPGRADE", std::to_string(kythira::k_redis_database_level)}),
        "+OK\r\n");
    auto farm = c.client(2);
    BOOST_REQUIRE_EQUAL(farm->call({"SET", "k", "v", "PX", "600000"}), "+OK\r\n");
    BOOST_REQUIRE_EQUAL(farm->call({"HSET", "h", "f", "1"}), ":1\r\n");
    BOOST_TEST(farm->call({"MOVE", "k", "0"}) ==
               "-ERR source and destination objects are the same\r\n");
    BOOST_TEST(farm->call({"MOVE", "k", "16"}) == "-ERR DB index is out of range\r\n");
    BOOST_TEST(farm->call({"MOVE", "k", "x"}) ==
               "-ERR value is not an integer or out of range\r\n");
    BOOST_TEST(farm->call({"MOVE", "absent", "2"}) == ":0\r\n");
    BOOST_TEST(farm->call({"MOVE", "k", "2"}) == ":1\r\n");
    BOOST_TEST(farm->call({"EXISTS", "k"}) == ":0\r\n");
    BOOST_TEST(farm->call({"COPY", "h", "h2", "DB", "2"}) == ":1\r\n");
    BOOST_TEST(farm->call({"HGET", "h", "f"}) == "$1\r\n1\r\n");
    // Database 2 holds both, on another gateway too; k kept its deadline.
    auto other = c.client(3);
    BOOST_REQUIRE_EQUAL(other->call({"SELECT", "2"}), "+OK\r\n");
    BOOST_TEST(other->call({"GET", "k"}) == "$1\r\nv\r\n");
    const auto ttl = other->call({"PTTL", "k"});
    BOOST_TEST((ttl.starts_with(":5") || ttl.starts_with(":6")));
    BOOST_TEST(other->call({"HGET", "h2", "f"}) == "$1\r\n1\r\n");
    // An existing destination: no move, unless COPY says REPLACE.
    BOOST_REQUIRE_EQUAL(farm->call({"SET", "k", "w"}), "+OK\r\n");
    BOOST_TEST(farm->call({"MOVE", "k", "2"}) == ":0\r\n");
    BOOST_TEST(farm->call({"GET", "k"}) == "$1\r\nw\r\n");
    BOOST_TEST(farm->call({"COPY", "k", "k", "DB", "2"}) == ":0\r\n");
    BOOST_TEST(farm->call({"COPY", "k", "k", "DB", "2", "REPLACE"}) == ":1\r\n");
    BOOST_TEST(other->call({"GET", "k"}) == "$1\r\nw\r\n");
    BOOST_TEST(other->call({"PTTL", "k"}) == ":-1\r\n");
    // From database 2 back to database 0.
    BOOST_TEST(other->call({"MOVE", "h2", "0"}) == ":1\r\n");
    BOOST_TEST(farm->call({"HGET", "h2", "f"}) == "$1\r\n1\r\n");
    BOOST_TEST(other->call({"EXISTS", "h2"}) == ":0\r\n");
    // Inside MULTI: SELECT moves the later commands, MOVE and COPY … DB
    // commit with the rest, and the connection stays in the last database
    // selected.
    BOOST_REQUIRE_EQUAL(farm->call({"MULTI"}), "+OK\r\n");
    BOOST_REQUIRE_EQUAL(farm->call({"SET", "m", "zero"}), "+QUEUED\r\n");
    BOOST_REQUIRE_EQUAL(farm->call({"MOVE", "k", "3"}), "+QUEUED\r\n");
    BOOST_REQUIRE_EQUAL(farm->call({"SELECT", "3"}), "+QUEUED\r\n");
    BOOST_REQUIRE_EQUAL(farm->call({"GET", "k"}), "+QUEUED\r\n");
    BOOST_REQUIRE_EQUAL(farm->call({"SET", "m", "three"}), "+QUEUED\r\n");
    BOOST_REQUIRE_EQUAL(farm->call({"COPY", "m", "m3", "DB", "0"}), "+QUEUED\r\n");
    BOOST_REQUIRE_EQUAL(farm->call({"SELECT", "99"}), "+QUEUED\r\n");
    BOOST_TEST(farm->call({"EXEC"}) ==
               "*7\r\n+OK\r\n:1\r\n+OK\r\n$1\r\nw\r\n+OK\r\n:1\r\n"
               "-ERR DB index is out of range\r\n");
    BOOST_TEST(farm->call({"CLIENT", "INFO"}).find(" db=3 ") != std::string::npos);
    BOOST_TEST(farm->call({"MGET", "k", "m", "m3"}) == "*3\r\n$1\r\nw\r\n$5\r\nthree\r\n$-1\r\n");
    BOOST_REQUIRE_EQUAL(other->call({"SELECT", "0"}), "+OK\r\n");
    BOOST_TEST(other->call({"MGET", "k", "m", "m3"}) ==
               "*3\r\n$-1\r\n$4\r\nzero\r\n$5\r\nthree\r\n");
    // A transaction that fails changes no database.
    BOOST_REQUIRE_EQUAL(farm->call({"MULTI"}), "+OK\r\n");
    BOOST_REQUIRE_EQUAL(farm->call({"SELECT", "4"}), "+QUEUED\r\n");
    BOOST_REQUIRE_EQUAL(farm->call({"DISCARD"}), "+OK\r\n");
    BOOST_TEST(farm->call({"CLIENT", "INFO"}).find(" db=3 ") != std::string::npos);
    // Founding a database from another one leaves database 0's host
    // serving: the catalog sync runs on the node's own hosts, not the
    // calling command's database (a node with both keyspaces switched
    // database 0 to database 3's host here).
    BOOST_REQUIRE_EQUAL(farm->call({"SELECT", "6"}), "+OK\r\n");
    BOOST_REQUIRE_EQUAL(farm->call({"SELECT", "0"}), "+OK\r\n");
    BOOST_TEST(farm->call({"GET", "m"}) == "$4\r\nzero\r\n");
    BOOST_TEST(farm->call({"GET", "m3"}) == "$5\r\nthree\r\n");
}
