// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

/// Scripts on a running cluster (.kiro/specs/redis-general-data-types/
/// task 26, design Component 13, Requirement 28): a script with keys in one
/// group runs as one log entry from whichever node took it, atomically, with
/// the body cached for EVALSHA per front end; read-only and keyless scripts
/// run on the front end; keys in two groups answer CROSSSLOT; a cluster
/// below format level 5 refuses logged scripts. A script inside MULTI is in
/// redis_gateway_txn_test, which builds the transaction layer.

#define BOOST_TEST_MODULE redis_script_test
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
#include <raft/txn_state_machine.hpp>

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
        char* argv_data[] = {const_cast<char*>("redis_script_test"), nullptr};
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
    // Wrapped so that a cluster may turn transactions on (task 28's
    // cross-shard FCALL); without them the wrapper only passes entries on.
    using state_machine_type =
        kythira::transactional_state_machine<kythira::redis_kv_state_machine<log_index_type>,
                                             std::string, kythira::redis_kv_partitioner>;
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

/// Three data nodes with co-located gateways, two groups split at "m", and
/// a catalog host each (level 5 includes level 4's catalog group).
class cluster {
public:
    /// `transactions` lets a script or function span both groups.
    explicit cluster(bool transactions = false) {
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
            cfg._blocking = true;
            cfg._scripting = true;
            cfg._immutable_values = false;
            cfg._transactions = transactions;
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
        for (std::size_t i = 0; i < _hosts.size(); ++i) {
            _drivers.emplace_back([this, p = _hosts[i].get(), c = _catalogs[i].get()] {
                while (_running.load()) {
                    p->tick();
                    c->tick();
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

    /// Both groups have leaders and the format gate is at `level`.
    void ready(std::uint16_t level = kythira::k_redis_format_level) {
        BOOST_REQUIRE(await([&] { return leader_of(1) != 0 && leader_of(2) != 0; }, 20s));
        auto ops = client(1, "ops");
        std::string r;
        for (int attempt = 0; attempt < 50 && r != "+OK\r\n"; ++attempt) {
            r = ops->call({"KYTHIRA.FORMAT", "UPGRADE", std::to_string(level)});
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

    /// A field of INFO on node `id`.
    auto info(node_id_t id, const std::string& field) -> long {
        auto ops = client(id, "ops");
        const auto text = ops->call({"INFO"});
        const auto at = text.find(field + ":");
        if (at == std::string::npos) {
            return -1;
        }
        return std::stol(text.substr(at + field.size() + 1));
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
    std::array<std::atomic<bool>, k_nodes> _isolated{};
    kythira::redis_acl _acl;
    kythira::console_logger _logger{kythira::log_level::warning};
    kythira::noop_metrics _metrics;
    std::vector<std::unique_ptr<host_type>> _hosts;
    std::vector<std::unique_ptr<gateway_type>> _gateways;
    std::vector<std::thread> _drivers;
    std::atomic<bool> _running{false};
};

/// A command retried while the cluster elects or moves a leader.
auto retry(resp_client& c, const std::vector<std::string>& argv) -> std::string {
    std::string r;
    for (int attempt = 0; attempt < 100; ++attempt) {
        r = c.call(argv);
        if (r.find("retry") == std::string::npos) {
            break;
        }
        std::this_thread::sleep_for(100ms);
    }
    return r;
}

auto eval(resp_client& c, const std::string& body, std::vector<std::string> keys,
          std::vector<std::string> args = {}) -> std::string {
    std::vector<std::string> argv{"EVAL", body, std::to_string(keys.size())};
    argv.insert(argv.end(), keys.begin(), keys.end());
    argv.insert(argv.end(), args.begin(), args.end());
    return retry(c, argv);
}

}  // namespace

BOOST_AUTO_TEST_CASE(a_script_runs_in_its_groups_log_from_any_node,
                     *boost::unit_test::timeout(180)) {
    cluster c;
    c.ready();
    // From every node: the leader's own gateway proposes, the others hop.
    for (node_id_t id = 1; id <= k_nodes; ++id) {
        auto farm = c.client(id);
        const auto key = "a" + std::to_string(id);
        BOOST_CHECK_EQUAL(eval(*farm, "return redis.call('SET', KEYS[1], ARGV[1])", {key}, {"v"}),
                          "+OK\r\n");
        BOOST_CHECK_EQUAL(retry(*farm, {"GET", key}), bulk("v"));
    }
    auto farm = c.client(2);
    BOOST_CHECK_EQUAL(eval(*farm,
                           "redis.call('RPUSH', KEYS[1], 'x', 'y') "
                           "return {redis.call('LLEN', KEYS[1]), redis.call('LPOP', KEYS[1]), 3.9}",
                           {"list"}),
                      arr({":2\r\n", bulk("x"), ":3\r\n"}));
    BOOST_CHECK_EQUAL(eval(*farm, "return redis.call('GET', KEYS[1])", {"nothing"}), "$-1\r\n");
    // Keys in one group only; the second group starts at "m".
    BOOST_CHECK_EQUAL(eval(*farm, "return 1", {"a", "b"}), ":1\r\n");
    BOOST_CHECK_EQUAL(eval(*farm, "return 1", {"a", "z"}),
                      "-CROSSSLOT Keys in request don't hash to the same slot\r\n");
    const auto undeclared = eval(*farm, "return redis.call('GET', 'other')", {"a"});
    BOOST_CHECK(undeclared.find("non local key") != std::string::npos);
    // Without keys a script runs on the front end, and still may name none.
    BOOST_CHECK(eval(*farm, "return redis.call('GET', 'k')", {}).find("non local key") !=
                std::string::npos);
    // An error keeps the writes before it, as in Redis.
    const auto failed = eval(*farm, "redis.call('SET', KEYS[1], 'kept') error('boom')", {"e"});
    BOOST_CHECK(failed.rfind('-', 0) == 0);
    BOOST_CHECK_EQUAL(retry(*farm, {"GET", "e"}), bulk("kept"));
    long logged = 0;
    for (node_id_t id = 1; id <= k_nodes; ++id) {
        logged += c.info(id, "kythira_scripts_logged");
    }
    BOOST_CHECK_GE(logged, 5);
}

BOOST_AUTO_TEST_CASE(arguments_are_checked_like_redis, *boost::unit_test::timeout(120)) {
    cluster c;
    c.ready();
    auto farm = c.client(1);
    BOOST_CHECK_EQUAL(farm->call({"EVAL", "return 1", "x"}),
                      "-ERR value is not an integer or out of range\r\n");
    BOOST_CHECK_EQUAL(farm->call({"EVAL", "return 1", "-1"}),
                      "-ERR Number of keys can't be negative\r\n");
    BOOST_CHECK_EQUAL(farm->call({"EVAL", "return 1", "2", "a"}),
                      "-ERR Number of keys can't be greater than number of args\r\n");
    BOOST_CHECK_EQUAL(farm->call({"EVAL", "return 1"}),
                      "-ERR wrong number of arguments for 'eval' command\r\n");
    BOOST_CHECK_EQUAL(farm->call({"EVAL", "#!lua flags=bogus\nreturn 1", "0"}),
                      "-ERR Unexpected flag in script shebang: bogus\r\n");
    BOOST_CHECK_EQUAL(farm->call({"EVAL", "return 1", "0"}), ":1\r\n");
    BOOST_CHECK_EQUAL(farm->call({"EVAL", "return {1, 'two', {3}}", "0"}),
                      arr({":1\r\n", bulk("two"), arr({":3\r\n"})}));
    BOOST_CHECK_EQUAL(farm->call({"EVAL", "return redis.status_reply('FINE')", "0"}), "+FINE\r\n");
}

BOOST_AUTO_TEST_CASE(evalsha_uses_this_front_ends_cache, *boost::unit_test::timeout(120)) {
    cluster c;
    c.ready();
    auto one = c.client(1);
    auto two = c.client(2);
    const std::string body = "return redis.call('INCR', KEYS[1])";
    const auto sha = kythira::redis_script_sha1(body);
    BOOST_CHECK_EQUAL(one->call({"SCRIPT", "LOAD", body}), bulk(sha));
    BOOST_CHECK_EQUAL(retry(*one, {"EVALSHA", sha, "1", "n"}), ":1\r\n");
    BOOST_CHECK_EQUAL(retry(*one, {"EVALSHA", kythira::redis_script_detail::upper(sha), "1", "n"}),
                      ":2\r\n");
    BOOST_CHECK_EQUAL(one->call({"SCRIPT", "EXISTS", sha, std::string(40, '0')}),
                      arr({":1\r\n", ":0\r\n"}));
    // Per front end, as Redis's cache is per node.
    BOOST_CHECK_EQUAL(two->call({"EVALSHA", sha, "1", "n"}),
                      "-NOSCRIPT No matching script. Please use EVAL.\r\n");
    BOOST_CHECK_EQUAL(eval(*two, body, {"n"}), ":3\r\n");
    BOOST_CHECK_EQUAL(retry(*two, {"EVALSHA", sha, "1", "n"}), ":4\r\n");
    BOOST_CHECK_EQUAL(c.info(2, "number_of_cached_scripts"), 1);
    BOOST_CHECK_EQUAL(two->call({"SCRIPT", "FLUSH"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(two->call({"EVALSHA", sha, "1", "n"}),
                      "-NOSCRIPT No matching script. Please use EVAL.\r\n");
    BOOST_CHECK_GE(c.info(2, "kythira_script_cache_misses"), 2);
    BOOST_CHECK_EQUAL(one->call({"SCRIPT", "KILL"}),
                      "-NOTBUSY No scripts in execution right now.\r\n");
}

BOOST_AUTO_TEST_CASE(read_only_scripts_run_on_the_front_end, *boost::unit_test::timeout(120)) {
    cluster c;
    c.ready();
    auto farm = c.client(3);
    BOOST_REQUIRE_EQUAL(retry(*farm, {"SET", "ro", "value"}), "+OK\r\n");
    // Counted where the script ran: a follower's gateway may hand a read to
    // the leader's.
    const auto local = [&] {
        long n = 0;
        for (node_id_t id = 1; id <= k_nodes; ++id) {
            n += c.info(id, "kythira_scripts_local");
        }
        return n;
    };
    const auto local_before = local();
    BOOST_CHECK_EQUAL(retry(*farm, {"EVAL_RO", "return redis.call('GET', KEYS[1])", "1", "ro"}),
                      bulk("value"));
    BOOST_CHECK_EQUAL(retry(*farm, {"EVAL_RO", "return redis.call('SET', KEYS[1], 'x')", "1", "ro"})
                          .rfind("-ERR Write commands are not allowed from read-only scripts.", 0),
                      0U);
    BOOST_CHECK_EQUAL(
        eval(*farm, "#!lua flags=no-writes\nreturn redis.call('STRLEN', KEYS[1])", {"ro"}),
        ":5\r\n");
    BOOST_CHECK_EQUAL(farm->call({"EVAL_RO", "#!lua\nreturn 1", "0"}),
                      "-ERR Can not execute a script with write flag using *_ro command.\r\n");
    BOOST_CHECK_GE(local(), local_before + 2);
    BOOST_CHECK_EQUAL(retry(*farm, {"GET", "ro"}), bulk("value"));
}

BOOST_AUTO_TEST_CASE(a_script_is_atomic, *boost::unit_test::timeout(180)) {
    cluster c;
    c.ready();
    // A read-modify-write that loses updates unless each run is atomic.
    const std::string body =
        "local v = tonumber(redis.call('GET', KEYS[1]) or '0') "
        "redis.call('SET', KEYS[1], tostring(v + 1)) return v + 1";
    constexpr int k_threads = 3;
    constexpr int k_runs = 30;
    std::vector<std::thread> threads;
    std::atomic<int> failures{0};
    for (int t = 0; t < k_threads; ++t) {
        threads.emplace_back([&, t] {
            auto farm = c.client(static_cast<node_id_t>(t % k_nodes) + 1);
            for (int i = 0; i < k_runs; ++i) {
                const auto r = eval(*farm, body, {"counter"});
                if (r.rfind(':', 0) != 0) {
                    ++failures;
                }
            }
        });
    }
    for (auto& t : threads) {
        t.join();
    }
    BOOST_CHECK_EQUAL(failures.load(), 0);
    auto farm = c.client(1);
    BOOST_CHECK_EQUAL(retry(*farm, {"GET", "counter"}),
                      bulk(std::to_string(k_threads * k_runs - failures.load())));
}

BOOST_AUTO_TEST_CASE(logged_scripts_wait_for_level_5, *boost::unit_test::timeout(120)) {
    cluster c;
    c.ready(kythira::k_redis_typed_values_level);
    auto farm = c.client(1);
    BOOST_CHECK_EQUAL(eval(*farm, "return redis.call('SET', KEYS[1], 'v')", {"g"}),
                      "-" + std::string(kythira::k_redis_scripts_gate_error) + "\r\n");
    // What needs no log entry runs at any level.
    BOOST_CHECK_EQUAL(retry(*farm, {"EVAL_RO", "return redis.call('EXISTS', KEYS[1])", "1", "g"}),
                      ":0\r\n");
    BOOST_CHECK_EQUAL(farm->call({"EVAL", "return 7", "0"}), ":7\r\n");
}

// ── functions (task 28) ──────────────────────────────────────────────────────

namespace {

const std::string k_library =
    "#!lua name=mylib\n"
    "redis.register_function('bump', function(keys, args) "
    "return redis.call('INCRBY', keys[1], args[1]) end)\n"
    "redis.register_function{function_name='peek', "
    "callback=function(keys) return redis.call('GET', keys[1]) end, flags={'no-writes'}}";

auto starts_with(const std::string& reply, const std::string& prefix) -> bool {
    return reply.rfind(prefix, 0) == 0;
}

}  // namespace

BOOST_AUTO_TEST_CASE(a_function_library_is_shared_by_every_node, *boost::unit_test::timeout(180)) {
    cluster c;
    c.ready();
    auto one = c.client(1);
    auto two = c.client(2);
    auto three = c.client(3);
    BOOST_CHECK_EQUAL(one->call({"FUNCTION", "LOAD", k_library}), bulk("mylib"));
    BOOST_CHECK_EQUAL(one->call({"FUNCTION", "LOAD", k_library}),
                      "-ERR Library 'mylib' already exists\r\n");
    // Loaded once, callable from every node: the library is in the catalog.
    BOOST_CHECK_EQUAL(retry(*two, {"FCALL", "bump", "1", "fk", "5"}), ":5\r\n");
    // Function names match without case, as in Redis.
    BOOST_CHECK_EQUAL(retry(*three, {"FCALL", "BUMP", "1", "fk", "-3"}), ":2\r\n");
    BOOST_CHECK_EQUAL(retry(*three, {"FCALL_RO", "peek", "1", "fk"}), bulk("2"));
    BOOST_CHECK_EQUAL(three->call({"FCALL_RO", "bump", "1", "fk", "1"}),
                      "-ERR Can not execute a script with write flag using *_ro command.\r\n");
    BOOST_CHECK_EQUAL(three->call({"FCALL", "nothing", "0"}), "-ERR Function not found\r\n");
    BOOST_CHECK_EQUAL(three->call({"FCALL", "bump", "x"}),
                      "-ERR value is not an integer or out of range\r\n");
    BOOST_CHECK_EQUAL(three->call({"FCALL", "bump", "2", "a"}),
                      "-ERR Number of keys can't be greater than number of args\r\n");
    // Without transactions a function, like a script, keeps to one group.
    BOOST_CHECK_EQUAL(three->call({"FCALL", "bump", "2", "a", "z", "1"}),
                      "-CROSSSLOT Keys in request don't hash to the same slot\r\n");
    const auto listed = three->call({"FUNCTION", "LIST"});
    BOOST_CHECK(listed.find("mylib") != std::string::npos);
    BOOST_CHECK(listed.find("no-writes") != std::string::npos);
    BOOST_CHECK(listed.find("register_function") == std::string::npos);
    BOOST_CHECK(three->call({"FUNCTION", "LIST", "WITHCODE"}).find("register_function") !=
                std::string::npos);
    BOOST_CHECK_EQUAL(three->call({"FUNCTION", "LIST", "LIBRARYNAME", "other*"}), "*0\r\n");
    BOOST_CHECK(three->call({"FUNCTION", "STATS"}).find("functions_count") != std::string::npos);
    // A second library may not take a function name the first one holds.
    BOOST_CHECK_EQUAL(
        two->call({"FUNCTION", "LOAD",
                   "#!lua name=other\nredis.register_function('peek', function() return 1 end)"}),
        "-ERR Function peek already exists\r\n");
    // REPLACE swaps the library's functions everywhere.
    BOOST_CHECK_EQUAL(
        two->call({"FUNCTION", "LOAD", "REPLACE",
                   "#!lua name=mylib\nredis.register_function('seven', function() return 7 end)"}),
        bulk("mylib"));
    BOOST_CHECK_EQUAL(one->call({"FCALL", "seven", "0"}), ":7\r\n");
    BOOST_CHECK_EQUAL(one->call({"FCALL", "peek", "1", "fk"}), "-ERR Function not found\r\n");
    BOOST_CHECK_EQUAL(one->call({"FUNCTION", "DELETE", "mylib"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(one->call({"FUNCTION", "DELETE", "mylib"}), "-ERR Library not found\r\n");
    BOOST_CHECK_EQUAL(three->call({"FCALL", "seven", "0"}), "-ERR Function not found\r\n");
    long called = 0;
    for (node_id_t id = 1; id <= k_nodes; ++id) {
        called += c.info(id, "kythira_functions_called");
    }
    BOOST_CHECK_GE(called, 3);
}

BOOST_AUTO_TEST_CASE(bad_libraries_are_refused_like_redis, *boost::unit_test::timeout(120)) {
    cluster c;
    c.ready();
    auto farm = c.client(1);
    BOOST_CHECK(
        starts_with(farm->call({"FUNCTION", "LOAD", "return 1"}), "-ERR Missing library metadata"));
    BOOST_CHECK(starts_with(farm->call({"FUNCTION", "LOAD", "#!py name=x\nreturn 1"}),
                            "-ERR Engine 'py' not found"));
    BOOST_CHECK(starts_with(farm->call({"FUNCTION", "LOAD", "#!lua name=x\nreturn 1"}),
                            "-ERR No functions registered"));
    BOOST_CHECK(starts_with(farm->call({"FUNCTION", "LOAD",
                                        "#!lua name=x\nredis.call('SET', 'a', 'b') "
                                        "redis.register_function('f', function() return 1 end)"}),
                            "-ERR"));
    BOOST_CHECK(starts_with(farm->call({"FUNCTION", "NOPE"}), "-ERR unknown subcommand"));
    BOOST_CHECK_EQUAL(farm->call({"FUNCTION", "KILL"}),
                      "-NOTBUSY No scripts in execution right now.\r\n");
    BOOST_CHECK_EQUAL(farm->call({"FUNCTION", "LIST"}), "*0\r\n");
}

BOOST_AUTO_TEST_CASE(dump_and_restore_carry_every_library, *boost::unit_test::timeout(180)) {
    cluster c;
    c.ready();
    auto one = c.client(1);
    auto two = c.client(2);
    BOOST_REQUIRE_EQUAL(one->call({"FUNCTION", "LOAD", k_library}), bulk("mylib"));
    const auto dumped = one->call({"FUNCTION", "DUMP"});
    BOOST_REQUIRE(starts_with(dumped, "$"));
    const auto payload =
        dumped.substr(dumped.find("\r\n") + 2, dumped.size() - dumped.find("\r\n") - 4);
    BOOST_CHECK_EQUAL(two->call({"FUNCTION", "FLUSH"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(one->call({"FCALL", "bump", "1", "dk", "1"}), "-ERR Function not found\r\n");
    BOOST_CHECK_EQUAL(two->call({"FUNCTION", "RESTORE", payload}), "+OK\r\n");
    BOOST_CHECK_EQUAL(retry(*one, {"FCALL", "bump", "1", "dk", "3"}), ":3\r\n");
    BOOST_CHECK_EQUAL(two->call({"FUNCTION", "RESTORE", payload}),
                      "-ERR Library mylib already exists\r\n");
    BOOST_CHECK_EQUAL(two->call({"FUNCTION", "RESTORE", payload, "REPLACE"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(two->call({"FUNCTION", "RESTORE", payload, "FLUSH"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(two->call({"FUNCTION", "RESTORE", payload, "BOGUS"}),
                      "-ERR Wrong restore policy given, value should be either FLUSH, APPEND or "
                      "REPLACE.\r\n");
    BOOST_CHECK_EQUAL(two->call({"FUNCTION", "RESTORE", "garbage"}),
                      "-ERR payload version or checksum are wrong\r\n");
    auto corrupt = payload;
    corrupt[corrupt.size() / 2] = static_cast<char>(corrupt[corrupt.size() / 2] ^ 1);
    BOOST_CHECK_EQUAL(two->call({"FUNCTION", "RESTORE", corrupt}),
                      "-ERR payload version or checksum are wrong\r\n");
    BOOST_CHECK_EQUAL(retry(*two, {"FCALL_RO", "peek", "1", "dk"}), bulk("3"));
}

BOOST_AUTO_TEST_CASE(a_function_across_groups_commits_as_one_transaction,
                     *boost::unit_test::timeout(180)) {
    cluster c{true};
    c.ready();
    auto farm = c.client(1);
    BOOST_REQUIRE_EQUAL(
        farm->call({"FUNCTION", "LOAD",
                    "#!lua name=move\nredis.register_function('move', function(keys) "
                    "local v = redis.call('GET', keys[1]) redis.call('DEL', keys[1]) "
                    "redis.call('SET', keys[2], v) return v end)"}),
        bulk("move"));
    BOOST_REQUIRE_EQUAL(retry(*farm, {"SET", "a", "payload"}), "+OK\r\n");
    // "a" is in group 1, "z" in group 2.
    auto other = c.client(3);
    BOOST_CHECK_EQUAL(retry(*other, {"FCALL", "move", "2", "a", "z"}), bulk("payload"));
    BOOST_CHECK_EQUAL(retry(*farm, {"GET", "a"}), "$-1\r\n");
    BOOST_CHECK_EQUAL(retry(*farm, {"GET", "z"}), bulk("payload"));
    long cross = 0;
    for (node_id_t id = 1; id <= k_nodes; ++id) {
        cross += c.info(id, "kythira_scripts_cross_shard");
    }
    BOOST_CHECK_GE(cross, 1);
}
