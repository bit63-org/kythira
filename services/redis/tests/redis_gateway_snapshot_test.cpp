// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

/// @file redis_gateway_snapshot_test.cpp
/// @brief The Redis gateway built for snapshot isolation
///        (.kiro/specs/multi-raft-transactions/ task 14): three in-process
///        hosts whose KV state machine is `redis_kv_mvcc_state_machine`
///        wrapped under `mvcc::on`, with a timestamp oracle group beside the
///        shards, each with a gateway on a real TCP port.
///
/// As in redis_gateway_txn_test.cpp, two shards split at "m", so an `a/...`
/// key and a `z/...` key are always on different shards. Every write here,
/// plain or not, takes an oracle timestamp, so a gateway whose host does not
/// lead the oracle reaches its leader over `KYTHIRA.TXN TS`; a snapshot read
/// on a shard this host does not lead goes over `KYTHIRA.TXN READAT`.
/// `WATCH` (task 16) makes the next `EXEC` a serializable transaction that
/// started at the `WATCH`.

#define BOOST_TEST_MODULE redis_gateway_snapshot_test
#include <boost/test/unit_test.hpp>

#include "multi_raft_test_fabric.hpp"

#include <raft/console_logger.hpp>
#include <raft/future_default.hpp>
#include <raft/metrics.hpp>
#include <raft/multi_raft_impl.hpp>
#include <raft/persistence.hpp>
#include <kythira/redis/redis_gateway_impl.hpp>
#include <kythira/redis/redis_kv_mvcc_state_machine.hpp>
#include <raft/txn_state_machine.hpp>

#if !defined(KYTHIRA_FUTURE_BACKEND_STDEXEC) && !defined(KYTHIRA_FUTURE_BACKEND_BOOST)
#include <folly/init/Init.h>
#endif

#include <boost/asio.hpp>

#include <array>
#include <atomic>
#include <cstring>
#include <chrono>
#include <cstdint>
#include <map>
#include <memory>
#include <random>
#include <string>
#include <thread>
#include <vector>

#if !defined(KYTHIRA_FUTURE_BACKEND_STDEXEC) && !defined(KYTHIRA_FUTURE_BACKEND_BOOST)
namespace {
struct folly_init_fixture {
    folly_init_fixture() {
        int argc = 1;
        char* argv_data[] = {const_cast<char*>("redis_gateway_snapshot_test"), nullptr};
        char** argv = argv_data;
        _init = std::make_unique<folly::Init>(&argc, &argv);
    }
    std::unique_ptr<folly::Init> _init;
};
}  // namespace
BOOST_GLOBAL_FIXTURE(folly_init_fixture);
#endif

namespace {

using kythira::hibernation_mode;
using kythira::multi_raft;
using kythira::multi_raft_config;
using kythira::redis_acl;
using kythira::redis_gateway;
using kythira::redis_gateway_config;
using kythira::resp_reply_length;
using kythira::shard_descriptor;
using kythira::shard_epoch;
using kythira::shard_range;
using kythira::testing::fabric_client;
using kythira::testing::fabric_server;
using kythira::testing::message_fabric;

using key_type = std::string;
using group_id_type = std::uint64_t;
using node_id_t = std::uint64_t;

using kv_type = kythira::redis_kv_mvcc_state_machine<std::uint64_t>;
using txn_sm_type =
    kythira::transactional_state_machine<kv_type, key_type, kythira::redis_kv_partitioner,
                                         kythira::mvcc::on>;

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
    using state_machine_type = txn_sm_type;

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

using host_type = multi_raft<host_types, key_type, group_id_type>;
using config_type = multi_raft_config<host_types, key_type, group_id_type>;
using descriptor_type = shard_descriptor<group_id_type, key_type, node_id_t>;
using gateway_type = redis_gateway<host_type, kythira::console_logger, kythira::noop_metrics>;

static_assert(gateway_type::k_transactional);
static_assert(gateway_type::k_snapshot);

constexpr group_id_type k_oracle = 1000;

constexpr std::size_t k_node_count = 3;
constexpr std::uint32_t k_kdf_iters = 1000;

auto range_of(std::optional<key_type> start, std::optional<key_type> end) -> shard_range<key_type> {
    return shard_range<key_type>{._start = std::move(start), ._end = std::move(end)};
}

auto acl_text() -> std::string {
    return "user ops " + redis_acl::hash_secret("ops-secret", k_kdf_iters) + " admin *\n" +
           "user farm " + redis_acl::hash_secret("farm-secret", k_kdf_iters) + " read_write a/\n" +
           "user kythira-internal " + redis_acl::hash_secret("internal-secret", k_kdf_iters) +
           " read_write *\n";
}

class resp_client {
public:
    explicit resp_client(std::uint16_t port) : _socket(_io) {
        _socket.connect({boost::asio::ip::make_address("127.0.0.1"), port});
        _socket.set_option(boost::asio::ip::tcp::no_delay(true));
    }

    auto call(const std::vector<std::string>& argv) -> std::string {
        std::string out = "*" + std::to_string(argv.size()) + "\r\n";
        for (const auto& a : argv) {
            out += "$" + std::to_string(a.size()) + "\r\n" + a + "\r\n";
        }
        boost::asio::write(_socket, boost::asio::buffer(out));
        std::size_t len = 0;
        while ((len = resp_reply_length(_buffer)) == 0) {
            std::array<char, 65536> chunk{};
            auto n = _socket.read_some(boost::asio::buffer(chunk));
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

auto starts_with(const std::string& s, std::string_view prefix) -> bool {
    return s.rfind(prefix, 0) == 0;
}

/// The GC lifetime is shortened for the safe-point case; the others keep
/// the defaults, under which nothing is collected while they run.
struct gc_tuning {
    std::chrono::milliseconds _lifetime{std::chrono::minutes{10}};
    std::chrono::milliseconds _interval{std::chrono::minutes{1}};
    /// Let `SET`/`MSET` overwrite a value (the gateway's default refuses).
    bool _mutable_values = false;
    /// The gateways' eviction budget per shard (the default is a gigabyte).
    std::size_t _max_shard_bytes = std::size_t{1024} * 1024 * 1024;
};

class cluster {
public:
    explicit cluster(gc_tuning gc = {}) {
        _acl.reload(acl_text());
        const std::vector<node_id_t> voters{1, 2, 3};
        for (node_id_t id = 1; id <= k_node_count; ++id) {
            _hosts.push_back(std::make_unique<host_type>(make_config(id, gc)));
            _hosts.back()->create_group(descriptor_type{._group_id = 1,
                                                        ._range = range_of(std::nullopt, "m"),
                                                        ._epoch = shard_epoch{},
                                                        ._voters = voters});
            _hosts.back()->create_group(descriptor_type{._group_id = 2,
                                                        ._range = range_of("m", std::nullopt),
                                                        ._epoch = shard_epoch{},
                                                        ._voters = voters});
            _hosts.back()->create_oracle_group(voters);
        }
        for (auto& h : _hosts) {
            h->start();
        }
        for (auto& host : _hosts) {
            redis_gateway_config cfg;
            cfg._listen = "127.0.0.1:0";
            cfg._internal_secret = "internal-secret";
            cfg._io_threads = 1;
            cfg._worker_threads = 4;
            cfg._command_timeout = std::chrono::milliseconds{5000};
            cfg._allow_plaintext_forwarding = true;
            // A gateway apart joins one case without layer identities.
            cfg._insecure_plaintext = true;
            cfg._transactions = true;
            cfg._txn_isolation = kythira::txn_isolation::snapshot;
            cfg._immutable_values = !gc._mutable_values;
            cfg._max_shard_bytes = gc._max_shard_bytes;
            cfg._scripting = true;
            auto resolver = [this](const node_id_t& to) -> std::optional<std::string> {
                if (to < 1 || to > _gateways.size() || !_gateways[to - 1]) {
                    return std::nullopt;
                }
                return "127.0.0.1:" + std::to_string(_gateways[to - 1]->port());
            };
            _gateways.push_back(
                std::make_unique<gateway_type>(*host, _acl, _logger, _metrics, cfg, resolver));
        }
        for (auto& g : _gateways) {
            g->start();
        }
        _running = true;
        for (auto& host : _hosts) {
            _drivers.emplace_back([this, h = host.get()] {
                while (_running.load()) {
                    h->tick();
                    std::this_thread::sleep_for(std::chrono::milliseconds{5});
                }
            });
        }
    }

    ~cluster() {
        for (auto& g : _apart) {
            g->stop();
        }
        for (auto& h : _apart_hosts) {
            h->stop();
        }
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

    [[nodiscard]] auto host(node_id_t id) -> host_type& { return *_hosts.at(id - 1); }
    [[nodiscard]] auto gateway(node_id_t id) -> gateway_type& { return *_gateways.at(id - 1); }
    [[nodiscard]] auto port(node_id_t id) -> std::uint16_t { return _gateways.at(id - 1)->port(); }

    [[nodiscard]] auto leader_of(group_id_type group) -> node_id_t {
        for (node_id_t id = 1; id <= k_node_count; ++id) {
            auto* n = _hosts[id - 1]->group_node(group);
            if (n != nullptr && n->is_leader()) {
                return id;
            }
        }
        return 0;
    }

    auto await_all_leaders(std::chrono::milliseconds budget) -> bool {
        const auto deadline = std::chrono::steady_clock::now() + budget;
        while (std::chrono::steady_clock::now() < deadline) {
            if (leader_of(1) != 0 && leader_of(2) != 0 && leader_of(k_oracle) != 0) {
                std::this_thread::sleep_for(std::chrono::milliseconds{200});
                return true;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds{20});
        }
        return false;
    }

    /// The safe point of shard `group` on its current leader, or 0.
    [[nodiscard]] auto safe_point(group_id_type group) -> std::uint64_t {
        const auto leader = leader_of(group);
        if (leader == 0) {
            return 0;
        }
        return host(leader)
            .with_group_state_machine(group,
                                      [](txn_sm_type& sm, const auto&) { return sm.safe_point(); })
            .value_or(0);
    }

    /// A gateway without the front end (task 17) calling every node's front
    /// end, with the internal secret over plaintext loopback.
    auto add_gateway() -> gateway_type& {
        const auto id = static_cast<node_id_t>(k_node_count + 1 + _apart_hosts.size());
        _apart_hosts.push_back(std::make_unique<host_type>(make_config(id, {})));
        _apart_hosts.back()->start();
        redis_gateway_config cfg;
        cfg._listen = "127.0.0.1:0";
        cfg._internal_secret = "internal-secret";
        cfg._io_threads = 1;
        cfg._worker_threads = 4;
        cfg._command_timeout = std::chrono::milliseconds{5000};
        cfg._insecure_plaintext = true;
        cfg._layer_roles = {kythira::layers::role::gateway};
        for (node_id_t n = 1; n <= k_node_count; ++n) {
            cfg._front_ends.push_back("127.0.0.1:" + std::to_string(port(n)));
        }
        _apart.push_back(std::make_unique<gateway_type>(
            *_apart_hosts.back(), _acl, _logger, _metrics, cfg,
            [](const node_id_t&) -> std::optional<std::string> { return std::nullopt; }));
        _apart.back()->start();
        return *_apart.back();
    }

private:
    auto make_config(node_id_t id, gc_tuning gc) -> config_type {
        config_type cfg{
            .node_id = id,
            .network_client = fabric_client{_fabric, id},
            .network_server = fabric_server{_fabric, id},
            .store_factory =
                [](const group_id_type&) { return host_types::persistence_engine_type{}; },
        };
        cfg.config._election_timeout_min = std::chrono::milliseconds{120};
        cfg.config._election_timeout_max = std::chrono::milliseconds{260};
        cfg.config._heartbeat_interval = std::chrono::milliseconds{25};
        cfg.hibernation = hibernation_mode::off;
        cfg.executor_stripes = 2;
        cfg.partitioner = kythira::make_partitioner<key_type>(kythira::redis_kv_partitioner{});
        cfg.oracle_group = k_oracle;
        cfg.txn_gc_lifetime = gc._lifetime;
        cfg.txn_gc_interval = gc._interval;
        if (gc._lifetime < std::chrono::seconds{10}) {
            cfg.resolver_interval = std::chrono::milliseconds{50};
        }
        return cfg;
    }

    message_fabric _fabric{8};
    redis_acl _acl;
    kythira::console_logger _logger{kythira::log_level::warning};
    kythira::noop_metrics _metrics;
    std::vector<std::unique_ptr<host_type>> _hosts;
    std::vector<std::unique_ptr<gateway_type>> _gateways;
    std::vector<std::unique_ptr<host_type>> _apart_hosts;
    std::vector<std::unique_ptr<gateway_type>> _apart;
    std::vector<std::thread> _drivers;
    std::atomic<bool> _running{false};
};

auto be64(std::string_view b) -> std::uint64_t {
    std::uint64_t v = 0;
    for (char c : b) {
        v = (v << 8) | static_cast<unsigned char>(c);
    }
    return v;
}

/// The bulk body of a RESP reply, or "" when it is not a bulk string.
auto bulk_body(const std::string& reply) -> std::string {
    if (!starts_with(reply, "$") || starts_with(reply, "$-1")) {
        return {};
    }
    const auto crlf = reply.find("\r\n");
    return reply.substr(crlf + 2, std::stoull(reply.substr(1, crlf - 1)));
}

}  // namespace

BOOST_AUTO_TEST_SUITE(redis_gateway_snapshot)

BOOST_AUTO_TEST_CASE(snapshot_is_offered_and_is_the_default, *boost::unit_test::timeout(120)) {
    cluster c;
    BOOST_REQUIRE(c.await_all_leaders(std::chrono::seconds{20}));
    resp_client client(c.port(1));
    BOOST_REQUIRE_EQUAL(client.call({"AUTH", "ops", "ops-secret"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(client.call({"KYTHIRA.ISOLATION"}), bulk("snapshot"));
    BOOST_CHECK_EQUAL(client.call({"KYTHIRA.ISOLATION", "read_committed"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(client.call({"KYTHIRA.ISOLATION", "snapshot"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(client.call({"KYTHIRA.ISOLATION", "serializable"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(client.call({"KYTHIRA.ISOLATION"}), bulk("serializable"));
    BOOST_CHECK_EQUAL(client.call({"MSET", "a/s", "1", "z/s", "2"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(client.call({"MGET", "a/s", "z/s"}), "*2\r\n" + bulk("1") + bulk("2"));
}

/// The WATCH cases, through `client`, with `other` changing keys; `n` keeps
/// each run's keys apart.
void check_watch(resp_client& client, resp_client& other, const std::string& n) {
    // Changed after the WATCH, on another gateway: a null array, and
    // nothing the EXEC queued applies.
    BOOST_CHECK_EQUAL(client.call({"WATCH", "a/w" + n}), "+OK\r\n");
    BOOST_CHECK_EQUAL(other.call({"SET", "a/w" + n, "theirs"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(client.call({"MULTI"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(client.call({"SET", "z/w" + n, "mine"}), "+QUEUED\r\n");
    BOOST_CHECK_EQUAL(client.call({"EXEC"}), "*-1\r\n");
    BOOST_CHECK_EQUAL(client.call({"GET", "z/w" + n}), "$-1\r\n");

    // EXEC unwatched it: the same transaction again commits.
    BOOST_CHECK_EQUAL(client.call({"MULTI"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(client.call({"SET", "z/w" + n, "mine"}), "+QUEUED\r\n");
    BOOST_CHECK_EQUAL(client.call({"EXEC"}), "*1\r\n+OK\r\n");

    // Changed, and the EXEC writes that key itself: first-committer-
    // wins refuses it before read validation does, and the answer is
    // still the null array, not an error.
    BOOST_CHECK_EQUAL(client.call({"WATCH", "a/s" + n}), "+OK\r\n");
    BOOST_CHECK_EQUAL(other.call({"SET", "a/s" + n, "theirs"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(client.call({"MULTI"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(client.call({"SET", "a/s" + n, "mine"}), "+QUEUED\r\n");
    BOOST_CHECK_EQUAL(client.call({"EXEC"}), "*-1\r\n");
    BOOST_CHECK_EQUAL(client.call({"GET", "a/s" + n}), bulk("theirs"));

    // Unchanged: it commits, writing the watched key itself.
    BOOST_CHECK_EQUAL(client.call({"WATCH", "a/v" + n, "z/v" + n}), "+OK\r\n");
    BOOST_CHECK_EQUAL(client.call({"MULTI"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(client.call({"GET", "a/v" + n}), "+QUEUED\r\n");
    BOOST_CHECK_EQUAL(client.call({"SET", "a/v" + n, "1"}), "+QUEUED\r\n");
    BOOST_CHECK_EQUAL(client.call({"EXEC"}), "*2\r\n$-1\r\n+OK\r\n");
    BOOST_CHECK_EQUAL(other.call({"GET", "a/v" + n}), bulk("1"));

    // UNWATCH forgets: a change after it does not abort.
    BOOST_CHECK_EQUAL(client.call({"WATCH", "a/u" + n}), "+OK\r\n");
    BOOST_CHECK_EQUAL(client.call({"UNWATCH"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(other.call({"SET", "a/u" + n, "theirs"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(client.call({"MULTI"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(client.call({"SET", "z/u" + n, "mine"}), "+QUEUED\r\n");
    BOOST_CHECK_EQUAL(client.call({"EXEC"}), "*1\r\n+OK\r\n");

    // A read-only EXEC, or an empty one, fails too when a watched key
    // changed, as Redis's does (redis-py's test_watch_failure and
    // test_watch_failure_in_empty_transaction), including a watched
    // key the MULTI never names and one on the other shard.
    BOOST_CHECK_EQUAL(client.call({"WATCH", "a/r" + n, "z/r" + n}), "+OK\r\n");
    BOOST_CHECK_EQUAL(other.call({"SET", "z/r" + n, "later"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(client.call({"MULTI"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(client.call({"GET", "a/r" + n}), "+QUEUED\r\n");
    BOOST_CHECK_EQUAL(client.call({"EXEC"}), "*-1\r\n");
    BOOST_CHECK_EQUAL(client.call({"WATCH", "a/r" + n}), "+OK\r\n");
    BOOST_CHECK_EQUAL(other.call({"SET", "a/r" + n, "later"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(client.call({"MULTI"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(client.call({"EXEC"}), "*-1\r\n");
    // Unchanged, a read-only EXEC reads as of the WATCH and commits,
    // and its validation leaves no lock behind for a writer to meet.
    BOOST_CHECK_EQUAL(client.call({"WATCH", "a/r" + n, "z/r" + n}), "+OK\r\n");
    BOOST_CHECK_EQUAL(client.call({"MULTI"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(client.call({"GET", "a/r" + n}), "+QUEUED\r\n");
    BOOST_CHECK_EQUAL(client.call({"EXEC"}), "*1\r\n" + bulk("later"));
    BOOST_CHECK_EQUAL(client.call({"WATCH", "a/r" + n}), "+OK\r\n");
    BOOST_CHECK_EQUAL(client.call({"MULTI"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(client.call({"EXEC"}), "*0\r\n");
    const auto before_write = std::chrono::steady_clock::now();
    BOOST_CHECK_EQUAL(other.call({"DEL", "a/r" + n}), ":1\r\n");
    BOOST_CHECK_EQUAL(other.call({"DEL", "z/r" + n}), ":1\r\n");
    BOOST_CHECK_LT(std::chrono::steady_clock::now() - before_write, std::chrono::seconds{2});

    // Not inside MULTI.
    BOOST_CHECK_EQUAL(client.call({"MULTI"}), "+OK\r\n");
    BOOST_CHECK(starts_with(client.call({"WATCH", "a/x"}), "-ERR"));
    BOOST_CHECK(starts_with(client.call({"EXEC"}), "-EXECABORT"));
}

BOOST_AUTO_TEST_CASE(watch_aborts_an_exec_when_a_watched_key_changed,
                     *boost::unit_test::timeout(180)) {
    cluster c;
    BOOST_REQUIRE(c.await_all_leaders(std::chrono::seconds{20}));
    for (node_id_t id = 1; id <= k_node_count; ++id) {
        const auto n = std::to_string(id);
        resp_client client(c.port(id));
        resp_client other(c.port((id % k_node_count) + 1));
        BOOST_REQUIRE_EQUAL(client.call({"AUTH", "ops", "ops-secret"}), "+OK\r\n");
        BOOST_REQUIRE_EQUAL(other.call({"AUTH", "ops", "ops-secret"}), "+OK\r\n");

        check_watch(client, other, n);
    }

    // The key scope applies to WATCH as to a read.
    resp_client farm(c.port(1));
    BOOST_REQUIRE_EQUAL(farm.call({"AUTH", "farm", "farm-secret"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(farm.call({"WATCH", "z/1"}), "-NOPERM No permissions to access a key\r\n");
    BOOST_CHECK_EQUAL(farm.call({"WATCH", "a/1"}), "+OK\r\n");
}

/// redis-general-data-types task 11: a typed write bumps the key's version,
/// so WATCH sees it, and an EXEC of typed commands reads and writes at its
/// snapshot like any other.
BOOST_AUTO_TEST_CASE(watch_covers_typed_values, *boost::unit_test::timeout(180)) {
    cluster c(gc_tuning{._mutable_values = true});
    BOOST_REQUIRE(c.await_all_leaders(std::chrono::seconds{20}));
    resp_client client(c.port(1));
    resp_client other(c.port(2));
    BOOST_REQUIRE_EQUAL(client.call({"AUTH", "ops", "ops-secret"}), "+OK\r\n");
    BOOST_REQUIRE_EQUAL(other.call({"AUTH", "ops", "ops-secret"}), "+OK\r\n");
    // The timestamp oracle's group holds no keys and never takes the gate:
    // STATUS leaves it out, and UPGRADE does not wait out its budget (four
    // command timeouts, 20 s here) for it.
    const auto started = std::chrono::steady_clock::now();
    BOOST_REQUIRE_EQUAL(client.call({"KYTHIRA.FORMAT", "UPGRADE", "3"}), "+OK\r\n");
    BOOST_CHECK_LT(std::chrono::steady_clock::now() - started, std::chrono::seconds{10});
    const auto status = client.call({"KYTHIRA.FORMAT", "STATUS"});
    BOOST_CHECK(status.find("gate=2") == std::string::npos);
    BOOST_CHECK(status.find("group:1:gate=3") != std::string::npos);
    BOOST_REQUIRE_EQUAL(client.call({"HSET", "a/h", "n", "1"}), ":1\r\n");
    // A collection is nil to MGET, as in Redis, in both isolation levels
    // (the differential replay found an empty string instead).
    BOOST_REQUIRE_EQUAL(client.call({"HSET", "a/mh", "f", "v"}), ":1\r\n");
    BOOST_REQUIRE_EQUAL(client.call({"RPUSH", "z/ml", "x"}), ":1\r\n");
    BOOST_REQUIRE_EQUAL(client.call({"SET", "a/ms", "1"}), "+OK\r\n");
    for (const char* level : {"serializable", "snapshot"}) {
        BOOST_CHECK_EQUAL(client.call({"KYTHIRA.ISOLATION", level}), "+OK\r\n");
        BOOST_CHECK_EQUAL(client.call({"MGET", "a/mh", "z/ml", "a/ms"}),
                          "*3\r\n$-1\r\n$-1\r\n" + bulk("1"));
    }

    // A field changed after the WATCH: a null array, nothing applied.
    BOOST_CHECK_EQUAL(client.call({"WATCH", "a/h"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(other.call({"HINCRBY", "a/h", "n", "10"}), ":11\r\n");
    BOOST_CHECK_EQUAL(client.call({"MULTI"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(client.call({"HINCRBY", "a/h", "n", "1"}), "+QUEUED\r\n");
    BOOST_CHECK_EQUAL(client.call({"RPUSH", "z/l", "x"}), "+QUEUED\r\n");
    BOOST_CHECK_EQUAL(client.call({"EXEC"}), "*-1\r\n");
    BOOST_CHECK_EQUAL(client.call({"HGET", "a/h", "n"}), bulk("11"));
    BOOST_CHECK_EQUAL(client.call({"EXISTS", "z/l"}), ":0\r\n");

    // Unchanged: the EXEC reads the watched hash and commits.
    BOOST_CHECK_EQUAL(client.call({"WATCH", "a/h"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(client.call({"MULTI"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(client.call({"HINCRBY", "a/h", "n", "1"}), "+QUEUED\r\n");
    BOOST_CHECK_EQUAL(client.call({"RPUSH", "z/l", "x"}), "+QUEUED\r\n");
    BOOST_CHECK_EQUAL(client.call({"EXEC"}), "*2\r\n:12\r\n:1\r\n");
    BOOST_CHECK_EQUAL(other.call({"LINDEX", "z/l", "0"}), bulk("x"));
}

/// The bulk strings of a reply, in order (a flat array of them).
auto bulks_of(const std::string& reply) -> std::vector<std::string> {
    std::vector<std::string> out;
    std::size_t pos = 0;
    while ((pos = reply.find('$', pos)) != std::string::npos) {
        const auto eol = reply.find("\r\n", pos);
        const auto len = std::stol(reply.substr(pos + 1, eol - pos - 1));
        if (len < 0) {
            pos = eol + 2;
            continue;
        }
        out.push_back(reply.substr(eol + 2, static_cast<std::size_t>(len)));
        pos = eol + 2 + static_cast<std::size_t>(len) + 2;
    }
    return out;
}

/// The bank workload over hashes (redis-general-data-types task 11): each
/// transfer is a MULTI of two HINCRBYs on fields of hashes in different
/// groups, evaluated against the transaction's snapshot and committed as
/// the resulting hashes. First committer wins, so a transfer that lost a
/// race aborts and is retried; a MULTI reading both hashes always sums to
/// the total.
BOOST_AUTO_TEST_CASE(hash_bank_keeps_its_total, *boost::unit_test::timeout(300)) {
    cluster c(gc_tuning{._mutable_values = true});
    BOOST_REQUIRE(c.await_all_leaders(std::chrono::seconds{20}));
    const std::vector<std::string> keys{"a/bank", "z/bank"};
    constexpr int k_fields = 4;
    constexpr long k_each = 100;
    const long total = static_cast<long>(keys.size()) * k_fields * k_each;
    {
        resp_client seed(c.port(1));
        BOOST_REQUIRE_EQUAL(seed.call({"AUTH", "ops", "ops-secret"}), "+OK\r\n");
        BOOST_REQUIRE_EQUAL(seed.call({"KYTHIRA.FORMAT", "UPGRADE", "3"}), "+OK\r\n");
        for (const auto& k : keys) {
            std::vector<std::string> hset{"HSET", k};
            for (int f = 0; f < k_fields; ++f) {
                hset.push_back("f" + std::to_string(f));
                hset.push_back(std::to_string(k_each));
            }
            BOOST_REQUIRE_EQUAL(seed.call(hset), ":" + std::to_string(k_fields) + "\r\n");
        }
    }
    const auto sum_of = [](const std::string& reply) {
        long sum = 0;
        const auto b = bulks_of(reply);
        for (std::size_t i = 1; i < b.size(); i += 2) {
            sum += std::stol(b[i]);
        }
        return sum;
    };
    std::atomic<bool> stop{false};
    std::atomic<int> committed{0};
    std::atomic<int> aborted{0};
    std::atomic<int> reads{0};
    std::atomic<int> bad_reads{0};
    std::vector<std::thread> workers;
    for (node_id_t id = 1; id <= k_node_count; ++id) {
        workers.emplace_back([&, id] {
            resp_client w(c.port(id));
            if (w.call({"AUTH", "ops", "ops-secret"}) != "+OK\r\n") {
                return;
            }
            std::mt19937 rng(id);
            for (int i = 0; i < 25; ++i) {
                const auto& from = keys[rng() % keys.size()];
                const auto& to = keys[rng() % keys.size()];
                const auto ff = "f" + std::to_string(rng() % k_fields);
                const auto tf = "f" + std::to_string(rng() % k_fields);
                const auto amount = std::to_string(1 + rng() % 5);
                for (int attempt = 0; attempt < 50; ++attempt) {
                    (void)w.call({"MULTI"});
                    (void)w.call({"HINCRBY", from, ff, "-" + amount});
                    (void)w.call({"HINCRBY", to, tf, amount});
                    const auto reply = w.call({"EXEC"});
                    if (reply.starts_with("*2\r\n:")) {
                        ++committed;
                        break;
                    }
                    ++aborted;
                }
            }
        });
    }
    std::thread reader([&] {
        resp_client r(c.port(2));
        if (r.call({"AUTH", "ops", "ops-secret"}) != "+OK\r\n") {
            return;
        }
        while (!stop.load()) {
            (void)r.call({"MULTI"});
            (void)r.call({"HGETALL", keys[0]});
            (void)r.call({"HGETALL", keys[1]});
            const auto reply = r.call({"EXEC"});
            if (!reply.starts_with("*2\r\n")) {
                continue;
            }
            ++reads;
            if (sum_of(reply) != total) {
                ++bad_reads;
            }
        }
    });
    for (auto& t : workers) {
        t.join();
    }
    stop = true;
    reader.join();
    BOOST_TEST_MESSAGE("committed " << committed.load() << ", aborted " << aborted.load()
                                    << ", reads " << reads.load());
    BOOST_CHECK_EQUAL(committed.load(), 25 * static_cast<int>(k_node_count));
    BOOST_CHECK_GT(reads.load(), 0);
    BOOST_CHECK_EQUAL(bad_reads.load(), 0);
    resp_client check(c.port(3));
    BOOST_REQUIRE_EQUAL(check.call({"AUTH", "ops", "ops-secret"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(
        sum_of(check.call({"HGETALL", keys[0]})) + sum_of(check.call({"HGETALL", keys[1]})), total);
}

/// Plain read-modify-write commands lose nothing beside snapshot
/// transactions on the same keys. One connection applies a stream of
/// `HSET key w i` and `RPUSH list wi` in order, as a replication link does
/// (redis-migration-tooling), while another runs cross-shard `EXEC`s that
/// rewrite the same hashes' `x` field (each commit installs the whole
/// value it built at its start timestamp), a third reads them in snapshot
/// transactions, and garbage collection runs throughout. Every hash must
/// end with the stream's last `w` and every list with exactly the stream's
/// pushes, in order: a transaction that built its value before a plain
/// write and committed after it would drop that write.
BOOST_AUTO_TEST_CASE(plain_writes_survive_snapshot_transactions_on_the_same_keys,
                     *boost::unit_test::timeout(300)) {
    cluster c(gc_tuning{._lifetime = std::chrono::milliseconds{500},
                        ._interval = std::chrono::milliseconds{200},
                        ._mutable_values = true});
    BOOST_REQUIRE(c.await_all_leaders(std::chrono::seconds{20}));
    constexpr int k_keys = 3;
    constexpr int k_writes = 600;
    const auto hash = [](char side, int k) {
        return std::string(1, side) + "/h" + std::to_string(k);
    };
    const auto list = [](char side, int k) {
        return std::string(1, side) + "/l" + std::to_string(k);
    };
    {
        resp_client seed(c.port(1));
        BOOST_REQUIRE_EQUAL(seed.call({"AUTH", "ops", "ops-secret"}), "+OK\r\n");
        BOOST_REQUIRE_EQUAL(seed.call({"KYTHIRA.FORMAT", "UPGRADE", "3"}), "+OK\r\n");
    }
    std::atomic<bool> stop{false};
    std::atomic<int> execs{0};
    std::atomic<int> reads{0};
    std::thread txns([&] {
        resp_client t(c.port(3));
        if (t.call({"AUTH", "ops", "ops-secret"}) != "+OK\r\n") {
            return;
        }
        for (int i = 0; !stop.load(); ++i) {
            const auto k = i % k_keys;
            (void)t.call({"MULTI"});
            (void)t.call({"HSET", hash('a', k), "x", std::to_string(i)});
            (void)t.call({"HSET", hash('z', k), "x", std::to_string(i)});
            if (t.call({"EXEC"}).starts_with("*2\r\n")) {
                ++execs;
            }
        }
    });
    std::thread reader([&] {
        resp_client r(c.port(1));
        if (r.call({"AUTH", "ops", "ops-secret"}) != "+OK\r\n") {
            return;
        }
        for (int i = 0; !stop.load(); ++i) {
            const auto k = i % k_keys;
            (void)r.call({"MULTI"});
            (void)r.call({"HGETALL", hash('a', k)});
            (void)r.call({"LRANGE", list('z', k), "0", "-1"});
            if (r.call({"EXEC"}).starts_with("*2\r\n")) {
                ++reads;
            }
        }
    });
    // The stream, through a gateway that may lead neither shard nor the
    // oracle. A command refused with a retry hint is sent again, as the
    // replication job does; any other refusal fails the test.
    std::map<std::string, std::vector<std::string>> lists;
    std::map<std::string, std::string> last_w;
    {
        resp_client w(c.port(2));
        BOOST_REQUIRE_EQUAL(w.call({"AUTH", "ops", "ops-secret"}), "+OK\r\n");
        const auto send = [&](const std::vector<std::string>& argv) {
            std::string reply;
            for (int attempt = 0; attempt < 50; ++attempt) {
                reply = w.call(argv);
                if (!reply.starts_with("-") || reply.find("retry") == std::string::npos) {
                    break;
                }
                std::this_thread::sleep_for(std::chrono::milliseconds{20});
            }
            BOOST_REQUIRE_MESSAGE(reply.starts_with(":"),
                                  argv[0] << " " << argv[1] << ": " << reply);
        };
        for (int i = 0; i < k_writes; ++i) {
            const char side = i % 2 == 0 ? 'a' : 'z';
            const auto k = (i / 2) % k_keys;
            const auto v = std::to_string(i);
            send({"HSET", hash(side, k), "w", v});
            last_w[hash(side, k)] = v;
            send({"RPUSH", list(side, k), "w" + v});
            lists[list(side, k)].push_back("w" + v);
        }
    }
    stop = true;
    txns.join();
    reader.join();
    BOOST_TEST_MESSAGE("execs " << execs.load() << ", snapshot reads " << reads.load());
    BOOST_CHECK_GT(execs.load(), 0);
    resp_client check(c.port(1));
    BOOST_REQUIRE_EQUAL(check.call({"AUTH", "ops", "ops-secret"}), "+OK\r\n");
    for (const auto& [key, v] : last_w) {
        BOOST_CHECK_EQUAL(check.call({"HGET", key, "w"}), bulk(v));
    }
    for (const auto& [key, items] : lists) {
        BOOST_CHECK(bulks_of(check.call({"LRANGE", key, "0", "-1"})) == items);
    }
}

/// Versions waiting for garbage collection do not count against the
/// eviction budget. Each plain RPUSH here commits at a new oracle
/// timestamp, so the list keeps a version per push until the safe point
/// passes it (ten minutes by default). Counted whole per version, 200
/// pushes of 100 bytes measure about 2.3 MB against a list of 23 KB, and a
/// 256 KB budget had the leader evict the list, and evict it again on every
/// pass while its tombstone freed nothing. Over the default gigabyte, the
/// hot lists and hashes of the migration paths case
/// layers_split_and_merge_under_replication_both_ways were evicted the same
/// way mid-run (December 27, 2026). Live values over the budget are still
/// evicted.
BOOST_AUTO_TEST_CASE(versions_waiting_for_collection_are_not_evicted,
                     *boost::unit_test::timeout(240)) {
    cluster c(gc_tuning{._mutable_values = true, ._max_shard_bytes = 256 * 1024});
    BOOST_REQUIRE(c.await_all_leaders(std::chrono::seconds{20}));
    resp_client w(c.port(1));
    BOOST_REQUIRE_EQUAL(w.call({"AUTH", "ops", "ops-secret"}), "+OK\r\n");
    BOOST_REQUIRE_EQUAL(w.call({"KYTHIRA.FORMAT", "UPGRADE", "3"}), "+OK\r\n");
    const std::string element(100, 'e');
    constexpr int k_pushes = 200;
    const auto send = [&](const std::vector<std::string>& argv) {
        std::string reply;
        for (int attempt = 0; attempt < 50; ++attempt) {
            reply = w.call(argv);
            if (!reply.starts_with("-") || reply.find("retry") == std::string::npos) {
                break;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds{20});
        }
        return reply;
    };
    const auto maintain = [&] {
        for (int pass = 0; pass < 3; ++pass) {
            for (node_id_t id = 1; id <= k_node_count; ++id) {
                (void)c.gateway(id).run_maintenance();
            }
        }
    };
    const auto evictions = [&] {
        std::uint64_t n = 0;
        for (node_id_t id = 1; id <= k_node_count; ++id) {
            n += c.gateway(id).stats()._evictions.load();
        }
        return n;
    };
    for (int i = 0; i < k_pushes; ++i) {
        BOOST_REQUIRE_EQUAL(send({"RPUSH", "a/hot", element}),
                            ":" + std::to_string(i + 1) + "\r\n");
        if (i % 50 == 49) {
            maintain();
        }
    }
    maintain();
    BOOST_TEST(evictions() == 0U);
    BOOST_TEST(w.call({"LLEN", "a/hot"}) == ":" + std::to_string(k_pushes) + "\r\n");

    // Live values over the budget: the leader still evicts.
    const std::string big(100 * 1024, 'b');
    for (int i = 0; i < 4; ++i) {
        BOOST_REQUIRE_EQUAL(send({"SET", "a/big" + std::to_string(i), big}), "+OK\r\n");
    }
    maintain();
    BOOST_TEST(evictions() > 0U);
}

/// Cross-shard scripts never lose an update (task 27, Requirement 28.5):
/// each run reads two counters in different groups and writes each plus
/// one. Under serializable a run whose reads changed before its commit
/// aborts and re-runs from the start, so every counter ends at exactly
/// the number of runs that answered.
BOOST_AUTO_TEST_CASE(cross_shard_scripts_never_lose_an_update, *boost::unit_test::timeout(300)) {
    cluster c(gc_tuning{._mutable_values = true});
    BOOST_REQUIRE(c.await_all_leaders(std::chrono::seconds{20}));
    {
        resp_client seed(c.port(1));
        BOOST_REQUIRE_EQUAL(seed.call({"AUTH", "ops", "ops-secret"}), "+OK\r\n");
        BOOST_REQUIRE_EQUAL(seed.call({"KYTHIRA.FORMAT", "UPGRADE", "3"}), "+OK\r\n");
    }
    const std::string script =
        "local a = tonumber(redis.call('GET', KEYS[1]) or '0') "
        "local b = tonumber(redis.call('GET', KEYS[2]) or '0') "
        "redis.call('SET', KEYS[1], a + 1) "
        "redis.call('SET', KEYS[2], b + 1) "
        "return a + 1";
    constexpr int k_runs = 15;
    std::atomic<int> done{0};
    std::atomic<int> refused{0};
    std::vector<std::thread> workers;
    for (node_id_t id = 1; id <= k_node_count; ++id) {
        workers.emplace_back([&, id] {
            resp_client w(c.port(id));
            if (w.call({"AUTH", "ops", "ops-secret"}) != "+OK\r\n") {
                return;
            }
            for (int i = 0; i < k_runs; ++i) {
                for (int attempt = 0; attempt < 50; ++attempt) {
                    const auto reply = w.call({"EVAL", script, "2", "a/count", "z/count"});
                    if (reply.starts_with(":")) {
                        ++done;
                        break;
                    }
                    ++refused;
                }
            }
        });
    }
    for (auto& t : workers) {
        t.join();
    }
    BOOST_TEST_MESSAGE("done " << done.load() << ", refused " << refused.load());
    const auto expected = std::to_string(k_runs * static_cast<int>(k_node_count));
    BOOST_CHECK_EQUAL(done.load(), k_runs * static_cast<int>(k_node_count));
    resp_client check(c.port(2));
    BOOST_REQUIRE_EQUAL(check.call({"AUTH", "ops", "ops-secret"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(check.call({"GET", "a/count"}),
                      "$" + std::to_string(expected.size()) + "\r\n" + expected + "\r\n");
    BOOST_CHECK_EQUAL(check.call({"GET", "z/count"}),
                      "$" + std::to_string(expected.size()) + "\r\n" + expected + "\r\n");
}

/// Write skew over hashes (redis-general-data-types task 11): two doctors,
/// each on call in a hash in a different group. Each client WATCHes both,
/// reads both, sees two on call, and takes itself off. Under snapshot
/// isolation alone both would commit and leave nobody on call; the WATCH
/// makes each EXEC serializable from its WATCH, so the second fails.
BOOST_AUTO_TEST_CASE(watch_prevents_write_skew_over_hashes, *boost::unit_test::timeout(180)) {
    cluster c(gc_tuning{._mutable_values = true});
    BOOST_REQUIRE(c.await_all_leaders(std::chrono::seconds{20}));
    resp_client alice(c.port(1));
    resp_client bob(c.port(2));
    BOOST_REQUIRE_EQUAL(alice.call({"AUTH", "ops", "ops-secret"}), "+OK\r\n");
    BOOST_REQUIRE_EQUAL(bob.call({"AUTH", "ops", "ops-secret"}), "+OK\r\n");
    BOOST_REQUIRE_EQUAL(alice.call({"KYTHIRA.FORMAT", "UPGRADE", "3"}), "+OK\r\n");
    BOOST_REQUIRE_EQUAL(alice.call({"HSET", "a/oncall", "alice", "1"}), ":1\r\n");
    BOOST_REQUIRE_EQUAL(alice.call({"HSET", "z/oncall", "bob", "1"}), ":1\r\n");

    for (auto* doctor : {&alice, &bob}) {
        BOOST_CHECK_EQUAL(doctor->call({"WATCH", "a/oncall", "z/oncall"}), "+OK\r\n");
        BOOST_CHECK_EQUAL(doctor->call({"HGET", "a/oncall", "alice"}), bulk("1"));
        BOOST_CHECK_EQUAL(doctor->call({"HGET", "z/oncall", "bob"}), bulk("1"));
    }
    BOOST_CHECK_EQUAL(alice.call({"MULTI"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(alice.call({"HSET", "a/oncall", "alice", "0"}), "+QUEUED\r\n");
    BOOST_CHECK_EQUAL(alice.call({"EXEC"}), "*1\r\n:0\r\n");
    BOOST_CHECK_EQUAL(bob.call({"MULTI"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(bob.call({"HSET", "z/oncall", "bob", "0"}), "+QUEUED\r\n");
    BOOST_CHECK_EQUAL(bob.call({"EXEC"}), "*-1\r\n");
    BOOST_CHECK_EQUAL(bob.call({"HGET", "z/oncall", "bob"}), bulk("1"));
    BOOST_CHECK_EQUAL(bob.call({"HGET", "a/oncall", "alice"}), bulk("0"));
}

BOOST_AUTO_TEST_CASE(every_gateway_writes_and_reads_under_snapshot,
                     *boost::unit_test::timeout(180)) {
    cluster c;
    BOOST_REQUIRE(c.await_all_leaders(std::chrono::seconds{20}));
    for (node_id_t id = 1; id <= k_node_count; ++id) {
        const auto n = std::to_string(id);
        resp_client client(c.port(id));
        BOOST_REQUIRE_EQUAL(client.call({"AUTH", "ops", "ops-secret"}), "+OK\r\n");
        // A plain write takes a timestamp too, from whichever host leads
        // the oracle.
        BOOST_CHECK_EQUAL(client.call({"SET", "a/p" + n, "plain" + n}), "+OK\r\n");
        BOOST_CHECK_EQUAL(client.call({"MSET", "a/" + n, "left" + n, "z/" + n, "right" + n}),
                          "+OK\r\n");
        for (node_id_t other = 1; other <= k_node_count; ++other) {
            resp_client reader(c.port(other));
            BOOST_REQUIRE_EQUAL(reader.call({"AUTH", "ops", "ops-secret"}), "+OK\r\n");
            BOOST_CHECK_EQUAL(
                reader.call({"MGET", "a/" + n, "z/" + n, "a/p" + n, "a/none"}),
                "*4\r\n" + bulk("left" + n) + bulk("right" + n) + bulk("plain" + n) + "$-1\r\n");
            BOOST_CHECK_EQUAL(reader.call({"GET", "z/" + n}), bulk("right" + n));
        }
        BOOST_CHECK_EQUAL(client.call({"DEL", "a/" + n, "z/" + n, "a/none"}), ":2\r\n");
        BOOST_CHECK_EQUAL(client.call({"MGET", "a/" + n, "z/" + n}), "*2\r\n$-1\r\n$-1\r\n");
        BOOST_CHECK_EQUAL(client.call({"DEL", "a/p" + n}), ":1\r\n");
        BOOST_CHECK_EQUAL(client.call({"GET", "a/p" + n}), "$-1\r\n");
    }
    std::uint64_t committed = 0;
    for (node_id_t id = 1; id <= k_node_count; ++id) {
        committed += c.gateway(id).stats()._txn_committed.load();
        BOOST_CHECK_EQUAL(c.gateway(id).stats()._txn_unknown.load(), 0u);
    }
    BOOST_CHECK_GE(committed, 2 * k_node_count);
}

BOOST_AUTO_TEST_CASE(a_snapshot_mget_reads_one_point_in_time, *boost::unit_test::timeout(240)) {
    cluster c(gc_tuning{._mutable_values = true});
    BOOST_REQUIRE(c.await_all_leaders(std::chrono::seconds{20}));
    {
        resp_client seed(c.port(1));
        BOOST_REQUIRE_EQUAL(seed.call({"AUTH", "ops", "ops-secret"}), "+OK\r\n");
        BOOST_REQUIRE_EQUAL(seed.call({"MSET", "a/pair", "0", "z/pair", "0"}), "+OK\r\n");
    }
    // One writer keeps both halves equal, a new value per MSET; readers on
    // every gateway must never see the halves differ.
    std::atomic<bool> stop{false};
    std::atomic<int> writes{0};
    std::thread writer([&] {
        resp_client w(c.port(1));
        if (w.call({"AUTH", "ops", "ops-secret"}) != "+OK\r\n") {
            return;
        }
        for (int i = 1; !stop.load(); ++i) {
            const auto v = std::to_string(i);
            if (w.call({"MSET", "a/pair", v, "z/pair", v}) == "+OK\r\n") {
                ++writes;
            }
        }
    });
    int reads = 0;
    int torn = 0;
    const auto until = std::chrono::steady_clock::now() + std::chrono::seconds{6};
    while (std::chrono::steady_clock::now() < until) {
        for (node_id_t id = 1; id <= k_node_count; ++id) {
            resp_client reader(c.port(id));
            BOOST_REQUIRE_EQUAL(reader.call({"AUTH", "ops", "ops-secret"}), "+OK\r\n");
            const auto reply = reader.call({"MGET", "a/pair", "z/pair"});
            if (!starts_with(reply, "*2\r\n")) {
                continue;  // a retryable error under churn
            }
            ++reads;
            // Equal halves are two byte-identical items after the header.
            const auto items = reply.substr(4);
            if (items.size() % 2 != 0 ||
                items.substr(0, items.size() / 2) != items.substr(items.size() / 2)) {
                ++torn;
                BOOST_TEST_MESSAGE("torn snapshot read: " << reply);
            }
        }
    }
    stop = true;
    writer.join();
    BOOST_TEST_MESSAGE("reads " << reads << ", writes " << writes.load());
    BOOST_CHECK_GT(reads, 0);
    BOOST_CHECK_GT(writes.load(), 0);
    BOOST_CHECK_EQUAL(torn, 0);
}

BOOST_AUTO_TEST_CASE(kythira_txn_ts_and_readat_are_internal_and_one_hop,
                     *boost::unit_test::timeout(120)) {
    cluster c;
    BOOST_REQUIRE(c.await_all_leaders(std::chrono::seconds{20}));
    const auto oracle = c.leader_of(k_oracle);
    resp_client client(c.port(oracle));
    BOOST_REQUIRE_EQUAL(client.call({"AUTH", "ops", "ops-secret"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(client.call({"KYTHIRA.TXN", "TS", "1"}),
                      "-NOPERM KYTHIRA.TXN is internal to the gateways\r\n");

    resp_client internal(c.port(oracle));
    BOOST_REQUIRE_EQUAL(internal.call({"AUTH", "kythira-internal", "internal-secret"}), "+OK\r\n");
    const auto first = bulk_body(internal.call({"KYTHIRA.TXN", "TS", "4"}));
    BOOST_REQUIRE_EQUAL(first.size(), 16u);
    BOOST_CHECK_GT(be64(first.substr(0, 8)), 0u);
    BOOST_CHECK_GE(be64(first.substr(8)), 4u);
    const auto second = bulk_body(internal.call({"KYTHIRA.TXN", "TS", "1"}));
    BOOST_REQUIRE_EQUAL(second.size(), 16u);
    BOOST_CHECK_GE(be64(second.substr(0, 8)), be64(first.substr(0, 8)) + 4);
    BOOST_CHECK(starts_with(internal.call({"KYTHIRA.TXN", "TS", "0"}), "-ERR wrong arguments"));

    // Not the oracle's leader: the retry error, never a second hop.
    const auto follower = oracle == 1 ? 2 : 1;
    resp_client internal_follower(c.port(follower));
    BOOST_REQUIRE_EQUAL(internal_follower.call({"AUTH", "kythira-internal", "internal-secret"}),
                        "+OK\r\n");
    BOOST_CHECK_EQUAL(internal_follower.call({"KYTHIRA.TXN", "TS", "1"}),
                      "-ERR not the timestamp oracle's leader, retry\r\n");

    // READAT on the shard's leader: the version at or below the timestamp.
    resp_client writer(c.port(1));
    BOOST_REQUIRE_EQUAL(writer.call({"AUTH", "ops", "ops-secret"}), "+OK\r\n");
    BOOST_REQUIRE_EQUAL(writer.call({"SET", "a/v", "one"}), "+OK\r\n");
    const auto between = bulk_body(internal.call({"KYTHIRA.TXN", "TS", "1"}));
    BOOST_REQUIRE_EQUAL(between.size(), 16u);
    const auto ts = std::to_string(be64(between.substr(0, 8)));
    BOOST_REQUIRE_EQUAL(writer.call({"DEL", "a/v"}), ":1\r\n");
    const auto shard_leader = c.leader_of(1);
    resp_client at_leader(c.port(shard_leader));
    BOOST_REQUIRE_EQUAL(at_leader.call({"AUTH", "kythira-internal", "internal-secret"}), "+OK\r\n");
    // Present, then three bytes, then no intent, then the typed extension
    // (redis-general-data-types task 11): 'T', no deadline, a string.
    BOOST_CHECK_EQUAL(at_leader.call({"KYTHIRA.TXN", "READAT", ts, "a/v"}),
                      bulk(std::string("\1\0\0\0\3one\0T\0\0\0\0\0\0\0\0\0", 19)));
    const auto other = shard_leader == 1 ? 2 : 1;
    resp_client at_other(c.port(other));
    BOOST_REQUIRE_EQUAL(at_other.call({"AUTH", "kythira-internal", "internal-secret"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(at_other.call({"KYTHIRA.TXN", "READAT", ts, "a/v"}),
                      "-ERR shard has no reachable leader, retry\r\n");
}

BOOST_AUTO_TEST_CASE(a_read_below_the_safe_point_is_refused, *boost::unit_test::timeout(180)) {
    cluster c(gc_tuning{._lifetime = std::chrono::milliseconds{400},
                        ._interval = std::chrono::milliseconds{0}});
    BOOST_REQUIRE(c.await_all_leaders(std::chrono::seconds{20}));
    const auto oracle = c.leader_of(k_oracle);
    resp_client internal(c.port(oracle));
    BOOST_REQUIRE_EQUAL(internal.call({"AUTH", "kythira-internal", "internal-secret"}), "+OK\r\n");
    resp_client writer(c.port(1));
    BOOST_REQUIRE_EQUAL(writer.call({"AUTH", "ops", "ops-secret"}), "+OK\r\n");
    BOOST_REQUIRE_EQUAL(writer.call({"SET", "a/old", "1"}), "+OK\r\n");
    const auto taken = bulk_body(internal.call({"KYTHIRA.TXN", "TS", "1"}));
    BOOST_REQUIRE_EQUAL(taken.size(), 16u);
    const auto old_ts = be64(taken.substr(0, 8));

    // Keep writing until the shard's safe point passes the old timestamp.
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds{30};
    int i = 0;
    while (c.safe_point(1) <= old_ts && std::chrono::steady_clock::now() < deadline) {
        BOOST_REQUIRE_EQUAL(writer.call({"SET", "a/tick" + std::to_string(i++), "x"}), "+OK\r\n");
        std::this_thread::sleep_for(std::chrono::milliseconds{50});
    }
    const auto safe = c.safe_point(1);
    BOOST_REQUIRE_GT(safe, old_ts);

    // Over the internal hop: the too-old refusal with both timestamps.
    const auto shard_leader = c.leader_of(1);
    resp_client at_leader(c.port(shard_leader));
    BOOST_REQUIRE_EQUAL(at_leader.call({"AUTH", "kythira-internal", "internal-secret"}), "+OK\r\n");
    const auto refused = at_leader.call({"KYTHIRA.TXN", "READAT", std::to_string(old_ts), "a/old"});
    BOOST_CHECK(starts_with(refused, "-KYTHIRA.TOOOLD " + std::to_string(old_ts) + " "));

    // And at the client, through every gateway: a fresh snapshot still reads.
    for (node_id_t id = 1; id <= k_node_count; ++id) {
        resp_client reader(c.port(id));
        BOOST_REQUIRE_EQUAL(reader.call({"AUTH", "ops", "ops-secret"}), "+OK\r\n");
        BOOST_CHECK_EQUAL(reader.call({"MGET", "a/old", "z/none"}),
                          "*2\r\n" + bulk("1") + "$-1\r\n");
    }
}

BOOST_AUTO_TEST_SUITE_END()

// A gateway without the front end (.kiro/specs/redis-general-data-types/
// task 17) holds the watch token, the WATCH timestamp and keys, in the
// connection's state and sends it with every call, so the EXEC that follows
// validates from the WATCH on whichever front end runs it.
BOOST_AUTO_TEST_CASE(a_gateway_apart_carries_the_watch_token, *boost::unit_test::timeout(180)) {
    cluster c;
    BOOST_REQUIRE(c.await_all_leaders(std::chrono::seconds{20}));
    auto& gw = c.add_gateway();
    resp_client client(gw.port());
    resp_client other(c.port(1));
    BOOST_REQUIRE_EQUAL(client.call({"AUTH", "ops", "ops-secret"}), "+OK\r\n");
    BOOST_REQUIRE_EQUAL(other.call({"AUTH", "ops", "ops-secret"}), "+OK\r\n");
    redis_gateway_snapshot::check_watch(client, other, "gw");
    BOOST_CHECK_EQUAL(gw.stats()._front_end_lost.load(), 0u);
}
