// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

/// @file multi_raft_txn_test.cpp
/// @brief The transaction coordinator over three in-process hosts (task 6
///        of `.kiro/specs/multi-raft-transactions/`).
///
/// Three hosts, each with a replica of two shards split at "m", every shard
/// wrapping `test_key_value_state_machine` in `transactional_state_machine`.
/// A transaction that writes "apple" and "zebra" therefore spans both shards
/// and takes the two-phase path; one that writes "apple" and "banana" takes
/// the one-phase path.
///
/// The property that matters is all-or-nothing after resolution: the crash
/// cases stop the coordinator after every protocol step, as a process death
/// would, then let a second coordinator resolve what was left by reading
/// the keys under `read_committed_wait`. Either every write of the crashed
/// transaction is visible afterwards or none is, and which one follows from
/// where it stopped: before the commit point, none; after it, all.

#define BOOST_TEST_MODULE multi_raft_txn_test
#include <boost/test/unit_test.hpp>

#include "multi_raft_kv_workload.hpp"
#include "multi_raft_test_fabric.hpp"

#include <raft/console_logger.hpp>
#include <raft/future_default.hpp>
#include <raft/metrics.hpp>
#include <raft/multi_raft_impl.hpp>
#include <raft/multi_raft_txn_client.hpp>
#include <raft/persistence.hpp>
#include <raft/test_state_machine.hpp>
#include <raft/txn_coordinator.hpp>
#include <raft/txn_state_machine.hpp>

#if !defined(KYTHIRA_FUTURE_BACKEND_STDEXEC) && !defined(KYTHIRA_FUTURE_BACKEND_BOOST)
#include <folly/init/Init.h>
#endif

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#if !defined(KYTHIRA_FUTURE_BACKEND_STDEXEC) && !defined(KYTHIRA_FUTURE_BACKEND_BOOST)
namespace {
struct folly_init_fixture {
    folly_init_fixture() {
        int argc = 1;
        char* argv_data[] = {const_cast<char*>("multi_raft_txn_test"), nullptr};
        char** argv = argv_data;
        _init = std::make_unique<folly::Init>(&argc, &argv);
    }
    std::unique_ptr<folly::Init> _init;
};
}  // namespace
BOOST_GLOBAL_FIXTURE(folly_init_fixture);
#endif

BOOST_TEST_DONT_PRINT_LOG_VALUE(kythira::txn_outcome_kind)
BOOST_TEST_DONT_PRINT_LOG_VALUE(kythira::txn_abort_reason)
BOOST_TEST_DONT_PRINT_LOG_VALUE(kythira::txn_record_status)
BOOST_TEST_DONT_PRINT_LOG_VALUE(std::optional<std::string>)

namespace {

using kythira::hibernation_mode;
using kythira::multi_raft;
using kythira::multi_raft_config;
using kythira::shard_descriptor;
using kythira::shard_epoch;
using kythira::shard_range;
using kythira::txn_abort_reason;
using kythira::txn_id;
using kythira::txn_isolation;
using kythira::txn_outcome_kind;
using kythira::txn_record_status;
using kythira::txn_step;
using kythira::testing::fabric_client;
using kythira::testing::fabric_server;
using kythira::testing::kv_partitioner;
using kythira::testing::kv_put;
using kythira::testing::message_fabric;

using key_type = std::string;
using group_id_type = std::uint64_t;
using node_id_t = std::uint64_t;
using kv_sm = kythira::test_key_value_state_machine<std::uint64_t>;
using txn_sm = kythira::transactional_state_machine<kv_sm, key_type, kv_partitioner>;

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
    using state_machine_type = txn_sm;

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
using descriptor_type = shard_descriptor<group_id_type, key_type, std::uint64_t>;
using client_type = kythira::multi_raft_txn_client<host_types, key_type, group_id_type>;
using coordinator_type = kythira::transaction_coordinator<client_type, key_type>;

static_assert(kythira::txn_participant_client<client_type, key_type>);

constexpr node_id_t k_node_count = 3;

auto as_bytes(const std::string& s) -> std::vector<std::byte> {
    std::vector<std::byte> out;
    for (char c : s) {
        out.push_back(static_cast<std::byte>(c));
    }
    return out;
}

auto as_string(const std::optional<std::vector<std::byte>>& b) -> std::optional<std::string> {
    if (!b.has_value()) {
        return std::nullopt;
    }
    return std::string(reinterpret_cast<const char*>(b->data()), b->size());  // NOLINT
}

auto kv_value_of(const kv_sm& sm, const key_type& k) -> std::optional<std::vector<std::byte>> {
    auto v = sm.get_value(k);
    if (!v.has_value()) {
        return std::nullopt;
    }
    return as_bytes(*v);
}

/// Three hosts over one fabric, each driven by its own thread.
class cluster {
public:
    using tweak_fn = std::function<void(config_type&)>;

    /// `tweak` adjusts every host's config before it is built; the resolver
    /// cases shorten its interval and retention with it.
    explicit cluster(const tweak_fn& tweak = {}) {
        const std::vector<node_id_t> voters{1, 2, 3};
        for (node_id_t id = 1; id <= k_node_count; ++id) {
            auto cfg = make_config(id);
            if (tweak) {
                tweak(cfg);
            }
            _hosts.push_back(std::make_unique<host_type>(std::move(cfg)));
            _hosts.back()->create_group(descriptor_type{
                ._group_id = 1,
                ._range = shard_range<key_type>{._start = std::nullopt, ._end = key_type{"m"}},
                ._epoch = shard_epoch{},
                ._voters = voters});
            _hosts.back()->create_group(descriptor_type{
                ._group_id = 2,
                ._range = shard_range<key_type>{._start = key_type{"m"}, ._end = std::nullopt},
                ._epoch = shard_epoch{},
                ._voters = voters});
        }
        for (auto& h : _hosts) {
            h->start();
        }
        _running = true;
        for (auto& h : _hosts) {
            _drivers.emplace_back([this, host = h.get()] {
                while (_running.load()) {
                    host->tick();
                    std::this_thread::sleep_for(std::chrono::milliseconds{5});
                }
            });
        }
        std::vector<host_type*> raw;
        for (auto& h : _hosts) {
            raw.push_back(h.get());
        }
        _client = std::make_unique<client_type>(std::move(raw), kv_value_of);
        // A resolver whose host does not lead the primary's shard reaches it
        // through the client, as a deployment's own RPC client would.
        for (auto& h : _hosts) {
            h->set_txn_forwarder([this](const std::vector<key_type>& keys,
                                        const std::vector<std::byte>& env,
                                        std::chrono::milliseconds timeout) {
                return _client->send(keys, env, timeout).get();
            });
        }
    }

    ~cluster() {
        _running = false;
        for (auto& t : _drivers) {
            t.join();
        }
        for (auto& h : _hosts) {
            h->stop();
        }
    }

    cluster(const cluster&) = delete;
    auto operator=(const cluster&) -> cluster& = delete;

    [[nodiscard]] auto client() -> client_type& { return *_client; }

    auto await_leaders() -> bool {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds{10};
        while (std::chrono::steady_clock::now() < deadline) {
            if (has_leader(1) && has_leader(2)) {
                return true;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds{20});
        }
        return false;
    }

    /// The committed value of `key` on its shard's leader.
    [[nodiscard]] auto value(const key_type& key) -> std::optional<std::string> {
        return as_string(_client->read(key, std::chrono::seconds{2})._value);
    }

    [[nodiscard]] auto intent_on(const key_type& key) -> bool {
        return _client->read(key, std::chrono::seconds{2})._intent.has_value();
    }

    /// Every host's resolver counts, summed.
    [[nodiscard]] auto resolver_stats() -> host_type::txn_resolver_counts {
        host_type::txn_resolver_counts sum;
        for (auto& h : _hosts) {
            const auto s = h->txn_resolver_stats();
            sum._passes += s._passes;
            sum._committed += s._committed;
            sum._aborted += s._aborted;
            sum._pending += s._pending;
            sum._unreachable += s._unreachable;
            sum._cleaned += s._cleaned;
        }
        return sum;
    }

    /// Whether the leader of `group` remembers any finished transaction.
    [[nodiscard]] auto remembers_finished(group_id_type group) -> bool {
        for (auto& h : _hosts) {
            auto* n = h->group_node(group);
            if (n == nullptr) {
                continue;
            }
            const auto seen = n->with_leader_state_machine(
                [](txn_sm& sm) { return !sm.finished_transactions().empty(); });
            if (seen.has_value()) {
                return *seen;
            }
        }
        return true;  // no settled leader yet: assume it does
    }

private:
    auto has_leader(group_id_type g) -> bool {
        for (auto& h : _hosts) {
            auto* n = h->group_node(g);
            if (n != nullptr && n->is_leader()) {
                return true;
            }
        }
        return false;
    }

    auto make_config(node_id_t id) -> config_type {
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
        cfg.partitioner = kythira::make_partitioner<key_type>(kv_partitioner{});
        return cfg;
    }

    message_fabric _fabric{8};
    std::vector<std::unique_ptr<host_type>> _hosts;
    std::vector<std::thread> _drivers;
    std::atomic<bool> _running{false};
    std::unique_ptr<client_type> _client;
};

/// Short TTL, so the crash cases resolve in test time.
auto fast_options(txn_isolation isolation = txn_isolation::read_committed) -> kythira::txn_options {
    kythira::txn_options o;
    o.isolation = isolation;
    o.lock_ttl = std::chrono::milliseconds{300};
    o.timeout = std::chrono::seconds{5};
    return o;
}

struct coordinator_crashed : std::runtime_error {
    coordinator_crashed() : std::runtime_error("coordinator crashed") {}
};

/// A client whose routing is stale until its first repair: every key
/// resolves to shard 1, as if the split at "m" had not yet been seen.
class stale_route_client {
public:
    using group_id_type = ::group_id_type;

    explicit stale_route_client(client_type& inner) : _inner(inner) {}

    [[nodiscard]] auto resolve(const key_type& key) -> std::optional<group_id_type> {
        if (!_repaired) {
            return group_id_type{1};
        }
        return _inner.resolve(key);
    }
    [[nodiscard]] auto send(const std::vector<key_type>& keys, const std::vector<std::byte>& env,
                            std::chrono::milliseconds timeout) -> client_type::send_future {
        return _inner.send(keys, env, timeout);
    }
    [[nodiscard]] auto refresh(std::exception_ptr error) -> bool {
        const bool ok = _inner.refresh(std::move(error));
        if (ok) {
            _repaired = true;
            ++_repairs;
        }
        return ok;
    }
    [[nodiscard]] auto read(const key_type& key, std::chrono::milliseconds timeout)
        -> kythira::txn_read_result<key_type> {
        return _inner.read(key, timeout);
    }
    [[nodiscard]] auto now_ms() const -> std::uint64_t { return _inner.now_ms(); }

    [[nodiscard]] auto repairs() const -> int { return _repairs; }

private:
    client_type& _inner;
    bool _repaired = false;
    int _repairs = 0;
};

static_assert(kythira::txn_participant_client<stale_route_client, key_type>);

/// A client that reads in batches (`txn_batch_read_client`), counting its
/// batched and its single-key reads.
class batch_counting_client {
public:
    using group_id_type = ::group_id_type;

    explicit batch_counting_client(client_type& inner) : _inner(inner) {}

    [[nodiscard]] auto resolve(const key_type& key) -> std::optional<group_id_type> {
        return _inner.resolve(key);
    }
    [[nodiscard]] auto send(const std::vector<key_type>& keys, const std::vector<std::byte>& env,
                            std::chrono::milliseconds timeout) -> client_type::send_future {
        return _inner.send(keys, env, timeout);
    }
    [[nodiscard]] auto refresh(std::exception_ptr error) -> bool {
        return _inner.refresh(std::move(error));
    }
    [[nodiscard]] auto read(const key_type& key, std::chrono::milliseconds timeout)
        -> kythira::txn_read_result<key_type> {
        ++_single_reads;
        return _inner.read(key, timeout);
    }
    [[nodiscard]] auto read_many(const std::vector<key_type>& keys,
                                 std::chrono::milliseconds timeout)
        -> std::vector<kythira::txn_read_result<key_type>> {
        ++_batches;
        std::vector<kythira::txn_read_result<key_type>> out;
        for (const auto& k : keys) {
            out.push_back(_inner.read(k, timeout));
        }
        return out;
    }
    [[nodiscard]] auto now_ms() const -> std::uint64_t { return _inner.now_ms(); }

    int _batches = 0;
    int _single_reads = 0;

private:
    client_type& _inner;
};

static_assert(kythira::txn_batch_read_client<batch_counting_client, key_type>);
static_assert(!kythira::txn_batch_read_client<stale_route_client, key_type>);

/// Commits apple and zebra under a crash after prepare, leaving an intent on
/// each whose TTL is `ttl`.
auto leave_intents(cluster& c, std::chrono::milliseconds ttl) -> void {
    kythira::txn_options o = fast_options();
    o.lock_ttl = ttl;
    kythira::transaction_coordinator<client_type, key_type> writer(c.client(), o);
    writer.set_crash_hook([](txn_step s) {
        if (s == txn_step::prepared) {
            throw coordinator_crashed{};
        }
    });
    writer.begin();
    writer.put("apple", kv_put("apple", "new"));
    writer.put("zebra", kv_put("zebra", "new"));
    BOOST_CHECK_THROW(writer.commit(), coordinator_crashed);
}

}  // namespace

BOOST_AUTO_TEST_SUITE(multi_raft_txn)

BOOST_AUTO_TEST_CASE(a_single_shard_transaction_commits_in_one_phase,
                     *boost::unit_test::timeout(60)) {
    cluster c;
    BOOST_REQUIRE(c.await_leaders());
    coordinator_type txn(c.client(), fast_options());
    txn.begin();
    txn.put("apple", kv_put("apple", "1"));
    txn.put("banana", kv_put("banana", "2"));
    const auto out = txn.commit();
    BOOST_TEST(out._kind == txn_outcome_kind::committed);
    BOOST_TEST(!out._primary.has_value());  // no primary: one entry, one shard
    BOOST_TEST(c.value("apple") == std::optional<std::string>("1"));
    BOOST_TEST(c.value("banana") == std::optional<std::string>("2"));
    BOOST_TEST(!c.intent_on("apple"));
}

BOOST_AUTO_TEST_CASE(a_cross_shard_transaction_commits_on_both_shards,
                     *boost::unit_test::timeout(60)) {
    cluster c;
    BOOST_REQUIRE(c.await_leaders());
    coordinator_type txn(c.client(), fast_options());
    const auto id = txn.begin();
    txn.put("apple", kv_put("apple", "a"));
    txn.put("banana", kv_put("banana", "b"));
    txn.put("zebra", kv_put("zebra", "z"));
    const auto out = txn.commit();
    txn.drain();
    BOOST_TEST(out._kind == txn_outcome_kind::committed);
    // The largest group is shard 1 (apple, banana); its smallest key leads.
    BOOST_TEST(out._primary == std::optional<std::string>("apple"));
    BOOST_TEST(c.value("apple") == std::optional<std::string>("a"));
    BOOST_TEST(c.value("banana") == std::optional<std::string>("b"));
    BOOST_TEST(c.value("zebra") == std::optional<std::string>("z"));
    BOOST_TEST(!c.intent_on("zebra"));
    BOOST_TEST(txn.transaction_status(id, "apple") == txn_record_status::committed);
}

BOOST_AUTO_TEST_CASE(a_stale_route_is_repaired_and_the_keys_re_partitioned,
                     *boost::unit_test::timeout(60)) {
    cluster c;
    BOOST_REQUIRE(c.await_leaders());
    stale_route_client stale(c.client());
    kythira::transaction_coordinator<stale_route_client, key_type> txn(stale, fast_options());
    txn.begin();
    txn.put("apple", kv_put("apple", "a"));
    txn.put("zebra", kv_put("zebra", "z"));
    // The stale map puts both keys on shard 1, so the coordinator tries one
    // phase there; shard 1 refuses "zebra", the client repairs, and the
    // transaction goes again over two shards.
    const auto out = txn.commit();
    txn.drain();
    BOOST_TEST(out._kind == txn_outcome_kind::committed);
    BOOST_TEST(stale.repairs() >= 1);
    BOOST_TEST(out._primary.has_value());
    BOOST_TEST(c.value("apple") == std::optional<std::string>("a"));
    BOOST_TEST(c.value("zebra") == std::optional<std::string>("z"));
    BOOST_TEST(!c.intent_on("apple"));
    BOOST_TEST(!c.intent_on("zebra"));
}

BOOST_AUTO_TEST_CASE(a_conflict_aborts_and_leaves_nothing_behind, *boost::unit_test::timeout(60)) {
    cluster c;
    BOOST_REQUIRE(c.await_leaders());
    // Another transaction holds "zebra": prepared, never committed. A long
    // TTL, so the resolver leaves the lock alone while the test runs.
    kythira::txn_options held = fast_options();
    held.lock_ttl = std::chrono::seconds{30};
    coordinator_type holder(c.client(), held);
    holder.set_crash_hook([](txn_step s) {
        if (s == txn_step::prepared) {
            throw coordinator_crashed{};
        }
    });
    holder.begin();
    holder.put("mango", kv_put("mango", "h"));
    holder.put("zebra", kv_put("zebra", "h"));
    holder.put("apple", kv_put("apple", "h"));
    BOOST_CHECK_THROW(holder.commit(), coordinator_crashed);
    BOOST_REQUIRE(c.intent_on("zebra"));

    kythira::txn_options opts = fast_options();
    opts.lock_ttl = std::chrono::seconds{30};
    coordinator_type txn(c.client(), opts);
    txn.begin();
    txn.put("banana", kv_put("banana", "x"));
    txn.put("zebra", kv_put("zebra", "x"));
    const auto out = txn.commit();
    txn.drain();
    BOOST_TEST(out._kind == txn_outcome_kind::aborted);
    BOOST_TEST(out._reason == txn_abort_reason::write_conflict);
    BOOST_TEST(out._conflict_key == std::optional<std::string>("zebra"));
    // Its own prepare on the other shard was rolled back.
    BOOST_TEST(!c.value("banana").has_value());
    BOOST_TEST(!c.intent_on("banana"));
}

BOOST_AUTO_TEST_CASE(read_committed_never_sees_an_intent_and_never_waits,
                     *boost::unit_test::timeout(60)) {
    cluster c;
    BOOST_REQUIRE(c.await_leaders());
    {
        coordinator_type setup(c.client(), fast_options());
        setup.begin();
        setup.put("apple", kv_put("apple", "old"));
        BOOST_REQUIRE(setup.commit()._kind == txn_outcome_kind::committed);
    }
    kythira::txn_options long_ttl = fast_options();
    long_ttl.lock_ttl = std::chrono::seconds{30};
    coordinator_type writer(c.client(), long_ttl);
    writer.set_crash_hook([](txn_step s) {
        if (s == txn_step::prepared) {
            throw coordinator_crashed{};
        }
    });
    writer.begin();
    writer.put("apple", kv_put("apple", "new"));
    writer.put("zebra", kv_put("zebra", "new"));
    BOOST_CHECK_THROW(writer.commit(), coordinator_crashed);

    coordinator_type reader(c.client(), fast_options(txn_isolation::read_committed));
    reader.begin();
    const auto started = std::chrono::steady_clock::now();
    BOOST_TEST(as_string(reader.get("apple")) == std::optional<std::string>("old"));
    BOOST_CHECK(std::chrono::steady_clock::now() - started < std::chrono::seconds{1});
    reader.rollback();
}

BOOST_AUTO_TEST_CASE(read_committed_wait_resolves_an_expired_intent,
                     *boost::unit_test::timeout(60)) {
    cluster c;
    BOOST_REQUIRE(c.await_leaders());
    coordinator_type writer(c.client(), fast_options());
    writer.set_crash_hook([](txn_step s) {
        if (s == txn_step::prepared) {
            throw coordinator_crashed{};
        }
    });
    const auto id = writer.begin();
    writer.put("apple", kv_put("apple", "lost"));
    writer.put("zebra", kv_put("zebra", "lost"));
    BOOST_CHECK_THROW(writer.commit(), coordinator_crashed);
    BOOST_REQUIRE(c.intent_on("zebra"));

    coordinator_type reader(c.client(), fast_options(txn_isolation::read_committed_wait));
    reader.begin();
    // Waits out the 300 ms TTL, resolves, then reads the committed value:
    // the crashed transaction never reached its commit point, so none.
    BOOST_TEST(!reader.get("zebra").has_value());
    reader.rollback();
    BOOST_TEST(!c.intent_on("zebra"));
    BOOST_TEST(reader.transaction_status(id, "apple") == txn_record_status::aborted);
}

BOOST_AUTO_TEST_CASE(every_crash_point_is_all_or_nothing_after_resolution,
                     *boost::unit_test::timeout(240)) {
    for (const auto step : {txn_step::prepares_sent, txn_step::prepared,
                            txn_step::primary_committed, txn_step::secondaries_sent}) {
        BOOST_TEST_CONTEXT("crash after step " << static_cast<int>(step)) {
            cluster c;
            BOOST_REQUIRE(c.await_leaders());
            coordinator_type writer(c.client(), fast_options());
            writer.set_crash_hook([step](txn_step s) {
                if (s == step) {
                    throw coordinator_crashed{};
                }
            });
            writer.begin();
            writer.put("apple", kv_put("apple", "v"));
            writer.put("mango", kv_put("mango", "v"));
            writer.put("zebra", kv_put("zebra", "v"));
            BOOST_CHECK_THROW(writer.commit(), coordinator_crashed);
            writer.drain();

            // Resolution: a second coordinator reads every key, waiting out
            // and resolving whatever the first left locked.
            coordinator_type reader(c.client(), fast_options(txn_isolation::read_committed_wait));
            reader.begin();
            std::vector<std::optional<std::string>> seen;
            for (const auto* k : {"apple", "mango", "zebra"}) {
                seen.push_back(as_string(reader.get(k)));
            }
            reader.rollback();

            const bool committed =
                step == txn_step::primary_committed || step == txn_step::secondaries_sent;
            for (const auto& v : seen) {
                BOOST_TEST(v == (committed ? std::optional<std::string>("v") : std::nullopt));
            }
            for (const auto* k : {"apple", "mango", "zebra"}) {
                BOOST_TEST(!c.intent_on(k));
            }
        }
    }
}

/// The resolver cases: a 200 ms resolver interval, and no reader ever meets
/// the locks, so only the resolver can clear them.
constexpr auto k_resolver_interval = std::chrono::milliseconds{200};

auto fast_resolver(config_type& cfg) -> void {
    cfg.resolver_interval = k_resolver_interval;
}

/// Polls until no key in `keys` holds an intent; returns how long that took.
auto wait_for_no_intents(cluster& c, const std::vector<std::string>& keys,
                         std::chrono::steady_clock::time_point since,
                         std::chrono::milliseconds give_up)
    -> std::optional<std::chrono::milliseconds> {
    while (std::chrono::steady_clock::now() - since < give_up) {
        bool any = false;
        for (const auto& k : keys) {
            any = any || c.intent_on(k);
        }
        if (!any) {
            return std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - since);
        }
        std::this_thread::sleep_for(std::chrono::milliseconds{10});
    }
    return std::nullopt;
}

BOOST_AUTO_TEST_CASE(an_abandoned_transaction_clears_within_ttl_plus_two_intervals,
                     *boost::unit_test::timeout(120)) {
    // Before the commit point the resolver aborts; after it, it rolls the
    // secondaries forward. Either way nobody but the resolver acts.
    for (const auto step : {txn_step::prepared, txn_step::primary_committed}) {
        BOOST_TEST_CONTEXT("crash after step " << static_cast<int>(step)) {
            cluster c(fast_resolver);
            BOOST_REQUIRE(c.await_leaders());
            const auto options = fast_options();
            coordinator_type writer(c.client(), options);
            writer.set_crash_hook([step](txn_step s) {
                if (s == step) {
                    throw coordinator_crashed{};
                }
            });
            writer.begin();
            writer.put("apple", kv_put("apple", "v"));
            writer.put("mango", kv_put("mango", "v"));
            writer.put("zebra", kv_put("zebra", "v"));
            // The TTL deadline is stamped during commit(), so measuring from
            // just before it is measuring from no later than the deadline
            // minus the TTL.
            const auto started = std::chrono::steady_clock::now();
            BOOST_CHECK_THROW(writer.commit(), coordinator_crashed);
            writer.drain();
            BOOST_REQUIRE(c.intent_on("zebra") || c.intent_on("apple"));

            // Requirement 4.6: TTL plus two resolver intervals.
            const auto bound = options.lock_ttl + 2 * k_resolver_interval;
            const auto took = wait_for_no_intents(c, {"apple", "mango", "zebra"}, started,
                                                  std::chrono::seconds{10});
            BOOST_REQUIRE(took.has_value());
            BOOST_TEST(took->count() <= bound.count(), "locks cleared after "
                                                           << took->count() << " ms; bound "
                                                           << bound.count() << " ms");

            const bool committed = step == txn_step::primary_committed;
            for (const auto* k : {"apple", "mango", "zebra"}) {
                BOOST_TEST(c.value(k) ==
                           (committed ? std::optional<std::string>("v") : std::nullopt));
            }
            // The resolver counts an outcome after its commit or abort
            // returns, and the intents are already gone by then, so the
            // count can trail the poll above by a moment (8 CI retries,
            // 2026-11-06..07, all after step primary_committed).
            const auto resolved = [&] {
                const auto stats = c.resolver_stats();
                return (committed ? stats._committed : stats._aborted) >= 1U;
            };
            const auto count_deadline = std::chrono::steady_clock::now() + std::chrono::seconds{2};
            while (!resolved() && std::chrono::steady_clock::now() < count_deadline) {
                std::this_thread::sleep_for(std::chrono::milliseconds{10});
            }
            BOOST_TEST(resolved());
        }
    }
}

BOOST_AUTO_TEST_CASE(a_heartbeating_transaction_is_left_alone, *boost::unit_test::timeout(60)) {
    // A secondary's intent keeps its prepare's deadline; only the primary's
    // record is extended by heartbeats. So the resolver on the secondary's
    // shard sees an "expired" intent, must ask the primary, find it pending,
    // and leave the lock: never abort a live transaction. Driven op by op,
    // as a coordinator that is slow but alive would.
    using kythira::encode_txn_envelope;
    using env_type = kythira::txn_envelope<key_type>;
    cluster c(fast_resolver);
    BOOST_REQUIRE(c.await_leaders());
    auto& client = c.client();
    const auto send = [&](const std::vector<key_type>& keys, const env_type& e) {
        return kythira::decode_txn_result<key_type>(
            client.send(keys, encode_txn_envelope<key_type>(e), std::chrono::seconds{5}).get());
    };
    const txn_id id{7, 7};
    const auto ttl = std::uint64_t{300};
    const auto deadline = client.now_ms() + ttl;
    BOOST_REQUIRE(
        send({"zebra"},
             kythira::txn_prepare<key_type>{
                 id, "apple", {{"zebra", kv_put("zebra", "live")}}, {}, 0, deadline, false})
            ._status == kythira::txn_result_status::ok);
    BOOST_REQUIRE(
        send({"apple"},
             kythira::txn_prepare<key_type>{
                 id, "apple", {{"apple", kv_put("apple", "live")}}, {}, 0, deadline, true})
            ._status == kythira::txn_result_status::ok);

    // Heartbeat for well past the TTL and several resolver intervals.
    const auto until = std::chrono::steady_clock::now() + std::chrono::milliseconds{1500};
    while (std::chrono::steady_clock::now() < until) {
        std::ignore =
            send({"apple"}, kythira::txn_heartbeat<key_type>{id, "apple", client.now_ms() + ttl});
        std::this_thread::sleep_for(std::chrono::milliseconds{100});
    }
    BOOST_TEST(c.intent_on("zebra"));
    BOOST_TEST(c.resolver_stats()._pending >= 1U);
    BOOST_TEST(c.resolver_stats()._aborted == 0U);

    // The coordinator commits; the resolver then rolls the secondary forward
    // without being asked.
    BOOST_REQUIRE(send({"apple"}, kythira::txn_commit_primary<key_type>{id, "apple", 0})._status ==
                  kythira::txn_result_status::ok);
    const auto cleared = wait_for_no_intents(c, {"zebra"}, std::chrono::steady_clock::now(),
                                             std::chrono::seconds{5});
    BOOST_TEST(cleared.has_value());
    BOOST_TEST(c.value("apple") == std::optional<std::string>("live"));
    BOOST_TEST(c.value("zebra") == std::optional<std::string>("live"));
}

BOOST_AUTO_TEST_CASE(finished_records_are_cleaned_up_after_retention,
                     *boost::unit_test::timeout(60)) {
    constexpr auto retention = std::chrono::milliseconds{1000};
    cluster c([&](config_type& cfg) {
        fast_resolver(cfg);
        cfg.txn_record_retention = retention;
    });
    BOOST_REQUIRE(c.await_leaders());
    coordinator_type txn(c.client(), fast_options());
    const auto id = txn.begin();
    txn.put("apple", kv_put("apple", "a"));
    txn.put("zebra", kv_put("zebra", "z"));
    const auto finished_at = std::chrono::steady_clock::now();
    BOOST_REQUIRE(txn.commit()._kind == txn_outcome_kind::committed);
    txn.drain();

    // Kept through the retention: a retried commit still finds its record.
    BOOST_TEST(txn.transaction_status(id, "apple") == txn_record_status::committed);
    BOOST_TEST(c.remembers_finished(1));
    BOOST_TEST(c.remembers_finished(2));

    // Then dropped, on the primary's shard (the record) and the secondary's
    // (the settled entry) alike.
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds{10};
    while ((c.remembers_finished(1) || c.remembers_finished(2)) &&
           std::chrono::steady_clock::now() < deadline) {
        std::this_thread::sleep_for(std::chrono::milliseconds{20});
    }
    BOOST_TEST(!c.remembers_finished(1));
    BOOST_TEST(!c.remembers_finished(2));
    BOOST_TEST((std::chrono::steady_clock::now() - finished_at >= retention));
    // The resolver counts a cleanup after its proposal returns, and the
    // records are already gone from the state machines by then, so the count
    // can trail the poll above by a moment (3 CI retries, 2026-11-10..12,
    // each "1 < 2"), as the resolution count in
    // an_abandoned_transaction_clears_within_ttl_plus_two_intervals does.
    const auto count_deadline = std::chrono::steady_clock::now() + std::chrono::seconds{2};
    while (c.resolver_stats()._cleaned < 2U && std::chrono::steady_clock::now() < count_deadline) {
        std::this_thread::sleep_for(std::chrono::milliseconds{10});
    }
    BOOST_TEST(c.resolver_stats()._cleaned >= 2U);
    // The data stays.
    BOOST_TEST(c.value("apple") == std::optional<std::string>("a"));
    BOOST_TEST(c.value("zebra") == std::optional<std::string>("z"));
}

// get_many: one batched read for every key under read_committed, which
// reads past another transaction's intent as get does.
BOOST_AUTO_TEST_CASE(get_many_reads_every_key_in_one_batch, *boost::unit_test::timeout(60)) {
    cluster c;
    BOOST_REQUIRE(c.await_leaders());
    {
        coordinator_type setup(c.client(), fast_options());
        setup.begin();
        setup.put("apple", kv_put("apple", "old"));
        setup.put("banana", kv_put("banana", "b"));
        setup.put("zebra", kv_put("zebra", "z"));
        BOOST_REQUIRE(setup.commit()._kind == txn_outcome_kind::committed);
    }
    leave_intents(c, std::chrono::seconds{30});

    batch_counting_client batching(c.client());
    kythira::transaction_coordinator<batch_counting_client, key_type> reader(
        batching, fast_options(txn_isolation::read_committed));
    reader.begin();
    const auto values = reader.get_many({"apple", "none", "zebra", "banana", "apple"});
    reader.rollback();
    BOOST_REQUIRE_EQUAL(values.size(), 5U);
    BOOST_TEST(as_string(values[0]) == std::optional<std::string>("old"));
    BOOST_TEST(!values[1].has_value());
    BOOST_TEST(as_string(values[2]) == std::optional<std::string>("z"));
    BOOST_TEST(as_string(values[3]) == std::optional<std::string>("b"));
    BOOST_TEST(as_string(values[4]) == std::optional<std::string>("old"));
    BOOST_TEST(batching._batches == 1);
    BOOST_TEST(batching._single_reads == 0);

    // A client without read_many reads key by key, to the same answer.
    coordinator_type plain(c.client(), fast_options(txn_isolation::read_committed));
    plain.begin();
    const auto again = plain.get_many({"apple", "none", "zebra"});
    plain.rollback();
    BOOST_REQUIRE_EQUAL(again.size(), 3U);
    BOOST_TEST(as_string(again[0]) == std::optional<std::string>("old"));
    BOOST_TEST(!again[1].has_value());
    BOOST_TEST(as_string(again[2]) == std::optional<std::string>("z"));
}

// Under read_committed_wait a held key leaves the batch and is waited for
// (here: resolved once its TTL passes) on its own; the others come from the
// batch.
BOOST_AUTO_TEST_CASE(get_many_waits_for_held_keys_alone, *boost::unit_test::timeout(60)) {
    cluster c;
    BOOST_REQUIRE(c.await_leaders());
    {
        coordinator_type setup(c.client(), fast_options());
        setup.begin();
        setup.put("banana", kv_put("banana", "b"));
        BOOST_REQUIRE(setup.commit()._kind == txn_outcome_kind::committed);
    }
    leave_intents(c, std::chrono::milliseconds{300});
    BOOST_REQUIRE(c.intent_on("zebra"));

    batch_counting_client batching(c.client());
    kythira::transaction_coordinator<batch_counting_client, key_type> reader(
        batching, fast_options(txn_isolation::read_committed_wait));
    reader.begin();
    const auto values = reader.get_many({"banana", "zebra", "apple"});
    reader.rollback();
    BOOST_REQUIRE_EQUAL(values.size(), 3U);
    BOOST_TEST(as_string(values[0]) == std::optional<std::string>("b"));
    // The crashed transaction never reached its commit point.
    BOOST_TEST(!values[1].has_value());
    BOOST_TEST(!values[2].has_value());
    BOOST_TEST(batching._batches == 1);
    // Each held key (apple, zebra) re-read alone until resolved; banana not.
    BOOST_TEST(batching._single_reads >= 2);
    BOOST_TEST(!c.intent_on("zebra"));
}

/// A client for tests that never reach a shard: any send is a test failure.
struct never_called {
    using group_id_type = std::uint64_t;
    auto resolve(const key_type&) -> std::optional<group_id_type> { return std::nullopt; }
    auto send(const std::vector<key_type>&, const std::vector<std::byte>&,
              std::chrono::milliseconds) -> client_type::send_future {
        throw std::logic_error("never_called: send");
    }
    auto refresh(std::exception_ptr) -> bool { return false; }
    auto read(const key_type&, std::chrono::milliseconds) -> kythira::txn_read_result<key_type> {
        return {};
    }
    [[nodiscard]] auto now_ms() const -> std::uint64_t { return 0; }
};

BOOST_AUTO_TEST_CASE(an_isolation_the_build_lacks_is_refused_at_begin) {
    never_called client;
    kythira::transaction_coordinator<never_called, key_type> txn(client);
    kythira::txn_options o;
    o.isolation = txn_isolation::snapshot;
    BOOST_CHECK_THROW(txn.begin(o), kythira::isolation_unsupported_exception);
    o.isolation = txn_isolation::serializable;
    BOOST_CHECK_THROW(txn.begin(o), kythira::isolation_unsupported_exception);
    o.isolation = txn_isolation::read_committed;
    BOOST_CHECK_NO_THROW(txn.begin(o));
    BOOST_CHECK_THROW(txn.begin(o), std::logic_error);
    txn.rollback();
}

// Regression: the Redis gateway builds a fresh coordinator for every EXEC,
// and each coordinator used to seed its own engine with one 32-bit
// random_device draw, so ids carried 32 bits of entropy. Two transactions
// sharing an id lose a write (the second one's prepare is taken for a
// replay of the first). 2^18 fresh coordinators drew ~8 duplicate ids on
// average that way (no duplicate in ~0.03% of runs); with 128 random bits
// the odds of one are ~2^-91.
BOOST_AUTO_TEST_CASE(fresh_coordinators_never_share_a_transaction_id,
                     *boost::unit_test::timeout(120)) {
    constexpr std::size_t count = std::size_t{1} << 18;
    never_called client;
    std::vector<kythira::txn_id> ids;
    ids.reserve(count);
    kythira::txn_options o;
    o.isolation = txn_isolation::read_committed;
    for (std::size_t i = 0; i < count; ++i) {
        kythira::transaction_coordinator<never_called, key_type> txn(client);
        ids.push_back(txn.begin(o));
        txn.rollback();
    }
    std::sort(ids.begin(), ids.end());
    const auto duplicate = std::adjacent_find(ids.begin(), ids.end());
    BOOST_TEST_INFO("duplicate id " << (duplicate == ids.end() ? "" : duplicate->to_string()));
    BOOST_TEST((duplicate == ids.end()));
}

// Each thread's generator starts from its own 256-bit seed, so threads
// (and processes) do not replay one another's ids.
BOOST_AUTO_TEST_CASE(threads_draw_distinct_transaction_ids) {
    constexpr std::size_t threads = 8;
    constexpr std::size_t per_thread = 4096;
    std::vector<std::vector<kythira::txn_id>> drawn(threads);
    std::vector<std::thread> workers;
    for (std::size_t t = 0; t < threads; ++t) {
        workers.emplace_back([&drawn, t] {
            for (std::size_t i = 0; i < per_thread; ++i) {
                drawn[t].push_back(kythira::make_txn_id());
            }
        });
    }
    for (auto& w : workers) {
        w.join();
    }
    std::vector<kythira::txn_id> all;
    for (const auto& d : drawn) {
        all.insert(all.end(), d.begin(), d.end());
    }
    std::sort(all.begin(), all.end());
    BOOST_TEST((std::adjacent_find(all.begin(), all.end()) == all.end()));
    BOOST_TEST(all.size() == threads * per_thread);
}

BOOST_AUTO_TEST_SUITE_END()
