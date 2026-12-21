// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

/**
 * Batched durability in the apply loop (kythira::batched_durability_state_machine).
 *
 * A state machine that fsyncs inside apply() used to pay one fsync per entry
 * while the node held its mutex: a Kinesis follower replaying a backlog after
 * a restart held it for 30 to 50 s on a slow CI disk and its groups lost their
 * leaders (Kinesis Module run 50571847828). The node now brackets each run of
 * normal entries with begin/end_deferred_durability() and hands the run's
 * results to their waiters only once the end has made them durable.
 *
 * - a replayed backlog applies in runs, never one entry per run;
 * - a failed end fails the waiters of the entries it covered, and the node
 *   carries on applying afterwards.
 */

#define BOOST_TEST_MODULE RaftBatchedDurabilityTest
#include <boost/test/unit_test.hpp>
#include <raft/future_default.hpp>

#include <raft/raft.hpp>
#include <raft/examples/counter_state_machine.hpp>

#if !defined(KYTHIRA_FUTURE_BACKEND_STDEXEC) && !defined(KYTHIRA_FUTURE_BACKEND_BOOST)
#include <folly/init/Init.h>
#endif

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#if !defined(KYTHIRA_FUTURE_BACKEND_STDEXEC) && !defined(KYTHIRA_FUTURE_BACKEND_BOOST)
struct FollyInitFixture {
    FollyInitFixture() {
        int argc = 1;
        char* argv_data[] = {const_cast<char*>("raft_batched_durability_test"), nullptr};
        char** argv = argv_data;
        _init = std::make_unique<folly::Init>(&argc, &argv);
    }
    std::unique_ptr<folly::Init> _init;
};
BOOST_GLOBAL_FIXTURE(FollyInitFixture);
#endif

namespace {

/// The counter, with deferred durability that records its runs: how many
/// entries each end_deferred_durability() covered, and any apply made
/// outside a run (there must be none).
class synced_counter : public kythira::examples::counter_state_machine {
public:
    auto apply(const std::vector<std::byte>& command, std::uint64_t index)
        -> std::vector<std::byte> {
        if (_in_run) {
            ++_current_run;
        } else {
            ++_applies_outside_runs;
        }
        return counter_state_machine::apply(command, index);
    }

    void begin_deferred_durability() {
        BOOST_CHECK(!_in_run);
        _in_run = true;
        _current_run = 0;
    }

    void end_deferred_durability() {
        BOOST_CHECK(_in_run);
        _in_run = false;
        if (_fail_next_sync) {
            _fail_next_sync = false;
            throw std::runtime_error("injected sync failure");
        }
        _runs.push_back(_current_run);
    }

    bool _in_run = false;
    std::size_t _current_run = 0;
    std::size_t _applies_outside_runs = 0;
    std::vector<std::size_t> _runs;
    bool _fail_next_sync = false;
};

static_assert(kythira::batched_durability_state_machine<synced_counter>);
static_assert(!kythira::batched_durability_state_machine<kythira::examples::counter_state_machine>);

}  // namespace

namespace {

using engine_type = kythira::memory_persistence_engine<>;

// The node takes its persistence engine by value, so a plain
// memory_persistence_engine leaves the test nothing to inspect afterwards and
// nothing to hand a restarted node. Every copy of this one shares the same
// engine.
class shared_persistence {
public:
    using log_entry_t = engine_type::log_entry_t;
    using snapshot_t = engine_type::snapshot_t;

    shared_persistence() : _engine(std::make_shared<engine_type>()) {}

    auto save_current_term(std::uint64_t term) -> void { _engine->save_current_term(term); }
    auto load_current_term() -> std::uint64_t { return _engine->load_current_term(); }
    auto save_voted_for(std::uint64_t node) -> void { _engine->save_voted_for(node); }
    auto load_voted_for() -> std::optional<std::uint64_t> { return _engine->load_voted_for(); }
    auto append_log_entry(const log_entry_t& entry) -> void { _engine->append_log_entry(entry); }
    auto get_log_entry(std::uint64_t index) -> std::optional<log_entry_t> {
        return _engine->get_log_entry(index);
    }
    auto get_log_entries(std::uint64_t start, std::uint64_t end) -> std::vector<log_entry_t> {
        return _engine->get_log_entries(start, end);
    }
    auto get_last_log_index() -> std::uint64_t { return _engine->get_last_log_index(); }
    auto truncate_log(std::uint64_t index) -> void { _engine->truncate_log(index); }
    auto save_snapshot(const snapshot_t& snap) -> void { _engine->save_snapshot(snap); }
    auto load_snapshot() -> std::optional<snapshot_t> { return _engine->load_snapshot(); }
    auto delete_log_entries_before(std::uint64_t index) -> void {
        _engine->delete_log_entries_before(index);
    }

private:
    std::shared_ptr<engine_type> _engine;
};

struct counter_raft_types {
    using future_type = kythira::future_default<std::vector<std::byte>>;
    using promise_type = kythira::promise_default<std::vector<std::byte>>;
    using try_type = kythira::try_default<std::vector<std::byte>>;

    using node_id_type = std::uint64_t;
    using term_id_type = std::uint64_t;
    using log_index_type = std::uint64_t;

    using serialized_data_type = std::vector<std::byte>;
    using serializer_type = kythira::json_rpc_serializer<serialized_data_type>;

    using raft_network_types = kythira::raft_simulator_network_types<std::string>;
    using network_client_type =
        kythira::simulator_network_client<raft_network_types, serializer_type,
                                          serialized_data_type>;
    using network_server_type =
        kythira::simulator_network_server<raft_network_types, serializer_type,
                                          serialized_data_type>;

    using persistence_engine_type = shared_persistence;
    using logger_type = kythira::console_logger;
    using metrics_type = kythira::noop_metrics;
    using membership_manager_type = kythira::default_membership_manager<node_id_type>;
    using state_machine_type = synced_counter;
    using configuration_type = kythira::raft_configuration;

    using log_entry_type = kythira::log_entry<term_id_type, log_index_type>;
    using cluster_configuration_type = kythira::cluster_configuration<node_id_type>;
    using snapshot_type = kythira::snapshot<node_id_type, term_id_type, log_index_type>;

    using request_vote_request_type =
        kythira::request_vote_request<node_id_type, term_id_type, log_index_type>;
    using request_vote_response_type = kythira::request_vote_response<term_id_type>;
    using append_entries_request_type =
        kythira::append_entries_request<node_id_type, term_id_type, log_index_type, log_entry_type>;
    using append_entries_response_type =
        kythira::append_entries_response<term_id_type, log_index_type>;
    using install_snapshot_request_type =
        kythira::install_snapshot_request<node_id_type, term_id_type, log_index_type>;
    using install_snapshot_response_type = kythira::install_snapshot_response<term_id_type>;
};

using node_type = kythira::node<counter_raft_types>;
using simulator_type = network_simulator::NetworkSimulator<counter_raft_types::raft_network_types>;

constexpr std::uint64_t node_id = 1;
constexpr std::chrono::milliseconds commit_timeout{2000};

auto make_config() -> kythira::raft_configuration {
    kythira::raft_configuration cfg;
    cfg._election_timeout_min = std::chrono::milliseconds{80};
    cfg._election_timeout_max = std::chrono::milliseconds{160};
    cfg._heartbeat_interval = std::chrono::milliseconds{26};
    cfg._rpc_timeout = std::chrono::milliseconds{80};
    return cfg;
}

auto make_node(simulator_type& sim, const shared_persistence& persistence,
               const kythira::raft_configuration& cfg) -> std::unique_ptr<node_type> {
    auto net = sim.create_node(std::to_string(node_id));
    auto serializer = counter_raft_types::serializer_type{};
    return std::make_unique<node_type>(
        node_id, counter_raft_types::network_client_type{net, serializer},
        counter_raft_types::network_server_type{net, serializer}, persistence,
        kythira::console_logger{kythira::log_level::error}, kythira::noop_metrics{},
        kythira::default_membership_manager<std::uint64_t>{}, cfg);
}

// A node alone in its configuration wins its own election.
auto elect(node_type& node, const kythira::raft_configuration& cfg) -> void {
    std::this_thread::sleep_for(cfg._election_timeout_max + std::chrono::milliseconds{30});
    node.check_election_timeout();
    std::this_thread::sleep_for(std::chrono::milliseconds{100});
}

auto make_command(const std::string& cmd) -> std::vector<std::byte> {
    return {reinterpret_cast<const std::byte*>(cmd.data()),
            reinterpret_cast<const std::byte*>(cmd.data() + cmd.size())};
}

auto as_string(const std::vector<std::byte>& bytes) -> std::string {
    return {reinterpret_cast<const char*>(bytes.data()), bytes.size()};
}

}  // namespace

/**
 * A restarted node replays its whole log once its no-op commits. Before, that
 * was one fsync per entry; now the entries go in runs of up to the apply
 * batch (100), each made durable once.
 */
BOOST_AUTO_TEST_CASE(replayed_backlog_is_made_durable_once_per_run,
                     *boost::unit_test::timeout(60)) {
    constexpr std::size_t backlog = 150;
    const auto cfg = make_config();
    shared_persistence persistence;
    {
        simulator_type sim;
        sim.start();
        auto node = make_node(sim, persistence, cfg);
        node->start();
        elect(*node, cfg);
        BOOST_REQUIRE(node->is_leader());
        for (std::size_t i = 0; i < backlog; ++i) {
            std::move(node->submit_command(make_command("INC"), commit_timeout)).get();
        }
        node->stop();
    }

    simulator_type sim;
    sim.start();
    auto node = make_node(sim, persistence, cfg);
    node->start();
    elect(*node, cfg);
    BOOST_REQUIRE(node->is_leader());
    // One more command, so its answer says the replay is over.
    const auto answer = std::move(node->submit_command(make_command("INC"), commit_timeout)).get();
    BOOST_CHECK_EQUAL(as_string(answer), std::to_string(backlog + 1));

    node->with_state_machine([&](synced_counter& sm) {
        BOOST_CHECK_EQUAL(sm._applies_outside_runs, 0U);
        BOOST_CHECK(!sm._in_run);
        std::size_t total = 0;
        std::size_t largest = 0;
        for (const auto run : sm._runs) {
            total += run;
            largest = std::max(largest, run);
        }
        BOOST_CHECK_EQUAL(total, backlog + 1);
        // 150 replayed entries and the new one: a handful of runs, at
        // least one of them a full apply batch, never one per entry.
        BOOST_CHECK_LE(sm._runs.size(), 6U);
        BOOST_CHECK_GE(largest, 90U);
    });
    node->stop();
}

/**
 * When making a run durable fails, the waiters of its entries get the error
 * rather than a result the disk may not hold, and the node keeps applying:
 * the next command succeeds on top of the failed one's state.
 */
BOOST_AUTO_TEST_CASE(failed_sync_fails_the_runs_waiters, *boost::unit_test::timeout(30)) {
    const auto cfg = make_config();
    shared_persistence persistence;
    simulator_type sim;
    sim.start();
    auto node = make_node(sim, persistence, cfg);
    node->start();
    elect(*node, cfg);
    BOOST_REQUIRE(node->is_leader());

    BOOST_CHECK_EQUAL(
        as_string(std::move(node->submit_command(make_command("INC"), commit_timeout)).get()), "1");

    node->with_state_machine([](synced_counter& sm) { sm._fail_next_sync = true; });
    bool failed = false;
    try {
        std::move(node->submit_command(make_command("INC"), commit_timeout)).get();
    } catch (const std::exception& e) {
        failed = std::string(e.what()).find("injected sync failure") != std::string::npos;
        BOOST_TEST_MESSAGE("submit failed: " << e.what());
    }
    BOOST_CHECK_MESSAGE(failed, "the waiter of an entry whose sync failed saw a success");

    BOOST_CHECK_EQUAL(
        as_string(std::move(node->submit_command(make_command("INC"), commit_timeout)).get()), "3");
    node->with_state_machine(
        [](synced_counter& sm) { BOOST_CHECK_EQUAL(sm._applies_outside_runs, 0U); });
    node->stop();
}
