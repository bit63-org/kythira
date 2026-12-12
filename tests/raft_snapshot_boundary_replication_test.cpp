// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Replication across a snapshot boundary (Raft §7).
//
// When a node's log starts after a snapshot, the entry at the snapshot's
// last included index is gone, but its term is not: the snapshot carries it.
// That boundary is exactly the prevLogIndex an AppendEntries carries to a
// follower that is caught up to the snapshot, so both ends must match there.
//
// Before the node tracked the boundary, neither could. The leader found no
// entry at prevLogIndex and fell back to InstallSnapshot; the follower,
// already committed past it, dropped the snapshot as stale; the leader then
// reset nextIndex to one past the snapshot and found no entry at
// prevLogIndex again. Nothing after the snapshot ever replicated. A shard
// split is the everyday way to get there: every child begins at the split
// index from a synthetic snapshot with an empty log, so after a leader
// change no child could commit anything, membership changes included.
#define BOOST_TEST_MODULE raft_snapshot_boundary_replication_test
#include <boost/test/unit_test.hpp>
#include <raft/future_default.hpp>

#include <raft/raft.hpp>
#include "support/raft_bundles.hpp"
#include <raft/test_state_machine.hpp>

#if !defined(KYTHIRA_FUTURE_BACKEND_STDEXEC) && !defined(KYTHIRA_FUTURE_BACKEND_BOOST)
#include <folly/init/Init.h>

#endif
#include <atomic>
#include <chrono>
#include <ranges>
#include <string>
#include <thread>
#include <vector>

// ── Folly global fixture ───────────────────────────────────────────────────

#if !defined(KYTHIRA_FUTURE_BACKEND_STDEXEC) && !defined(KYTHIRA_FUTURE_BACKEND_BOOST)
struct FollyInitFixture {
    FollyInitFixture() {
        int argc = 1;
        char* argv0[] = {const_cast<char*>("raft_snapshot_boundary_replication_test"), nullptr};
        char** argv = argv0;
        _init = std::make_unique<folly::Init>(&argc, &argv);
    }
    std::unique_ptr<folly::Init> _init;
};
#endif

#if !defined(KYTHIRA_FUTURE_BACKEND_STDEXEC) && !defined(KYTHIRA_FUTURE_BACKEND_BOOST)
BOOST_GLOBAL_FIXTURE(FollyInitFixture);
#endif

// ── Shared types ───────────────────────────────────────────────────────────

namespace {

using kythira::test_bundles::preset_peer_discovery;

using test_types = kythira::test_bundles::sim_kv_discovery;

using test_node = kythira::node<test_types>;
using sim_t = network_simulator::NetworkSimulator<test_types::raft_network_types>;

kythira::raft_configuration make_fast_config() {
    kythira::raft_configuration cfg;
    cfg._election_timeout_min = std::chrono::milliseconds{80};
    cfg._election_timeout_max = std::chrono::milliseconds{160};
    cfg._heartbeat_interval = std::chrono::milliseconds{26};
    cfg._rpc_timeout = std::chrono::milliseconds{200};
    cfg._bootstrap_retry_interval = std::chrono::milliseconds{200};
    cfg._bootstrap_peer_find_timeout = std::chrono::milliseconds{100};
    return cfg;
}

template<typename Pred>
bool wait_until(Pred pred, std::chrono::milliseconds deadline = std::chrono::milliseconds{5000}) {
    auto start = std::chrono::steady_clock::now();
    while (!pred()) {
        if (std::chrono::steady_clock::now() - start > deadline) {
            return false;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds{20});
    }
    return true;
}

void connect_all(sim_t& sim, std::initializer_list<std::string> addresses) {
    network_simulator::NetworkEdge edge{};
    for (const auto& from : addresses) {
        for (const auto& to : addresses) {
            if (from != to) {
                sim.add_edge(from, to, edge);
            }
        }
    }
}

using sm_t = kythira::test_key_value_state_machine<test_types::log_index_type>;

constexpr std::uint64_t k_snapshot_index = 50;
constexpr std::uint64_t k_snapshot_term = 3;

/// A store holding what a split child holds: a snapshot at the boundary,
/// the term it was taken in, and @p trailing entries after it.
auto seeded_store(std::uint64_t trailing) -> test_types::persistence_engine_type {
    test_types::persistence_engine_type store;
    store.save_current_term(k_snapshot_term);
    sm_t sm;
    store.save_snapshot(test_types::snapshot_type{
        ._last_included_index = k_snapshot_index,
        ._last_included_term = k_snapshot_term,
        ._configuration =
            kythira::cluster_configuration<std::uint64_t>{{1, 2, 3}, false, std::nullopt},
        ._state_machine_state = sm.get_state()});
    for (std::uint64_t i = 1; i <= trailing; ++i) {
        store.append_log_entry(
            test_types::log_entry_type{k_snapshot_term, k_snapshot_index + i,
                                       sm_t::make_put_command("seed" + std::to_string(i), "v")});
    }
    return store;
}

struct cluster {
    sim_t sim;
    std::vector<std::unique_ptr<test_node>> nodes;
    std::chrono::milliseconds election_timeout_max{};

    /// Node 1 starts with @p leader_trailing entries after the snapshot; the
    /// others with none.
    explicit cluster(std::uint64_t leader_trailing,
                     const kythira::raft_configuration& cfg = make_fast_config()) {
        sim.start();
        connect_all(sim, {"1", "2", "3"});
        for (std::uint64_t id = 1; id <= 3; ++id) {
            auto net = sim.create_node(std::to_string(id));
            nodes.push_back(std::make_unique<test_node>(
                id, test_types::network_client_type{net, test_types::serializer_type{}},
                test_types::network_server_type{net, test_types::serializer_type{}},
                seeded_store(id == 1 ? leader_trailing : 0),
                kythira::console_logger{kythira::log_level::error}, test_types::metrics_type{},
                test_types::membership_manager_type{}, cfg, std::to_string(id),
                preset_peer_discovery<std::uint64_t, std::string>{}));
        }
        for (auto& n : nodes) {
            n->start();
        }
        std::this_thread::sleep_for(cfg._election_timeout_max + std::chrono::milliseconds{20});
        nodes[0]->check_election_timeout();
        election_timeout_max = cfg._election_timeout_max;
    }

    ~cluster() {
        for (auto& node : std::views::reverse(nodes)) {
            node->stop();
        }
    }

    cluster(const cluster&) = delete;
    auto operator=(const cluster&) -> cluster& = delete;

    auto leader() -> test_node& { return *nodes[0]; }

    /// Waits for node 1 to lead. The constructor's single campaign can fail
    /// on a loaded runner (its vote requests time out) and nothing else ticks
    /// the nodes, so campaign again whenever a round comes up empty.
    auto elect(std::chrono::milliseconds deadline = std::chrono::milliseconds{8000}) -> bool {
        return wait_until(
            [&] {
                if (wait_until([&] { return leader().is_leader(); },
                               std::chrono::milliseconds{1000})) {
                    return true;
                }
                std::this_thread::sleep_for(election_timeout_max + std::chrono::milliseconds{20});
                leader().check_election_timeout();
                return false;
            },
            deadline);
    }

    /// Drives heartbeats until @p pred holds or @p deadline passes.
    template<typename Pred> auto pump_until(Pred pred, std::chrono::milliseconds deadline) -> bool {
        return wait_until(
            [&] {
                leader().check_heartbeat_timeout();
                return pred();
            },
            deadline);
    }

    /// Submits one command and reports whether it committed.
    auto commit(const std::string& key) -> bool {
        std::atomic<bool> done{false};
        std::atomic<bool> ok{false};
        leader()
            .submit_command(sm_t::make_put_command(key, "x"), std::chrono::milliseconds{3000})
            .thenValue([&](std::vector<std::byte>) {
                ok = true;
                done = true;
            })
            .thenError([&](const std::exception_ptr&) { done = true; })
            .detach();
        pump_until([&] { return done.load(); }, std::chrono::milliseconds{5000});
        return ok.load();
    }
};

}  // namespace

BOOST_AUTO_TEST_SUITE(snapshot_boundary_replication)

// The split-child shape: every replica holds the snapshot and nothing else.
BOOST_AUTO_TEST_CASE(replicas_starting_from_a_snapshot_with_empty_logs_commit,
                     *boost::unit_test::timeout(30)) {
    cluster c{0};
    BOOST_REQUIRE(c.elect());

    BOOST_REQUIRE(c.commit("after-snapshot"));
    BOOST_CHECK(c.pump_until(
        [&] {
            for (const auto& n : c.nodes) {
                if (n->debug_state().last_applied <= k_snapshot_index) {
                    return false;
                }
            }
            return true;
        },
        std::chrono::milliseconds{3000}));
}

// A follower whose log ends exactly at the leader's snapshot boundary is
// caught up by AppendEntries from the boundary, not by a snapshot it would
// refuse as already committed.
BOOST_AUTO_TEST_CASE(a_follower_at_the_boundary_receives_the_entries_after_it,
                     *boost::unit_test::timeout(30)) {
    constexpr std::uint64_t trailing = 5;
    cluster c{trailing};
    BOOST_REQUIRE(c.elect());

    BOOST_REQUIRE(c.commit("after-trailing"));
    BOOST_CHECK(c.pump_until(
        [&] {
            for (const auto& n : c.nodes) {
                if (n->debug_state().last_applied < k_snapshot_index + trailing + 1) {
                    return false;
                }
            }
            return true;
        },
        std::chrono::milliseconds{3000}));
}

// The leader compacts on its own once its applied log passes
// snapshot_threshold_bytes, including entries a cut-off follower never
// received. When the follower is reconnected the leader has nothing older
// than its snapshot to send, so the follower must catch up by InstallSnapshot
// and then by AppendEntries from the boundary.
//
// Each write while node 3 is cut off waits out the leader's retries to it, so
// the write count is kept just high enough to pass the threshold twice.
BOOST_AUTO_TEST_CASE(a_follower_behind_an_automatic_snapshot_catches_up_by_install_snapshot,
                     *boost::unit_test::timeout(60)) {
    auto cfg = make_fast_config();
    cfg._snapshot_threshold_bytes = 64;  // about four puts
    cfg._snapshot_chunk_size = 32;
    // The transfer the leader starts to node 3 while it is cut off must give
    // up before the test reconnects it, or the retry waits behind it.
    cfg._install_snapshot_timeout = std::chrono::milliseconds{300};
    cluster c{0, cfg};
    BOOST_REQUIRE(c.elect());

    BOOST_REQUIRE(c.commit("before-cut"));
    BOOST_REQUIRE(
        c.pump_until([&] { return c.nodes[2]->debug_state().last_applied > k_snapshot_index; },
                     std::chrono::milliseconds{3000}));
    const auto follower_last = c.nodes[2]->debug_state().last_applied;

    for (const auto* peer : {"1", "2"}) {
        c.sim.remove_edge(peer, "3");
        c.sim.remove_edge("3", peer);
    }
    constexpr int writes = 12;
    for (int i = 0; i < writes; ++i) {
        BOOST_REQUIRE(c.commit("cut-" + std::to_string(i)));
    }

    // The leader's log no longer reaches back to what node 3 holds.
    const auto leader_last = c.leader().debug_state().last_applied;
    const auto retained = c.leader().log_entries_between(1, leader_last);
    BOOST_REQUIRE(!retained.empty());
    BOOST_REQUIRE_GT(retained.front().index(), follower_last + 1);

    connect_all(c.sim, {"1", "2", "3"});
    BOOST_REQUIRE(c.commit("after-heal"));
    BOOST_CHECK(c.pump_until(
        [&] {
            return c.nodes[2]->with_state_machine(
                [](const sm_t& sm) { return sm.contains("after-heal"); });
        },
        std::chrono::milliseconds{5000}));
    for (int i = 0; i < writes; ++i) {
        const auto key = "cut-" + std::to_string(i);
        BOOST_CHECK_MESSAGE(
            c.nodes[2]->with_state_machine([&](const sm_t& sm) { return sm.contains(key); }),
            key << " missing on the follower that caught up by snapshot");
    }
}

BOOST_AUTO_TEST_SUITE_END()
