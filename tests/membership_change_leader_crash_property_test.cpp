// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#define BOOST_TEST_MODULE membership_change_leader_crash_property_test
#include <boost/test/unit_test.hpp>
#include <raft/future_default.hpp>

#include <raft/raft.hpp>
#include "support/raft_bundles.hpp"
#include <raft/test_state_machine.hpp>

#include "test_timeout_scale.hpp"

#if !defined(KYTHIRA_FUTURE_BACKEND_STDEXEC) && !defined(KYTHIRA_FUTURE_BACKEND_BOOST)
#include <folly/init/Init.h>

#endif
#include <chrono>
#include <string>
#include <thread>
#include <vector>

// ── Folly global fixture ───────────────────────────────────────────────────

#if !defined(KYTHIRA_FUTURE_BACKEND_STDEXEC) && !defined(KYTHIRA_FUTURE_BACKEND_BOOST)
struct FollyInitFixture {
    FollyInitFixture() {
        int argc = 1;
        char* argv0[] = {const_cast<char*>("membership_change_leader_crash_property_test"),
                         nullptr};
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

/// The Raft timings this test drives the cluster with, scaled by
/// `KYTHIRA_TEST_TIMEOUT_SCALE` exactly as the `wait_until` deadlines are.
///
/// The scaling is the fix for a long-standing flake, and it is the *protocol*
/// timings that needed it rather than the test's patience. Raft requires an
/// election timeout comfortably larger than a round trip: a candidate collects
/// pre-vote and vote responses with a deadline of the election timeout, and the
/// next election tick starts a fresh attempt. Once a round trip approaches that
/// window, attempts race their own successors and a leader is elected only when
/// an attempt happens to land inside its window.
///
/// Unscaled, these were 80-160ms against an `_rpc_timeout` of 200ms, which is
/// ample on an idle machine (a round trip is well under a millisecond in the
/// simulator) and marginal on a loaded CI runner, where the in-process round
/// trip grows. `KYTHIRA_TEST_TIMEOUT_SCALE` exists precisely to accommodate a
/// slower machine, but it reached only `scaled_deadline()` on the `wait_until`
/// calls -- so CI waited four times as patiently for a protocol that was
/// racing itself just as hard. Widening the patience cannot fix a race in the
/// protocol, which is why `b395bde` touching the waits did not help.
///
/// Measured with 30ms of simulated link latency on a `KYTHIRA_TEST_TIMEOUT_SCALE=4`
/// build, which is what CI uses: unscaled protocol timings fail 5 of 6 runs with
/// `no new leader elected after L1 crash` -- CI's exact symptom -- while scaled
/// timings pass 6 of 6. Instrumenting the quorum check showed the elections
/// node2 did complete were *won* outright (both joint-consensus quorums, votes
/// from node3 and node4), so the fault was never a quorum it could not reach;
/// it was how long it took to get one attempt through cleanly.
kythira::raft_configuration make_fast_config() {
    using kythira::testing::scaled_deadline;
    kythira::raft_configuration cfg;
    cfg._election_timeout_min = scaled_deadline(80);
    cfg._election_timeout_max = scaled_deadline(160);
    cfg._heartbeat_interval = scaled_deadline(26);
    cfg._rpc_timeout = scaled_deadline(200);
    cfg._bootstrap_retry_interval = scaled_deadline(200);
    cfg._bootstrap_peer_find_timeout = scaled_deadline(100);
    return cfg;
}

template<typename Pred>
bool wait_until(Pred pred,
                std::chrono::milliseconds deadline = kythira::testing::scaled_deadline(5000)) {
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

}  // namespace

// ── Property tests ─────────────────────────────────────────────────────────

BOOST_AUTO_TEST_SUITE(leader_crash_properties)

/**
 * Property: if the initial leader crashes while a joint-config entry is
 * in-flight (i.e. the joint entry has been appended to the leader's log but
 * NOT yet committed), a new leader elected from the surviving quorum can still
 * make forward progress and the cluster reaches C_new without data loss.
 *
 * The joint-config entry that was appended by L1 will be replicated to at
 * least one follower (node2 or node3).  If it is replicated to a node that
 * wins the next election, that new leader re-drives the protocol:
 *   1. Commits the joint entry, then appends C_new
 *   2. Commits C_new — cluster now equals {1,2,3,4} (or stays {1,2,3} if the
 *      joint entry was NOT replicated before the crash, which is also valid)
 *
 * Either way the remaining cluster must be able to commit a normal command
 * after node1 crashes — this verifies liveness.
 */
// The in-test deadlines below are scaled, so this has to be too: leaving it at a
// flat 30 would just move the failure from an assertion to a case timeout on the
// very build the scaling exists for.
BOOST_AUTO_TEST_CASE(cluster_survives_leader_crash_during_add,
                     *boost::unit_test::timeout(kythira::testing::scaled_timeout(30))) {
    for (int iteration = 0; iteration < 3; ++iteration) {
        sim_t sim;
        sim.start();

        auto net1 = sim.create_node("1");
        auto net2 = sim.create_node("2");
        auto net3 = sim.create_node("3");
        auto net4 = sim.create_node("4");
        connect_all(sim, {"1", "2", "3", "4"});

        auto cfg = make_fast_config();
        auto make_node = [&](std::uint64_t id, auto net) {
            return test_node{{
                .node_id = id,
                .network_client = {net, test_types::serializer_type{}},
                .network_server = {net, test_types::serializer_type{}},
                .persistence = {},
                .logger = kythira::console_logger{},
                .metrics = {},
                .membership = {},
                .config = cfg,
                .self_address = std::to_string(id),
                .peer_discovery = preset_peer_discovery<std::uint64_t, std::string>{},
            }};
        };

        auto node1 = make_node(1, net1);
        auto node2 = make_node(2, net2);
        auto node3 = make_node(3, net3);
        auto node4 = make_node(4, net4);

        node1.set_cluster_configuration({1, 2, 3});
        node2.set_cluster_configuration({1, 2, 3});
        node3.set_cluster_configuration({1, 2, 3});
        node4.set_cluster_configuration({4});

        node1.start();
        node2.start();
        node3.start();
        node4.start();

        std::this_thread::sleep_for(cfg._election_timeout_max + std::chrono::milliseconds{20});
        node1.check_election_timeout();
        std::this_thread::sleep_for(std::chrono::milliseconds{200});

        BOOST_REQUIRE_MESSAGE(
            wait_until(
                [&] {
                    // Drive inside the predicate. The simulator has no timer
                    // thread -- the comment further down says so -- so the single
                    // check_election_timeout() above is the only chance this wait
                    // used to get. If that one call's vote responses were still in
                    // flight, the 4s that followed advanced nothing and the wait
                    // failed having done no work. The post-crash wait below always
                    // drove; these did not.
                    node1.check_election_timeout();
                    return node1.is_leader();
                },
                kythira::testing::scaled_deadline(4000)),
            "iteration " + std::to_string(iteration) + ": node1 did not become leader");

        // Trigger add_server — this appends the joint config entry to node1's log
        // and begins replication.  We do NOT wait for it to complete.
        auto add_fut = node1.add_server(4);
        // One heartbeat so the joint entry reaches some followers
        node1.check_heartbeat_timeout();
        std::this_thread::sleep_for(std::chrono::milliseconds{40});

        // "Crash" the leader: stop it while the joint entry may be in-flight.
        // Also remove node1 from the simulator topology so that subsequent RPCs
        // to node1 fail immediately (route_message returns false) instead of
        // queueing a message that nobody reads and blocking the caller for rpc_timeout
        // (200ms) on every send_request_vote / send_append_entries_to call.
        node1.stop();
        sim.remove_node("1");

        // Drive elections.  The simulator requires manual calls to check_election_timeout()
        // since there is no background timer thread.
        //
        // In this test node2 ALWAYS has the most up-to-date log (it receives both the joint
        // config entry and the C_new entry from L1 in one AppendEntries batch), so only node2
        // can win the election under joint-consensus quorum rules.  Driving node3 or node4
        // simultaneously causes split votes — they vote for themselves, blocking node2 from
        // winning C_old quorum — so we drive only node2 here.
        //
        // The vote to crashed node1 is async (within(election_timeout) fires after ~80-160ms),
        // so we sleep 250ms after each drive call to let the callback run and become_leader().
        // Give node2 enough time for its election_timeout to expire before driving it.
        std::this_thread::sleep_for(cfg._election_timeout_max + std::chrono::milliseconds{20});

        BOOST_CHECK_MESSAGE(
            wait_until(
                [&] {
                    node2.check_election_timeout();
                    return node2.is_leader() || node3.is_leader();
                },
                kythira::testing::scaled_deadline(4000)),
            "iteration " + std::to_string(iteration) + ": no new leader elected after L1 crash");

        // node2 is always the new leader (it has the most up-to-date log)
        test_node* new_leader = node2.is_leader() ? &node2 : &node3;

        // Drive the new leader to make progress
        for (int i = 0; i < 20; ++i) {
            new_leader->check_heartbeat_timeout();
            std::this_thread::sleep_for(std::chrono::milliseconds{30});
        }

        // Property: a normal command commits successfully on the surviving cluster
        using sm_t = kythira::test_key_value_state_machine<test_types::log_index_type>;
        auto cmd = sm_t::make_put_command("k", "v");
        auto cmd_fut = new_leader->submit_command(cmd, kythira::testing::scaled_deadline(3000));

        bool cmd_applied = false;
        std::move(cmd_fut)
            .thenValue([&](std::vector<std::byte>) { cmd_applied = true; })
            .thenError([&](const std::exception_ptr&) {})
            .detach();

        for (int i = 0; i < 15; ++i) {
            new_leader->check_heartbeat_timeout();
            std::this_thread::sleep_for(std::chrono::milliseconds{30});
        }

        BOOST_CHECK_MESSAGE(
            wait_until(
                [&] {
                    // Same omission as the leader wait above, and this is the one
                    // doc/TODO.md records failing as "a consequence": nothing
                    // replicates unless the leader is driven, so polling
                    // cmd_applied for 4s while the fixed 15-iteration drive loop
                    // above has already finished is 4s of no progress.
                    new_leader->check_heartbeat_timeout();
                    return cmd_applied;
                },
                kythira::testing::scaled_deadline(4000)),
            "iteration " + std::to_string(iteration) +
                ": surviving cluster could not commit a command after leader crash");

        // add_fut from the crashed leader is now orphaned — just discard it
        (void)std::move(add_fut);

        node4.stop();
        node3.stop();
        node2.stop();

        // execute_with_retry chains for crashed node1 run on Folly's thread pool and hold
        // raw `this` pointers into these node objects.  Each chain may schedule up to 4
        // retries with cumulative delays of 100+200+400+800 = 1 500 ms.  We must stay in
        // this scope (keeping the nodes alive) until all chains have finished, otherwise
        // the next iteration's stack-allocated nodes land at the same addresses and the
        // dangling callbacks corrupt their state.
        std::this_thread::sleep_for(kythira::testing::scaled_deadline(2500));
    }
}

BOOST_AUTO_TEST_SUITE_END()
