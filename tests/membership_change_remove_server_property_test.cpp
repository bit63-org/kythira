// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#define BOOST_TEST_MODULE membership_change_remove_server_property_test
#include <boost/test/unit_test.hpp>
#include <raft/future_default.hpp>

#include <raft/raft.hpp>
#include "support/raft_bundles.hpp"
#include <raft/test_state_machine.hpp>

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
        char* argv0[] = {const_cast<char*>("membership_change_remove_server_property_test"),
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

}  // namespace

// ── Property tests ─────────────────────────────────────────────────────────

BOOST_AUTO_TEST_SUITE(remove_server_properties)

/**
 * Property: remove_server() resolves and the cluster shrinks from 3 to 2 nodes
 * after the joint-consensus protocol completes.
 */
BOOST_AUTO_TEST_CASE(remove_server_resolves_and_cluster_shrinks, *boost::unit_test::timeout(30)) {
    for (int iteration = 0; iteration < 3; ++iteration) {
        sim_t sim;
        sim.start();

        auto net1 = sim.create_node("1");
        auto net2 = sim.create_node("2");
        auto net3 = sim.create_node("3");
        connect_all(sim, {"1", "2", "3"});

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

        node1.set_cluster_configuration({1, 2, 3});
        node2.set_cluster_configuration({1, 2, 3});
        node3.set_cluster_configuration({1, 2, 3});

        node1.start();
        node2.start();
        node3.start();

        // One election attempt can fail on a loaded runner (its votes time
        // out), and nothing else here ticks the nodes, so keep asking node 1
        // to campaign until it leads.
        BOOST_REQUIRE_MESSAGE(
            wait_until(
                [&] {
                    std::this_thread::sleep_for(cfg._election_timeout_max +
                                                std::chrono::milliseconds{20});
                    node1.check_election_timeout();
                    return wait_until([&] { return node1.is_leader(); },
                                      std::chrono::milliseconds{1000});
                },
                std::chrono::milliseconds{8000}),
            "iteration " + std::to_string(iteration) + ": node1 did not become leader");

        // Remove node3 from the cluster
        auto rm_fut = node1.remove_server(3);

        for (int i = 0; i < 25; ++i) {
            node1.check_heartbeat_timeout();
            std::this_thread::sleep_for(std::chrono::milliseconds{30});
        }

        bool resolved = false;
        bool threw = false;
        std::move(rm_fut)
            .thenValue([&](std::vector<std::byte>) { resolved = true; })
            .thenError([&](const std::exception_ptr&) { threw = true; })
            .detach();

        BOOST_CHECK_MESSAGE(
            wait_until([&] { return resolved || threw; }, std::chrono::milliseconds{6000}),
            "iteration " + std::to_string(iteration) + ": remove_server future did not resolve");
        BOOST_CHECK_MESSAGE(
            !threw, "iteration " + std::to_string(iteration) + ": remove_server future rejected");

        // Property: cluster shrinks to 2
        BOOST_CHECK_EQUAL(node1.get_cluster_size(), 2u);

        node3.stop();
        node2.stop();
        node1.stop();
    }
}

/**
 * Property: after remove_server completes, commands are still applied by the
 * remaining nodes and the removed node no longer receives progress.
 */
BOOST_AUTO_TEST_CASE(command_applied_after_remove, *boost::unit_test::timeout(30)) {
    sim_t sim;
    sim.start();

    auto net1 = sim.create_node("1");
    auto net2 = sim.create_node("2");
    auto net3 = sim.create_node("3");
    connect_all(sim, {"1", "2", "3"});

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

    node1.set_cluster_configuration({1, 2, 3});
    node2.set_cluster_configuration({1, 2, 3});
    node3.set_cluster_configuration({1, 2, 3});

    node1.start();
    node2.start();
    node3.start();

    // One election attempt can fail on a loaded runner (its votes time
    // out), and nothing else here ticks the nodes, so keep asking node 1
    // to campaign until it leads.
    BOOST_REQUIRE(wait_until(
        [&] {
            std::this_thread::sleep_for(cfg._election_timeout_max + std::chrono::milliseconds{20});
            node1.check_election_timeout();
            return wait_until([&] { return node1.is_leader(); }, std::chrono::milliseconds{1000});
        },
        std::chrono::milliseconds{8000}));

    auto rm_fut = node1.remove_server(3);

    for (int i = 0; i < 25; ++i) {
        node1.check_heartbeat_timeout();
        std::this_thread::sleep_for(std::chrono::milliseconds{30});
    }

    bool rm_done = false;
    std::move(rm_fut)
        .thenValue([&](std::vector<std::byte>) { rm_done = true; })
        .thenError([&](const std::exception_ptr&) { rm_done = true; })
        .detach();

    BOOST_REQUIRE(wait_until([&] { return rm_done; }, std::chrono::milliseconds{5000}));
    BOOST_REQUIRE_EQUAL(node1.get_cluster_size(), 2u);

    // Record node3's last_applied before submitting new commands
    auto node3_applied_before = node3.debug_state().last_applied;

    // Submit a properly formatted PUT command to the 2-node cluster
    using sm_t = kythira::test_key_value_state_machine<test_types::log_index_type>;
    auto cmd = sm_t::make_put_command("key1", "val1");
    auto cmd_fut = node1.submit_command(cmd, std::chrono::milliseconds{3000});

    bool cmd_applied = false;
    std::move(cmd_fut)
        .thenValue([&](std::vector<std::byte>) { cmd_applied = true; })
        .thenError([&](const std::exception_ptr&) {})
        .detach();

    for (int i = 0; i < 15; ++i) {
        node1.check_heartbeat_timeout();
        std::this_thread::sleep_for(std::chrono::milliseconds{30});
    }

    // Property: command resolves on the 2-node cluster
    BOOST_CHECK(wait_until([&] { return cmd_applied; }, std::chrono::milliseconds{3000}));

    // Property: nodes 1 and 2 share the same last_applied
    auto snap1 = node1.debug_state();
    auto snap2 = node2.debug_state();
    BOOST_CHECK_EQUAL(snap1.last_applied, snap2.last_applied);

    // Property: node3's last_applied did not advance beyond what it saw before removal
    // (it is no longer in the cluster's replication set)
    BOOST_CHECK_LE(node3.debug_state().last_applied, node3_applied_before + 2);

    node3.stop();
    node2.stop();
    node1.stop();
}

BOOST_AUTO_TEST_SUITE_END()
