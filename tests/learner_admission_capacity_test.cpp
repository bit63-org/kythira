// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Tests for the learner admission capacity criterion:
// .kiro/specs/non-voting-nodes/requirements.md, Requirement 2.
//
// add_learner() must only admit a joining node when its placement group's
// current voting+learner count is below the group's desired_topology target;
// a group absent from desired_topology fails closed (no capacity).

#define BOOST_TEST_MODULE learner_admission_capacity_test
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

#if !defined(KYTHIRA_FUTURE_BACKEND_STDEXEC) && !defined(KYTHIRA_FUTURE_BACKEND_BOOST)
struct FollyInitFixture {
    FollyInitFixture() {
        int argc = 1;
        char* argv0[] = {const_cast<char*>("learner_admission_capacity_test"), nullptr};
        char** argv = argv0;
        _init = std::make_unique<folly::Init>(&argc, &argv);
    }
    std::unique_ptr<folly::Init> _init;
};
#endif

#if !defined(KYTHIRA_FUTURE_BACKEND_STDEXEC) && !defined(KYTHIRA_FUTURE_BACKEND_BOOST)
BOOST_GLOBAL_FIXTURE(FollyInitFixture);
#endif

namespace {

using kythira::test_bundles::preset_peer_discovery;

using test_types = kythira::test_bundles::sim_kv_learner;

using test_node = kythira::node<test_types>;
using sim_t = network_simulator::NetworkSimulator<test_types::raft_network_types>;

kythira::raft_configuration make_fast_config() {
    kythira::raft_configuration cfg;
    cfg._election_timeout_min = std::chrono::milliseconds{80};
    cfg._election_timeout_max = std::chrono::milliseconds{160};
    cfg._heartbeat_interval = std::chrono::milliseconds{26};
    cfg._rpc_timeout = std::chrono::milliseconds{200};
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

kythira::node_config<test_types> make_node_config(std::uint64_t id, auto net,
                                                  const kythira::raft_configuration& cfg,
                                                  test_types::quorum_manager_type qm) {
    return kythira::node_config<test_types>{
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
        .quorum_manager = std::move(qm),
    };
}

}  // namespace

BOOST_AUTO_TEST_SUITE(learner_admission_capacity)

// Requirement 2.2: admission fails when the group's voting+learner count already
// meets or exceeds target_count.
BOOST_AUTO_TEST_CASE(blocked_at_target, *boost::unit_test::timeout(15)) {
    sim_t sim;
    sim.start();
    auto net1 = sim.create_node("1");
    auto cfg = make_fast_config();

    // Single voter already occupies the only slot the desired topology declares.
    test_types::quorum_manager_type qm{
        kythira::desired_topology<std::string>{.groups = {{.group_id = "", .target_count = 1}}}};
    test_node node1{make_node_config(1, net1, cfg, std::move(qm))};
    node1.set_cluster_configuration({1});
    node1.start();

    // One election attempt can fail on a loaded runner (its votes time out),
    // and nothing else here ticks the nodes, so keep asking node1 to campaign
    // until it leads.
    BOOST_REQUIRE(wait_until([&] {
        std::this_thread::sleep_for(cfg._election_timeout_max + std::chrono::milliseconds{20});
        node1.check_election_timeout();
        return wait_until([&] { return node1.is_leader(); }, std::chrono::milliseconds{1000});
    }));

    auto fut = node1.add_learner(2);
    bool threw = false;
    std::exception_ptr caught;
    std::move(fut)
        .thenValue([&](std::vector<std::byte>) {})
        .thenError([&](const std::exception_ptr& ex) {
            threw = true;
            caught = ex;
        })
        .detach();
    BOOST_REQUIRE(wait_until([&] { return threw; }, std::chrono::milliseconds{2000}));
    BOOST_CHECK_THROW(std::rethrow_exception(caught), kythira::learner_capacity_exceeded_exception);

    node1.stop();
}

// Requirement 2.3: admission succeeds when voting+learner count is below target_count.
BOOST_AUTO_TEST_CASE(allowed_below_target, *boost::unit_test::timeout(15)) {
    sim_t sim;
    sim.start();
    auto net1 = sim.create_node("1");
    auto net2 = sim.create_node("2");
    network_simulator::NetworkEdge edge{};
    sim.add_edge("1", "2", edge);
    sim.add_edge("2", "1", edge);
    auto cfg = make_fast_config();

    test_types::quorum_manager_type qm{
        kythira::desired_topology<std::string>{.groups = {{.group_id = "", .target_count = 5}}}};
    test_node node1{make_node_config(1, net1, cfg, std::move(qm))};
    test_node node2{make_node_config(2, net2, cfg, test_types::quorum_manager_type{})};
    node1.set_cluster_configuration({1});
    node2.set_cluster_configuration({2});
    node1.start();
    node2.start();

    // One election attempt can fail on a loaded runner (its votes time out),
    // and nothing else here ticks the nodes, so keep asking node1 to campaign
    // until it leads.
    BOOST_REQUIRE(wait_until([&] {
        std::this_thread::sleep_for(cfg._election_timeout_max + std::chrono::milliseconds{20});
        node1.check_election_timeout();
        return wait_until([&] { return node1.is_leader(); }, std::chrono::milliseconds{1000});
    }));

    auto fut = node1.add_learner(2);
    for (int i = 0; i < 15; ++i) {
        node1.check_heartbeat_timeout();
        std::this_thread::sleep_for(std::chrono::milliseconds{30});
    }
    bool done = false, threw = false;
    std::move(fut)
        .thenValue([&](std::vector<std::byte>) { done = true; })
        .thenError([&](const std::exception_ptr&) { threw = true; })
        .detach();
    BOOST_REQUIRE(wait_until([&] { return done || threw; }));
    BOOST_CHECK(!threw);

    node2.stop();
    node1.stop();
}

// Requirement 1.2 / 2: a placement group absent from desired_topology fails closed.
BOOST_AUTO_TEST_CASE(fails_closed_on_undeclared_group, *boost::unit_test::timeout(15)) {
    sim_t sim;
    sim.start();
    auto net1 = sim.create_node("1");
    auto cfg = make_fast_config();

    // Empty topology: no group has a declared target at all.
    test_types::quorum_manager_type qm{kythira::desired_topology<std::string>{.groups = {}}};
    test_node node1{make_node_config(1, net1, cfg, std::move(qm))};
    node1.set_cluster_configuration({1});
    node1.start();

    // One election attempt can fail on a loaded runner (its votes time out),
    // and nothing else here ticks the nodes, so keep asking node1 to campaign
    // until it leads.
    BOOST_REQUIRE(wait_until([&] {
        std::this_thread::sleep_for(cfg._election_timeout_max + std::chrono::milliseconds{20});
        node1.check_election_timeout();
        return wait_until([&] { return node1.is_leader(); }, std::chrono::milliseconds{1000});
    }));

    auto fut = node1.add_learner(2);
    bool threw = false;
    std::exception_ptr caught;
    std::move(fut)
        .thenValue([&](std::vector<std::byte>) {})
        .thenError([&](const std::exception_ptr& ex) {
            threw = true;
            caught = ex;
        })
        .detach();
    BOOST_REQUIRE(wait_until([&] { return threw; }, std::chrono::milliseconds{2000}));
    BOOST_CHECK_THROW(std::rethrow_exception(caught), kythira::learner_capacity_exceeded_exception);

    node1.stop();
}

BOOST_AUTO_TEST_SUITE_END()
