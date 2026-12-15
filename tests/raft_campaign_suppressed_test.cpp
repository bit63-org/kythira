// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// node::set_campaign_suppressed (.kiro/specs/khold-block-service/ task 10,
// Requirement 9.3): a member whose state machine can no longer serve keeps
// voting and replicating but never leads. A suppressed leader steps down at
// once and another data member takes over; a suppressed follower never
// campaigns, refuses TimeoutNow, and campaigns again once released.
#define BOOST_TEST_MODULE raft_campaign_suppressed_test
#include <boost/test/unit_test.hpp>

#include "raft_khold_cluster.hpp"

#if !defined(KYTHIRA_FUTURE_BACKEND_STDEXEC) && !defined(KYTHIRA_FUTURE_BACKEND_BOOST)
#include <folly/init/Init.h>
#endif

#include <chrono>
#include <cstdint>
#include <memory>

#if !defined(KYTHIRA_FUTURE_BACKEND_STDEXEC) && !defined(KYTHIRA_FUTURE_BACKEND_BOOST)
struct FollyInitFixture {
    FollyInitFixture() {
        int argc = 1;
        char* argv0[] = {const_cast<char*>("raft_campaign_suppressed_test"), nullptr};
        char** argv = argv0;
        _init = std::make_unique<folly::Init>(&argc, &argv);
    }
    std::unique_ptr<folly::Init> _init;
};
BOOST_GLOBAL_FIXTURE(FollyInitFixture);
#endif

using namespace raft_khold_cluster;
using namespace std::chrono_literals;

namespace {

// Nodes 1 and 2 hold data, node 3 is the witness (default_config()).
auto other_data(std::uint64_t id) -> std::uint64_t {
    return id == 1 ? 2 : 1;
}

}  // namespace

BOOST_AUTO_TEST_CASE(a_suppressed_leader_steps_down_and_the_other_data_member_leads,
                     *boost::unit_test::timeout(60)) {
    cluster c{cluster::default_config()};
    auto* l = c.elect();
    BOOST_REQUIRE(l != nullptr);
    BOOST_REQUIRE(submit(c, *l, 1));
    const auto old_id = l->get_node_id();
    const auto old_term = l->get_current_term();

    l->set_campaign_suppressed(true);
    BOOST_CHECK(l->campaign_suppressed());
    BOOST_CHECK(!l->is_leader());  // at once, in its own term
    BOOST_CHECK_EQUAL(l->get_current_term(), old_term);

    BOOST_REQUIRE(wait_until([&] {
        c.tick();
        auto* now = c.leader();
        return now != nullptr && now->get_node_id() == other_data(old_id);
    }));
    // The suppressed member still replicates and votes: the new leader
    // commits with it.
    auto* nl = c.leader();
    BOOST_REQUIRE(submit(c, *nl, 2));
    c.run(500ms);
    BOOST_CHECK(!c.nodes[old_id - 1]->is_leader());
}

BOOST_AUTO_TEST_CASE(a_suppressed_follower_never_campaigns_until_released,
                     *boost::unit_test::timeout(60)) {
    cluster c{cluster::default_config()};
    auto* l = c.elect();
    BOOST_REQUIRE(l != nullptr);
    BOOST_REQUIRE(submit(c, *l, 1));
    const auto leader_id = l->get_node_id();
    const auto follower_id = other_data(leader_id);
    auto& follower = *c.nodes[follower_id - 1];
    follower.set_campaign_suppressed(true);

    // TimeoutNow is refused, so the transfer fails and the leader stays.
    BOOST_CHECK(!settle(c, l->transfer_leadership(follower_id, 1500ms)).value_or(false));
    c.run(300ms);
    BOOST_CHECK(!follower.is_leader());

    // With the leader gone, nobody may lead: the witness never does and the
    // only other data member is suppressed.
    c.crash(leader_id);
    c.run(3000ms);
    BOOST_CHECK(c.leader() == nullptr);

    follower.set_campaign_suppressed(false);
    BOOST_REQUIRE(wait_until([&] {
        c.tick();
        return follower.is_leader();
    }));
}
