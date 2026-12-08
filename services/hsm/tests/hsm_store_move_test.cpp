// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// store_move.hpp (.kiro/specs/hsm-independent-layers/ task 6, Requirements
// 9.1 and 9.3): the step logic against a membership played by hand, so
// every branch is reached in order and from midway; and the peer wire
// forms. hsm_node_cluster_test moves real replicas between processes.

#define BOOST_TEST_MODULE hsm_store_move_test
#include <boost/test/unit_test.hpp>

#include <kythira/hsm/store_move.hpp>

#include <algorithm>
#include <cstdint>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace hsm = kythira::hsm;

namespace {

/// A group's membership on its leader, changed by the ops at once.
struct fake_group {
    int self = 1;
    bool leader = true;
    bool joint = false;
    std::vector<int> voters{1, 2, 3};
    std::vector<int> learners;
    std::uint64_t last = 100;
    std::optional<std::uint64_t> learner_match;
    std::vector<std::string> calls;

    static void erase(std::vector<int>& v, int n) {
        v.erase(std::remove(v.begin(), v.end(), n), v.end());
    }

    auto ops() -> hsm::membership_ops<int> {
        hsm::membership_ops<int> o;
        o.is_leader = [this] { return leader; };
        o.self = [this] { return self; };
        o.changing = [this] { return joint; };
        o.members = [this] { return std::pair{voters, learners}; };
        o.match_index = [this](const int&) { return learner_match; };
        o.last_index = [this] { return last; };
        o.add_learner = [this](const int& n) {
            calls.push_back("learner " + std::to_string(n));
            learners.push_back(n);
        };
        o.promote = [this](const int& n) {
            calls.push_back("promote " + std::to_string(n));
            erase(learners, n);
            voters.push_back(n);
        };
        o.remove_voter = [this](const int& n) {
            calls.push_back("remove " + std::to_string(n));
            erase(voters, n);
        };
        o.remove_learner = [this](const int& n) {
            calls.push_back("remove learner " + std::to_string(n));
            erase(learners, n);
        };
        o.transfer_to = [this](const int& n) {
            calls.push_back("transfer " + std::to_string(n));
            leader = false;  // the next step runs on the new leader
            self = n;
            leader = true;
        };
        return o;
    }
};

auto describe(const int& n) -> std::string {
    return "node " + std::to_string(n);
}

auto step(fake_group& g, int from, int to, std::uint64_t lag = 8) -> hsm::move_result {
    return hsm::store_move_step<int>(g.ops(), from, to, lag, describe);
}

}  // namespace

BOOST_AUTO_TEST_CASE(a_follower_replica_moves_in_four_steps) {
    fake_group g;
    BOOST_TEST((step(g, 3, 4).kind == hsm::move_step::progressed));  // learner
    // Not caught up: wait, then promote once within the lag.
    g.learner_match = 10;
    const auto w = step(g, 3, 4);
    BOOST_TEST((w.kind == hsm::move_step::waiting));
    BOOST_TEST(w.what.find("catching up (10 of 100)") != std::string::npos);
    g.learner_match = 95;
    BOOST_TEST((step(g, 3, 4).kind == hsm::move_step::progressed));  // promote
    BOOST_TEST((step(g, 3, 4).kind == hsm::move_step::progressed));  // remove 3
    const auto done = step(g, 3, 4);
    BOOST_TEST((done.kind == hsm::move_step::done));
    BOOST_TEST(done.what == "node 3 moved to node 4");
    BOOST_TEST((g.calls == std::vector<std::string>{"learner 4", "promote 4", "remove 3"}));
    BOOST_TEST((g.voters == std::vector<int>{1, 2, 4}));
    // Done stays done.
    BOOST_TEST((step(g, 3, 4).kind == hsm::move_step::done));
}

// A catalog's log is shorter than the lag. A learner the leader has never
// reached (match 0) must still wait: promoting it makes a voter that holds
// nothing, and the move then removes a replica that did.
BOOST_AUTO_TEST_CASE(a_learner_at_match_zero_waits_even_on_a_short_log) {
    fake_group g;
    g.last = 11;
    BOOST_TEST((step(g, 3, 4, 16).kind == hsm::move_step::progressed));  // learner
    g.learner_match = 0;
    const auto w = step(g, 3, 4, 16);
    BOOST_TEST((w.kind == hsm::move_step::waiting));
    BOOST_TEST(w.what == "node 4 is catching up (0 of 11)");
    g.learner_match = 11;
    BOOST_TEST((step(g, 3, 4, 16).kind == hsm::move_step::progressed));  // promote
    BOOST_TEST((g.calls == std::vector<std::string>{"learner 4", "promote 4"}));
}

BOOST_AUTO_TEST_CASE(the_leaders_replica_hands_leadership_on_first) {
    fake_group g;
    g.learner_match = 100;
    BOOST_TEST((step(g, 1, 4).kind == hsm::move_step::progressed));
    BOOST_TEST((step(g, 1, 4).kind == hsm::move_step::progressed));
    const auto t = step(g, 1, 4);
    BOOST_TEST(t.what == "handing leadership from node 1 to node 4");
    BOOST_TEST((step(g, 1, 4).kind == hsm::move_step::progressed));  // on node 4 now
    BOOST_TEST((step(g, 1, 4).kind == hsm::move_step::done));
    BOOST_TEST(
        (g.calls == std::vector<std::string>{"learner 4", "promote 4", "transfer 4", "remove 1"}));
}

BOOST_AUTO_TEST_CASE(a_move_carries_on_and_reverses_from_midway) {
    fake_group g;
    g.learner_match = 100;
    BOOST_TEST((step(g, 3, 4).kind == hsm::move_step::progressed));  // 4 learns
    // Reversed now: 4 back to 3. 3 still votes, so 4's learner is removed.
    BOOST_TEST((step(g, 4, 3).kind == hsm::move_step::progressed));
    BOOST_TEST((step(g, 4, 3).kind == hsm::move_step::done));
    BOOST_TEST((g.voters == std::vector<int>{1, 2, 3}));
    BOOST_TEST(g.learners.empty());
    BOOST_TEST(g.calls.back() == "remove learner 4");
}

BOOST_AUTO_TEST_CASE(refusals_and_waits) {
    fake_group g;
    BOOST_TEST((step(g, 3, 3).kind == hsm::move_step::refused));
    BOOST_TEST((step(g, 9, 4).kind == hsm::move_step::refused));  // 9 holds nothing
    g.joint = true;
    BOOST_TEST((step(g, 3, 4).kind == hsm::move_step::waiting));
    g.joint = false;
    g.leader = false;
    BOOST_TEST((step(g, 3, 4).kind == hsm::move_step::not_leader));
    BOOST_TEST(g.calls.empty(), "nothing was changed");
}

BOOST_AUTO_TEST_CASE(wire_forms_round_trip_and_refuse_garbage) {
    const hsm::move_result r{hsm::move_step::not_leader, "ask\nthe leader", "7"};
    const auto back = hsm::decode_move_result(hsm::encode_move_result(r));
    BOOST_REQUIRE(back.has_value());
    BOOST_TEST((back->kind == r.kind));
    BOOST_TEST(back->what == r.what);
    BOOST_TEST(back->leader == r.leader);
    for (const auto* bad : {"", "done", "done\n", "nope\n\nx"}) {
        BOOST_TEST(!hsm::decode_move_result(bad).has_value(), bad);
    }
    const auto req = hsm::decode_move_request(hsm::encode_move_request("3", "4"));
    BOOST_REQUIRE(req.has_value());
    BOOST_TEST(req->first == "3");
    BOOST_TEST(req->second == "4");
    for (const auto* bad : {"", "3", "3\n", "\n4", "3\n4\n5"}) {
        BOOST_TEST(!hsm::decode_move_request(bad).has_value(), bad);
    }
    for (const auto k : {hsm::move_step::done, hsm::move_step::progressed, hsm::move_step::waiting,
                         hsm::move_step::not_leader, hsm::move_step::refused}) {
        BOOST_TEST((hsm::move_step_from(hsm::to_string(k)) == k));
    }
}
