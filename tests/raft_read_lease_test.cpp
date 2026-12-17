// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Leader leases for reads (.kiro/specs/khold-block-service/ task 7,
// Requirements 8.1 and 8.2) on khold's general group shape: nodes 1 and 2
// hold data, node 3 is a witness, over the network simulator.
//
//  1. With leases on, a leader cut off from every peer still serves reads
//     until its lease ends, without a heartbeat round, then stops.
//  2. With leases off (the default) the same leader cannot serve a read:
//     every read needs a heartbeat round.
//  3. Once a leader is cut off, no other node leads before its lease ends,
//     over several rounds.
//  4. A voter that hears from the leader refuses a cut-off follower's
//     RequestVote, so the follower never takes over while the leader
//     holds a quorum. A voter that restarts refuses for an election
//     timeout too, since the promise it made before is not persisted.
//  5. A leadership transfer forfeits the lease for the rest of the term,
//     and its campaign is granted past every voter's promise.
//  6. A read barrier (`read_barrier`) confirms leadership the way
//     `read_state` does, with or without a lease, but never copies the
//     state machine; `read_state` does.
//  7. The configuration checks the lease against the heartbeat interval,
//     and `leadership_transfer` survives the JSON and CBOR serializers
//     (absent on the wire when false).
#define BOOST_TEST_MODULE raft_read_lease_test
#include <boost/test/unit_test.hpp>

#include "raft_khold_cluster.hpp"

#include <raft/cbor_serializer.hpp>
#include <raft/json_serializer.hpp>

#if !defined(KYTHIRA_FUTURE_BACKEND_STDEXEC) && !defined(KYTHIRA_FUTURE_BACKEND_BOOST)
#include <folly/init/Init.h>
#endif

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <thread>
#include <vector>

#if !defined(KYTHIRA_FUTURE_BACKEND_STDEXEC) && !defined(KYTHIRA_FUTURE_BACKEND_BOOST)
struct FollyInitFixture {
    FollyInitFixture() {
        int argc = 1;
        char* argv0[] = {const_cast<char*>("raft_read_lease_test"), nullptr};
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

constexpr auto election_min = 300ms;
constexpr auto election_max = 600ms;
constexpr auto heartbeat = 30ms;
constexpr auto drift_bound = 50ms;
constexpr auto lease = election_min - drift_bound;
constexpr auto read_timeout = 400ms;
constexpr std::uint64_t data_follower = 2;

auto with_lease(bool on) -> std::function<void(kythira::raft_configuration&)> {
    return [on](kythira::raft_configuration& cfg) {
        cfg._election_timeout_min = election_min;
        cfg._election_timeout_max = election_max;
        cfg._heartbeat_interval = heartbeat;
        cfg._read_lease = on;
        cfg._clock_drift_bound = drift_bound;
    };
}

// The leader of the newest term: a cut-off or deposed leader believes it
// leads until it hears that term.
auto newest_leader(cluster& c) -> node_t* {
    node_t* newest = nullptr;
    for (auto& n : c.nodes) {
        if (n && n->is_leader() &&
            (newest == nullptr || n->get_current_term() > newest->get_current_term())) {
            newest = n.get();
        }
    }
    return newest;
}

// Elects node 1 (the others are slower to campaign only by chance, so this
// retries by restarting until 1 leads), then lets heartbeats settle.
auto elect_node_1(cluster& c) -> node_t* {
    for (int attempt = 0; attempt < 10; ++attempt) {
        auto* l = c.elect();
        BOOST_REQUIRE(l != nullptr);
        if (l->get_node_id() == 1) {
            c.run(200ms);
            return l;
        }
        BOOST_REQUIRE(settle(c, l->transfer_leadership(1, 2000ms)).value_or(false));
        c.run(election_min + 100ms);  // the new term's lease starts clean
        if (auto* now = newest_leader(c); now != nullptr && now->get_node_id() == 1) {
            c.run(200ms);
            return now;
        }
    }
    BOOST_FAIL("node 1 never led");
    return nullptr;
}

// Reads through `n`, ticking the cluster; true when it served.
auto read(cluster& c, node_t& n) -> bool {
    return settle(c, n.read_state(read_timeout), read_timeout + 500ms).value_or(false);
}

}  // namespace

BOOST_AUTO_TEST_CASE(a_cut_off_leader_serves_reads_only_while_its_lease_runs,
                     *boost::unit_test::timeout(60)) {
    cluster c{cluster::default_config(), with_lease(true)};
    auto* l = c.elect();
    BOOST_REQUIRE(l != nullptr);
    c.run(200ms);
    BOOST_REQUIRE(submit(c, *l, 1));
    c.run(100ms);
    BOOST_REQUIRE(l->holds_read_lease());

    const auto cut_at = std::chrono::steady_clock::now();
    c.isolate(l->get_node_id());
    // No peer can answer a heartbeat round now, so this read is the lease's.
    BOOST_CHECK(settle(c, l->read_state(read_timeout), 200ms).value_or(false));

    // The lease ends within `lease` of the last acknowledged send.
    while (l->holds_read_lease()) {
        BOOST_REQUIRE(std::chrono::steady_clock::now() - cut_at < lease + 100ms);
        std::this_thread::sleep_for(5ms);
    }
    BOOST_CHECK(!read(c, *l));
}

BOOST_AUTO_TEST_CASE(without_leases_every_read_needs_a_quorum_round,
                     *boost::unit_test::timeout(60)) {
    cluster c{cluster::default_config(), with_lease(false)};
    auto* l = c.elect();
    BOOST_REQUIRE(l != nullptr);
    c.run(200ms);
    BOOST_REQUIRE(submit(c, *l, 1));
    BOOST_CHECK(!l->holds_read_lease());
    BOOST_CHECK(read(c, *l));

    c.isolate(l->get_node_id());
    BOOST_CHECK(!l->holds_read_lease());
    BOOST_CHECK(!read(c, *l));
}

BOOST_AUTO_TEST_CASE(no_other_leader_while_the_old_lease_runs, *boost::unit_test::timeout(120)) {
    cluster c{cluster::default_config(), with_lease(true)};
    for (int round = 0; round < 4; ++round) {
        // The previous round's cut-off leader still believes it leads until
        // it hears the newer term, so settle first and take the newest.
        c.heal();
        c.run(2 * election_max);
        auto* old = newest_leader(c);
        BOOST_REQUIRE_MESSAGE(old != nullptr, "round " << round << ": no leader");
        BOOST_REQUIRE(old->holds_read_lease());
        const auto old_id = old->get_node_id();
        const auto old_term = old->get_current_term();

        c.isolate(old_id);
        std::optional<std::chrono::steady_clock::time_point> last_lease;
        std::optional<std::chrono::steady_clock::time_point> new_leader_at;
        const auto end = std::chrono::steady_clock::now() + 5s;
        while (!new_leader_at && std::chrono::steady_clock::now() < end) {
            c.tick();
            if (old->holds_read_lease()) {
                last_lease = std::chrono::steady_clock::now();
            }
            for (auto& n : c.nodes) {
                if (n && n.get() != old && n->is_leader() && n->get_current_term() > old_term) {
                    new_leader_at = std::chrono::steady_clock::now();
                }
            }
            std::this_thread::sleep_for(2ms);
        }
        BOOST_REQUIRE_MESSAGE(new_leader_at.has_value(), "round " << round << ": nobody took over");
        BOOST_REQUIRE(last_lease.has_value());
        BOOST_CHECK_MESSAGE(*last_lease < *new_leader_at,
                            "round " << round << ": a new leader while the old lease ran");
        BOOST_CHECK(!old->holds_read_lease());
    }
}

BOOST_AUTO_TEST_CASE(voters_that_hear_the_leader_or_restarted_refuse_votes,
                     *boost::unit_test::timeout(120)) {
    cluster c{cluster::default_config(), with_lease(true)};
    c.sim.set_multi_hop(false);  // a cut link is not bridged through the witness
    auto* l = elect_node_1(c);
    const auto term = l->get_current_term();

    // Node 2 hears nobody but the witness; the witness still hears node 1.
    c.link(1, data_follower, false);
    c.run(4 * election_max);
    BOOST_CHECK(c.leader() == l);
    BOOST_CHECK(!c.nodes[data_follower - 1]->is_leader());
    BOOST_CHECK(l->holds_read_lease());
    BOOST_CHECK_EQUAL(c.nodes[witness_id - 1]->get_current_term(), term);

    // A restarted witness has no memory of node 1's heartbeats, but it
    // refuses votes for an election timeout, by which time it hears node 1
    // again.
    for (int i = 0; i < 3; ++i) {
        c.restart(witness_id);
        c.run(2 * election_max);
        BOOST_CHECK(c.leader() == l);
        BOOST_CHECK(!c.nodes[data_follower - 1]->is_leader());
    }
    BOOST_CHECK(l->holds_read_lease());
}

// The witness acknowledged node 1's heartbeats, then restarts cut off from
// node 1 while node 2 (cut from node 1 all along, and quick to campaign)
// keeps trying. The restarted witness has no memory of node 1, so only its
// start-time hold keeps it from electing node 2 while node 1's lease still
// counts on it. The witness's long election timeout makes the hold far
// longer than node 2 needs to campaign, so a voter without the hold is
// caught electing it early.
BOOST_AUTO_TEST_CASE(a_restarted_voter_keeps_a_new_leader_out_of_the_old_lease,
                     *boost::unit_test::timeout(180)) {
    constexpr auto long_min = 1500ms;
    for (int round = 0; round < 3; ++round) {
        cluster c{cluster::default_config(), with_lease(true)};
        c.sim.set_multi_hop(false);
        auto* l = elect_node_1(c);
        const auto term = l->get_current_term();

        c.tweak_node = [&](std::uint64_t id, kythira::raft_configuration& cfg) {
            if (id == data_follower) {
                cfg._election_timeout_min = 100ms;
                cfg._election_timeout_max = 150ms;
            } else {
                cfg._election_timeout_min = long_min;
                cfg._election_timeout_max = 2 * long_min;
            }
        };
        c.restart(witness_id);
        c.restart(data_follower);
        // Node 1 keeps the short timings (a 250 ms lease).
        c.run(500ms);
        BOOST_REQUIRE(c.leader() == l);
        c.link(1, data_follower, false);
        c.run(300ms);
        BOOST_REQUIRE(l->holds_read_lease());

        c.link(1, witness_id, false);
        const auto restarted = std::chrono::steady_clock::now();
        c.restart(witness_id);
        std::optional<std::chrono::steady_clock::time_point> last_lease;
        std::optional<std::chrono::steady_clock::time_point> new_leader_at;
        const auto end = std::chrono::steady_clock::now() + 6s;
        while (!new_leader_at && std::chrono::steady_clock::now() < end) {
            c.tick();
            if (l->holds_read_lease()) {
                last_lease = std::chrono::steady_clock::now();
            }
            auto& two = c.nodes[data_follower - 1];
            if (two->is_leader() && two->get_current_term() > term) {
                new_leader_at = std::chrono::steady_clock::now();
            }
            std::this_thread::sleep_for(2ms);
        }
        const auto ms = [&](const auto& t) {
            return t ? std::chrono::duration_cast<std::chrono::milliseconds>(*t - restarted).count()
                     : -1;
        };
        BOOST_TEST_MESSAGE("round " << round << ": lease ended " << ms(last_lease)
                                    << " ms after the restart, node 2 led at " << ms(new_leader_at)
                                    << " ms");
        BOOST_REQUIRE_MESSAGE(new_leader_at.has_value(), "round " << round << ": node 2 never led");
        BOOST_CHECK_MESSAGE(*new_leader_at - restarted >= long_min,
                            "round " << round << ": the witness voted inside its hold");
        if (last_lease) {
            BOOST_CHECK_MESSAGE(*last_lease < *new_leader_at,
                                "round " << round << ": node 2 led inside node 1's lease");
        }
    }
}

BOOST_AUTO_TEST_CASE(a_transfer_forfeits_the_lease_and_its_campaign_is_granted,
                     *boost::unit_test::timeout(60)) {
    cluster c{cluster::default_config(), with_lease(true)};
    auto* l = c.elect();
    BOOST_REQUIRE(l != nullptr);
    c.run(200ms);
    BOOST_REQUIRE(l->holds_read_lease());
    const auto target = l->get_node_id() == 1 ? std::uint64_t{2} : std::uint64_t{1};

    // The witness heard from the leader within the last heartbeat, so only
    // the transfer flag lets the target win well inside an election timeout.
    const auto started = std::chrono::steady_clock::now();
    auto f = l->transfer_leadership(target, election_min);
    BOOST_CHECK(!l->holds_read_lease());
    BOOST_REQUIRE(settle(c, std::move(f), 2s).value_or(false));
    BOOST_CHECK(std::chrono::steady_clock::now() - started < election_min);
    c.run(200ms);
    auto* next = newest_leader(c);
    BOOST_REQUIRE(next != nullptr);
    BOOST_CHECK_EQUAL(next->get_node_id(), target);
    BOOST_CHECK(next->holds_read_lease());
    BOOST_CHECK(read(c, *next));
}

BOOST_AUTO_TEST_CASE(a_read_barrier_confirms_leadership_without_copying_the_state,
                     *boost::unit_test::timeout(60)) {
    for (const bool lease_on : {false, true}) {
        BOOST_TEST_MESSAGE("leases " << (lease_on ? "on" : "off"));
        cluster c{cluster::default_config(), with_lease(lease_on)};
        auto* l = c.elect();
        BOOST_REQUIRE(l != nullptr);
        c.run(200ms);
        BOOST_REQUIRE(submit(c, *l, 1));
        auto& copies = c.applied[l->get_node_id() - 1]->state_copies;

        const auto before = copies.load();
        auto barrier = l->read_barrier(read_timeout);
        const auto end = std::chrono::steady_clock::now() + read_timeout + 500ms;
        while (!barrier.isReady() && std::chrono::steady_clock::now() < end) {
            c.tick();
            std::this_thread::sleep_for(5ms);
        }
        BOOST_REQUIRE(barrier.isReady());
        BOOST_CHECK(std::move(barrier).get().empty());
        BOOST_CHECK_EQUAL(copies.load(), before);
        // The applied prefix includes the write: the barrier waited for it.
        BOOST_CHECK_GE(c.applied[l->get_node_id() - 1]->size(), 1U);

        BOOST_REQUIRE(read(c, *l));
        BOOST_CHECK_EQUAL(copies.load(), before + 1);

        if (!lease_on) {
            // A barrier with no quorum to confirm leadership fails, as a
            // read does.
            c.isolate(l->get_node_id());
            BOOST_CHECK(
                !settle(c, l->read_barrier(read_timeout), read_timeout + 500ms).value_or(false));
        }
    }
}

BOOST_AUTO_TEST_CASE(a_read_barrier_on_a_follower_is_refused, *boost::unit_test::timeout(60)) {
    cluster c{cluster::default_config(), with_lease(false)};
    auto* l = c.elect();
    BOOST_REQUIRE(l != nullptr);
    c.run(200ms);
    for (auto& n : c.nodes) {
        if (n && n.get() != l) {
            BOOST_CHECK(
                !settle(c, n->read_barrier(read_timeout), read_timeout + 500ms).value_or(false));
        }
    }
}

BOOST_AUTO_TEST_CASE(the_lease_must_outlast_a_heartbeat_interval, *boost::unit_test::timeout(10)) {
    kythira::raft_configuration cfg;
    with_lease(true)(cfg);
    BOOST_CHECK(cfg.validate());

    cfg._clock_drift_bound = election_min - heartbeat;
    BOOST_CHECK(!cfg.validate());
    cfg._read_lease = false;
    BOOST_CHECK(cfg.validate());  // only checked when leases are on

    cfg._clock_drift_bound = -1ms;
    BOOST_CHECK(!cfg.validate());
}

BOOST_AUTO_TEST_CASE(the_transfer_flag_survives_json_and_cbor, *boost::unit_test::timeout(10)) {
    using request_t = kythira::request_vote_request<>;
    const request_t plain{
        ._term = 7, ._candidate_id = 2, ._last_log_index = 40, ._last_log_term = 6};
    auto flagged = plain;
    flagged._leadership_transfer = true;

    const kythira::json_rpc_serializer<std::vector<std::byte>> json;
    BOOST_CHECK(
        !json.deserialize_request_vote_request(json.serialize(plain)).leadership_transfer());
    BOOST_CHECK(
        json.deserialize_request_vote_request(json.serialize(flagged)).leadership_transfer());
    const auto text = [](const std::vector<std::byte>& b) {
        return std::string(reinterpret_cast<const char*>(b.data()), b.size());
    };
    BOOST_CHECK(text(json.serialize(plain)).find("leadership_transfer") == std::string::npos);

    const kythira::cbor_rpc_serializer<std::vector<std::byte>> cbor;
    BOOST_CHECK(
        !cbor.deserialize_request_vote_request(cbor.serialize(plain)).leadership_transfer());
    BOOST_CHECK(
        cbor.deserialize_request_vote_request(cbor.serialize(flagged)).leadership_transfer());
    BOOST_CHECK_LT(cbor.serialize(plain).size(), cbor.serialize(flagged).size());
}
