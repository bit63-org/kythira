// Copyright (c) 2027 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

/// The Kinesis layer membership group and the capacity loop over it
/// (.kiro/specs/kinesis-independent-layers/ tasks 11 and 12): the members
/// route, a member's client failing over between voters, the member round
/// (announce, load, the live lists it hands the layers above, drain), and
/// core's `layer_capacity_loop` on the group's leader. Replicas are state
/// machines in memory and the voters are reached through `serve` directly,
/// so every step is deterministic.

#define BOOST_TEST_MODULE kinesis_membership_test
#include <boost/test/unit_test.hpp>

#include <kythira/kinesis/kinesis_affinity.hpp>
#include <kythira/kinesis/kinesis_membership.hpp>

#include <raft/layer_capacity_loop.hpp>

#include <mock_capacity_quorum_manager.hpp>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <map>
#include <string>
#include <vector>

using namespace std::chrono_literals;
using kythira::layers::drain_state;
using kythira::layers::layer_member;
using kythira::layers::role;
using kythira::layers::role_set;
namespace membership = kythira::kinesis::membership;
using boost::beast::http::verb;

namespace {

/// A replica of the group that answers at once, and leads when told to.
class fake_replica final : public kythira::layers::layer_membership_replica {
public:
    auto propose(std::vector<std::byte> command) -> std::optional<std::vector<std::byte>> override {
        if (!lead) {
            return std::nullopt;
        }
        return _sm.apply(command, ++_index);
    }
    auto read() -> std::vector<layer_member> override { return _sm.members(); }
    auto leading() -> bool override { return lead; }
    auto term() -> std::uint64_t override { return 1; }

    [[nodiscard]] auto hooks() -> membership::replica_hooks {
        return {._propose = [this](std::vector<std::byte> c) { return propose(std::move(c)); },
                ._read = [this] { return read(); }};
    }

    [[nodiscard]] auto member(const std::string& id) -> std::optional<layer_member> {
        for (const auto& m : read()) {
            if (m.id == id) {
                return m;
            }
        }
        return std::nullopt;
    }

    bool lead = true;

private:
    kythira::layers::layer_membership_state_machine<std::uint64_t> _sm;
    std::uint64_t _index = 0;
};

/// Voters by address, reached through the route itself; a voter not in
/// `up` does not answer.
struct voters {
    std::map<std::string, membership::replica_hooks> hooks;
    std::map<std::string, bool> up;
    std::vector<std::string> asked;

    [[nodiscard]] auto transport() -> membership::transport {
        return [this](const std::string& voter, verb method, std::string_view path,
                      std::string body) -> std::optional<std::pair<unsigned, std::string>> {
            asked.push_back(voter);
            if (!up[voter]) {
                return std::nullopt;
            }
            auto a = membership::serve(&hooks.at(voter), method, path, body);
            return std::pair{a._status, a._body};
        };
    }
};

auto member(std::string id, role_set roles, std::string address) -> layer_member {
    layer_member m;
    m.id = std::move(id);
    m.roles = roles;
    m.address = std::move(address);
    m.placement_group = "default";
    return m;
}

}  // namespace

BOOST_AUTO_TEST_CASE(the_route_answers_only_on_a_replica_and_refuses_what_it_cannot_commit) {
    BOOST_TEST(membership::serve(nullptr, verb::get, membership::k_list_path, "")._status == 404U);
    fake_replica r;
    const auto h = r.hooks();
    BOOST_TEST(membership::serve(&h, verb::post, membership::k_list_path, "")._status == 405U);
    auto list = membership::serve(&h, verb::get, membership::k_list_path, "");
    BOOST_REQUIRE_EQUAL(list._status, 200U);
    BOOST_TEST(membership::decode_members(list._body)->empty());

    const auto announce = kythira::layers::layer_membership_core::encode_announce(
        member("7", role_set{role::front_end}, "fe-7:4567"));
    const std::string body(reinterpret_cast<const char*>(announce.data()), announce.size());
    BOOST_TEST(membership::serve(&h, verb::post, membership::k_propose_path, body)._status == 200U);
    const auto members = membership::decode_members(
        membership::serve(&h, verb::get, membership::k_list_path, "")._body);
    BOOST_REQUIRE_EQUAL(members->size(), 1U);
    BOOST_TEST(members->front().address == "fe-7:4567");

    r.lead = false;
    BOOST_TEST(membership::serve(&h, verb::post, membership::k_propose_path, body)._status ==
               membership::k_not_leader);
    BOOST_TEST(!membership::decode_members("not json").has_value());
}

BOOST_AUTO_TEST_CASE(a_member_proposes_to_each_voter_in_turn_and_keeps_the_one_that_committed) {
    fake_replica a;
    fake_replica b;
    a.lead = false;  // a follower answers 409, b leads
    voters v;
    v.hooks = {{"v-a:4567", a.hooks()}, {"v-b:4567", b.hooks()}, {"v-c:4567", {}}};
    v.up = {{"v-a:4567", true}, {"v-b:4567", true}, {"v-c:4567", false}};
    membership::remote_group g({"v-c:4567", "v-a:4567", "v-b:4567"}, v.transport());
    const auto cmd = kythira::layers::layer_membership_core::encode_announce(
        member("9", role_set{role::gateway}, "gw-9:4567"));
    BOOST_REQUIRE(g.propose(cmd).has_value());
    BOOST_TEST((v.asked == std::vector<std::string>{"v-c:4567", "v-a:4567", "v-b:4567"}));
    v.asked.clear();
    BOOST_REQUIRE(g.propose(cmd).has_value());
    BOOST_TEST((v.asked == std::vector<std::string>{"v-b:4567"}));
    // The list comes from the voter that committed last, and from the next
    // one that answers when it is down (here a follower that never applied
    // the announce: each voter's replica is its own in this test).
    BOOST_REQUIRE_EQUAL(g.list()->size(), 1U);
    v.up["v-b:4567"] = false;
    const auto members = g.list();
    BOOST_REQUIRE(members.has_value());
    BOOST_TEST(members->empty());
    v.up["v-a:4567"] = false;
    BOOST_TEST(!g.list().has_value());
    BOOST_TEST(!g.propose(cmd).has_value());
}

namespace {

/// One node's round over the shared replica, with what it hands on.
struct node {
    fake_replica& group;
    std::int64_t requests = 0;
    std::uint64_t streams = 0;
    bool busy = false;
    int drains_begun = 0;
    std::vector<std::vector<std::string>> front_ends;
    std::vector<std::vector<std::string>> data_nodes;
    std::unique_ptr<membership::member_round> round;

    node(fake_replica& g, layer_member self) : group(g) {
        membership::round_hooks h;
        h._propose = [this](std::vector<std::byte> c) { return group.propose(std::move(c)); };
        h._list = [this]() -> std::optional<std::vector<layer_member>> { return group.read(); };
        h._counters = [this] {
            kythira::layers::load_meter::counters c;
            c.requests = static_cast<std::uint64_t>(requests);
            c.open_streams = streams;
            return c;
        };
        h._front_ends = [this](std::vector<std::string> v) { front_ends.push_back(std::move(v)); };
        h._data_nodes = [this](std::vector<std::string> v) { data_nodes.push_back(std::move(v)); };
        h._begin_drain = [this] { ++drains_begun; };
        h._busy = [this] { return busy; };
        round = std::make_unique<membership::member_round>(std::move(self), 1s, 10s, std::move(h));
    }
};

}  // namespace

BOOST_AUTO_TEST_CASE(members_announce_report_and_route_over_the_live_lists) {
    fake_replica group;
    node gw(group, member("10", role_set{role::gateway}, "gw:4567"));
    node fe1(group, member("11", role_set{role::front_end}, "fe-1:4567"));
    node fe2(group, member("12", role_set{role::front_end}, "fe-2:4567"));
    node dn(group, member("1", role_set{role::data, role::segments}, "kin-1:4568"));
    auto now = std::chrono::steady_clock::time_point{} + 1h;
    std::int64_t wall = 1'000'000;
    const auto tick_all = [&] {
        for (auto* n : {&gw, &fe1, &fe2, &dn}) {
            n->round->tick(now, wall);
        }
        now += 1s;
        wall += 1000;
    };
    tick_all();
    BOOST_TEST(group.read().size() == 4U);
    // Nobody is routed to before it announced: the first round of the
    // gateway saw an empty group and handed nothing on.
    BOOST_TEST(gw.front_ends.empty());
    tick_all();
    BOOST_REQUIRE(!gw.front_ends.empty());
    BOOST_TEST((gw.front_ends.back() == std::vector<std::string>{"fe-1:4567", "fe-2:4567"}));
    BOOST_REQUIRE(!fe1.data_nodes.empty());
    BOOST_TEST((fe1.data_nodes.back() == std::vector<std::string>{"kin-1:4568"}));
    // A node is never its own route.
    BOOST_TEST((fe1.front_ends.back() == std::vector<std::string>{"fe-2:4567"}));

    // Load: requests per second from the running total.
    fe1.requests += 500;
    tick_all();
    BOOST_TEST(group.member("11")->load.requests_per_second > 400.0);
    BOOST_TEST(fe1.round->stats()._announces == 1U);

    // A front end that stops reporting drops out of the gateway's list
    // after three rounds and two seconds.
    for (int i = 0; i < 6; ++i) {
        for (auto* n : {&gw, &fe1, &dn}) {
            n->round->tick(now, wall);
        }
        now += 1s;
        wall += 1000;
    }
    BOOST_TEST((gw.front_ends.back() == std::vector<std::string>{"fe-1:4567"}));

    // A group that lost its state (a new group with an empty log) learns
    // every member again from the next round.
    fake_replica fresh;
    node again(fresh, member("11", role_set{role::front_end}, "fe-1:4567"));
    again.round->tick(now, wall);
    BOOST_TEST(fresh.read().size() == 1U);
}

BOOST_AUTO_TEST_CASE(a_draining_member_finishes_its_calls_then_marks_itself_drained) {
    fake_replica group;
    node fe(group, member("11", role_set{role::front_end}, "fe-1:4567"));
    node gw(group, member("10", role_set{role::gateway}, "gw:4567"));
    node fe2(group, member("12", role_set{role::front_end}, "fe-2:4567"));
    auto now = std::chrono::steady_clock::time_point{} + 1h;
    std::int64_t wall = 1'000'000;
    const auto step = [&] {
        for (auto* n : {&fe, &gw, &fe2}) {
            n->round->tick(now, wall);
        }
        now += 1s;
        wall += 1000;
    };
    step();
    step();
    BOOST_TEST((gw.front_ends.back() == std::vector<std::string>{"fe-1:4567", "fe-2:4567"}));

    // The capacity loop marks it draining: the gateway stops choosing it,
    // and it stops taking work.
    kythira::layers::replicated_layer_membership m(
        [&](std::vector<std::byte> c) { return group.propose(std::move(c)); },
        [&] { return group.read(); });
    BOOST_REQUIRE(m.set_drain("11", drain_state::draining));
    fe.busy = true;
    step();
    BOOST_TEST(fe.drains_begun == 1);
    BOOST_TEST((gw.front_ends.back() == std::vector<std::string>{"fe-2:4567"}));
    // Busy: it stays draining however long that takes, up to the timeout.
    for (int i = 0; i < 5; ++i) {
        step();
    }
    BOOST_TEST((group.member("11")->drain == drain_state::draining));
    // Idle across two rounds, it says it is done.
    fe.busy = false;
    step();
    step();
    BOOST_TEST((group.member("11")->drain == drain_state::draining));
    step();
    BOOST_TEST((group.member("11")->drain == drain_state::drained));
    BOOST_TEST(fe.drains_begun == 1);

    // A busy member past the drain timeout is marked drained anyway.
    node slow(group, member("13", role_set{role::front_end}, "fe-3:4567"));
    slow.round->tick(now, wall);
    BOOST_REQUIRE(m.set_drain("13", drain_state::draining));
    slow.busy = true;
    for (int i = 0; i < 12; ++i) {
        slow.round->tick(now, wall);
        now += 1s;
        wall += 1000;
    }
    BOOST_TEST((group.member("13")->drain == drain_state::drained));
}

BOOST_AUTO_TEST_CASE(the_live_list_replaces_a_gateways_front_ends_but_never_empties_them) {
    kythira::kinesis::front_end_set set({"fe-1:4567", "fe-2:4567"});
    set.replace({"fe-3:4567", "fe-2:4567", "fe-3:4567"});
    BOOST_TEST((set.addresses() == std::vector<std::string>{"fe-2:4567", "fe-3:4567"}));
    set.replace({});
    BOOST_TEST(set.addresses().size() == 2U);
}

// ---- the capacity loop (core) ------------------------------------------------------

namespace {

using manager_type = kythira::testing::mock_capacity_quorum_manager<>;
using loop_type = kythira::layers::layer_capacity_loop<manager_type>;
using kythira::testing::manual_clock;
using kythira::testing::manual_executor;

auto settings() -> kythira::layers::layer_capacity_loop_options {
    kythira::layers::layer_capacity_loop_options c;
    c.dry_run = false;
    c.min_members = 2;
    c.max_members = 4;
    c.requests_high = 1000.0;
    c.requests_low = 300.0;
    c.overload_cpu = 0.0;  // requests alone drive these cases
    c.sustained = 2min;
    c.scale_in_sustained = 4min;
    c.cooldown = 1min;
    c.drain_deadline = 10min;
    c.interval = 10s;
    return c;
}

constexpr auto k_stale = 10s;

struct harness {
    manual_clock clock;
    manual_executor executor;
    fake_replica group;
    manager_type manager{clock,
                         kythira::desired_topology<std::string>{
                             .groups = {{.group_id = "default", .target_count = 2}}},
                         1000};
    std::unique_ptr<loop_type> loop;

    harness() {
        clock.advance(std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::system_clock::now().time_since_epoch()));
        manager.add_existing(1, "default");
        manager.add_existing(2, "default");
        loop = std::make_unique<loop_type>(manager, settings(), role_set{role::front_end}, k_stale,
                                           group, kythira::log_level::error, clock.fn(),
                                           executor.fn());
    }

    [[nodiscard]] auto now_ms() const -> std::int64_t {
        return std::chrono::duration_cast<std::chrono::milliseconds>(clock.now().time_since_epoch())
            .count();
    }

    void report(const std::string& id, double rps) {
        const bool was = group.lead;
        group.lead = true;
        kythira::layers::replicated_layer_membership m(
            [this](std::vector<std::byte> c) { return group.propose(std::move(c)); },
            [this] { return group.read(); });
        if (!group.member(id)) {
            auto self = member(id, role_set{role::front_end}, "fe-" + id + ":4567");
            self.announced_at_ms = now_ms();
            BOOST_REQUIRE(m.announce(self));
        }
        kythira::layers::layer_load load;
        load.requests_per_second = rps;
        load.cpu = 0.1;
        BOOST_REQUIRE(m.report_load(id, load, now_ms()));
        group.lead = was;
    }

    void set_drain(const std::string& id, drain_state s) {
        const bool was = group.lead;
        group.lead = true;
        kythira::layers::replicated_layer_membership m(
            [this](std::vector<std::byte> c) { return group.propose(std::move(c)); },
            [this] { return group.read(); });
        BOOST_REQUIRE(m.set_drain(id, s));
        group.lead = was;
    }

    [[nodiscard]] auto drain_of(const std::string& id) -> drain_state {
        const auto m = group.member(id);
        return m ? m->drain : drain_state::drained;
    }

    void run(const std::vector<std::pair<std::string, double>>& rps, int rounds) {
        for (int i = 0; i < rounds; ++i) {
            for (const auto& [id, r] : rps) {
                report(id, r);
            }
            loop->round();
            executor.run_all();
            manager.settle();
            executor.run_all();
            clock.advance(10s);
        }
    }
};

}  // namespace

BOOST_AUTO_TEST_CASE(a_sustained_load_adds_one_front_end_admitted_once_it_announces) {
    harness h;
    h.run({{"1", 1500.0}, {"2", 1500.0}}, 6);
    BOOST_TEST(h.manager.call_count("provision") == 0U);
    h.run({{"1", 1500.0}, {"2", 1500.0}}, 12);
    BOOST_REQUIRE_EQUAL(h.manager.call_count("provision"), 1U);
    h.run({{"1", 900.0}, {"2", 900.0}, {"1000", 900.0}}, 3);
    BOOST_TEST(h.loop->controller().counter("admission{outcome=completed}") == 1U);
    BOOST_TEST(h.manager.call_count("provision") == 1U);
}

BOOST_AUTO_TEST_CASE(a_quiet_layer_drains_a_front_end_before_decommissioning_it) {
    harness h;
    h.manager.add_existing(3, "default");
    h.run({{"1", 100.0}, {"2", 120.0}, {"3", 150.0}}, 30);
    BOOST_TEST(h.manager.call_count("decommission") == 0U);
    BOOST_REQUIRE((h.drain_of("1") == drain_state::draining));
    BOOST_TEST((h.drain_of("2") == drain_state::serving));
    h.run({{"1", 10.0}, {"2", 120.0}, {"3", 150.0}}, 6);
    BOOST_TEST(h.manager.call_count("decommission") == 0U);
    h.set_drain("1", drain_state::drained);
    h.run({{"1", 0.0}, {"2", 120.0}, {"3", 150.0}}, 6);
    BOOST_REQUIRE_EQUAL(h.manager.call_count("decommission"), 1U);
    BOOST_TEST(h.manager.machine(1)->_decommissioned);
    BOOST_TEST(!h.manager.machine(2)->_decommissioned);
}

BOOST_AUTO_TEST_CASE(only_the_leader_scales_and_other_layers_do_not_count) {
    harness h;
    h.group.lead = false;
    h.run({{"1", 1500.0}, {"2", 1500.0}}, 24);
    BOOST_TEST(h.manager.call_count("provision") == 0U);

    // A busy gateway is not the front-end layer's load.
    harness g;
    g.group.lead = true;
    kythira::layers::replicated_layer_membership m(
        [&](std::vector<std::byte> c) { return g.group.propose(std::move(c)); },
        [&] { return g.group.read(); });
    auto gw = member("50", role_set{role::gateway}, "gw:4567");
    gw.announced_at_ms = g.now_ms();
    BOOST_REQUIRE(m.announce(gw));
    for (int i = 0; i < 24; ++i) {
        kythira::layers::layer_load load;
        load.requests_per_second = 50000.0;
        BOOST_REQUIRE(m.report_load("50", load, g.now_ms()));
        g.run({{"1", 500.0}, {"2", 500.0}}, 1);
    }
    BOOST_TEST(g.manager.call_count("provision") == 0U);
    BOOST_TEST(g.manager.call_count("decommission") == 0U);
}
