// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

/// The capacity loop over SNS's delivery layer
/// (.kiro/specs/sns-compatible-notifications/ task 9, Requirement 10.4):
/// only the topic group's leader acts, a sustained backlog adds a delivery
/// node that is admitted once it announces itself, a quiet layer drains its
/// least loaded member through the member list before the quorum manager
/// removes the machine, and members of other layers do not count. A
/// scripted quorum manager, a manual clock and a manual executor make every
/// step deterministic.

#define BOOST_TEST_MODULE sns_delivery_capacity_test
#include <boost/test/unit_test.hpp>

#include <kythira/sns/sns_delivery_capacity.hpp>

#include <mock_capacity_quorum_manager.hpp>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <memory>
#include <string>
#include <utility>
#include <vector>

using namespace std::chrono_literals;
using kythira::layers::drain_state;
using kythira::layers::layer_member;
using kythira::layers::role;
using kythira::layers::role_set;
using kythira::testing::manual_clock;
using kythira::testing::manual_executor;

namespace {

using manager_type = kythira::testing::mock_capacity_quorum_manager<>;
using loop_type = kythira::sns::delivery_capacity_loop<manager_type>;

/// The member list in the leader's replica: answers at once, and leads
/// when told to.
class fake_list {
public:
    auto propose(std::vector<std::byte> command) -> std::optional<std::vector<std::byte>> {
        if (!lead) {
            return std::nullopt;
        }
        return _sm.apply(command, ++_index);
    }
    auto read() -> std::vector<layer_member> { return _sm.members(); }

    [[nodiscard]] auto access() -> kythira::sns::delivery_member_list {
        return {._propose = [this](std::vector<std::byte> c) { return propose(std::move(c)); },
                ._read = [this] { return read(); },
                ._leading = [this] { return lead; },
                ._term = [] { return std::uint64_t{1}; }};
    }

    /// What a delivery node's own report would commit (as the node
    /// commits it, through the leader whoever leads).
    void report(const std::string& id, std::uint64_t backlog, double latency_ms, std::int64_t at_ms,
                role r = role::delivery) {
        const bool was = lead;
        lead = true;
        auto m = membership();
        const auto members = read();
        if (std::none_of(members.begin(), members.end(),
                         [&](const auto& x) { return x.id == id; })) {
            layer_member self;
            self.id = id;
            self.roles = role_set{r};
            self.address = "http://dv-" + id + ":9911";
            self.announced_at_ms = at_ms;
            BOOST_REQUIRE(m.announce(self));
        }
        kythira::layers::layer_load load;
        load.backlog = backlog;
        load.latency_ms = latency_ms;
        load.cpu = 0.1;
        BOOST_REQUIRE(m.report_load(id, load, at_ms));
        lead = was;
    }
    void set_drain(const std::string& id, drain_state s) {
        const bool was = lead;
        lead = true;
        BOOST_REQUIRE(membership().set_drain(id, s));
        lead = was;
    }
    [[nodiscard]] auto drain_of(const std::string& id) -> drain_state {
        for (const auto& m : read()) {
            if (m.id == id) {
                return m.drain;
            }
        }
        return drain_state::drained;
    }

    bool lead = true;

private:
    auto membership() -> kythira::layers::replicated_layer_membership {
        return {[this](std::vector<std::byte> c) { return propose(std::move(c)); },
                [this] { return read(); }};
    }

    kythira::layers::layer_membership_state_machine<std::uint64_t> _sm;
    std::uint64_t _index = 0;
};

auto settings() -> kythira::sns::delivery_capacity_options {
    kythira::sns::delivery_capacity_options c;
    c._enabled = true;
    c._dry_run = false;
    c._min_members = 2;
    c._max_members = 4;
    c._backlog_high = 1000.0;
    c._backlog_low = 100.0;
    c._latency_high_ms = 0.0;
    c._overload_cpu = 0.0;  // backlog alone drives most cases
    c._sustained = 2min;
    c._scale_in_sustained = 4min;
    c._cooldown = 1min;
    c._drain_deadline = 10min;
    c._interval = 10s;
    return c;
}

auto topology() -> kythira::desired_topology<std::string> {
    return {.groups = {{.group_id = "default", .target_count = 2}}};
}

constexpr auto k_stale = 10s;

struct load {
    std::string _id;
    std::uint64_t _backlog;
    double _latency_ms = 0.0;
};

struct harness {
    manual_clock clock;
    manual_executor executor;
    fake_list list;
    manager_type manager{clock, topology(), 1000};
    std::unique_ptr<loop_type> loop;

    explicit harness(kythira::sns::delivery_capacity_options opt = settings()) {
        // Real time, so the controller's clock and the members' report
        // times agree.
        clock.advance(std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::system_clock::now().time_since_epoch()));
        manager.add_existing(1, "default");
        manager.add_existing(2, "default");
        loop = std::make_unique<loop_type>(manager, opt, k_stale, list.access(),
                                           kythira::log_level::error, clock.fn(), executor.fn());
    }

    [[nodiscard]] auto now_ms() const -> std::int64_t {
        return std::chrono::duration_cast<std::chrono::milliseconds>(clock.now().time_since_epoch())
            .count();
    }

    /// `rounds` rounds 10 s apart, every member in `loads` reporting first.
    void run(const std::vector<load>& loads, int rounds) {
        for (int i = 0; i < rounds; ++i) {
            for (const auto& l : loads) {
                list.report(l._id, l._backlog, l._latency_ms, now_ms());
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

BOOST_AUTO_TEST_CASE(a_sustained_backlog_adds_one_delivery_node_admitted_once_it_announces) {
    harness h;
    h.run({{"1", 1500}, {"2", 1500}}, 6);  // one minute: not yet sustained
    BOOST_TEST(h.manager.call_count("provision") == 0U);
    h.run({{"1", 1500}, {"2", 1500}}, 12);
    BOOST_REQUIRE_EQUAL(h.manager.call_count("provision"), 1U);
    // The machine starts and its delivery node announces itself.
    h.run({{"1", 900}, {"2", 900}, {"1000", 900}}, 3);
    BOOST_TEST(h.loop->controller().counter("admission{outcome=completed}") == 1U);
    BOOST_TEST(h.manager.call_count("provision") == 1U);
    BOOST_TEST(h.loop->rounds() == 21U);
}

BOOST_AUTO_TEST_CASE(a_sustained_latency_adds_a_delivery_node_when_its_mark_is_set) {
    auto opt = settings();
    opt._backlog_high = 0.0;
    opt._latency_high_ms = 500.0;
    opt._latency_low_ms = 50.0;
    harness h(opt);
    h.run({{"1", 10, 900.0}, {"2", 10, 800.0}}, 18);
    BOOST_TEST(h.manager.call_count("provision") == 1U);
}

BOOST_AUTO_TEST_CASE(a_quiet_layer_drains_a_delivery_node_before_its_machine_goes) {
    harness h;
    h.manager.add_existing(3, "default");
    h.run({{"1", 5}, {"2", 20}, {"3", 30}}, 30);
    BOOST_TEST(h.manager.call_count("decommission") == 0U);
    // The least loaded member is draining, through the member list.
    BOOST_REQUIRE((h.list.drain_of("1") == drain_state::draining));
    BOOST_TEST((h.list.drain_of("2") == drain_state::serving));
    // Until it has given its leases back, the machine stays.
    h.run({{"1", 0}, {"2", 20}, {"3", 30}}, 6);
    BOOST_TEST(h.manager.call_count("decommission") == 0U);
    // The node marks itself drained (sns_delivery_membership); the
    // machine goes.
    h.list.set_drain("1", drain_state::drained);
    h.run({{"1", 0}, {"2", 20}, {"3", 30}}, 6);
    BOOST_REQUIRE_EQUAL(h.manager.call_count("decommission"), 1U);
    BOOST_TEST(h.manager.machine(1)->_decommissioned);
    BOOST_TEST(!h.manager.machine(2)->_decommissioned);
}

BOOST_AUTO_TEST_CASE(only_the_leader_acts_and_other_layers_do_not_count) {
    harness h;
    h.list.lead = false;
    h.run({{"1", 1500}, {"2", 1500}}, 24);
    BOOST_TEST(h.manager.call_count("provision") == 0U);
    BOOST_TEST(h.loop->rounds() == 0U);

    // Leading: a front end with a large backlog figure in the same list is
    // not a delivery member, so the two quiet delivery nodes are the layer.
    harness g;
    for (int i = 0; i < 24; ++i) {
        g.list.report("9", 50'000, 0.0, g.now_ms(), role::front_end);
        g.run({{"1", 500}, {"2", 500}}, 1);
    }
    BOOST_TEST(g.manager.call_count("provision") == 0U);
}

BOOST_AUTO_TEST_CASE(the_settings_become_the_policys_signals) {
    const auto p = kythira::sns::capacity_detail::policy_config(settings());
    BOOST_TEST(p.backlog_per_member._enabled);
    BOOST_TEST(!p.latency_ms._enabled);
    BOOST_TEST(!p.requests_per_member._enabled);
    BOOST_TEST(!p.overloaded._enabled);
    auto opt = settings();
    opt._backlog_high = 0.0;
    opt._overload_cpu = 0.0;
    // No signal at all: the policy refuses it, so the node must too.
    using policy =
        kythira::layers::layer_capacity_policy<std::uint64_t, std::string, std::uint64_t>;
    BOOST_TEST(!policy{kythira::sns::capacity_detail::policy_config(opt)}.validate());
    BOOST_TEST(policy{kythira::sns::capacity_detail::policy_config(settings())}.validate());
}
