// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Task 4: the workflow engine, the boot node's step agent and the simulated
// driver (.kiro/specs/metal-host-lifecycle/ Requirements 1.5, 5.1, 5.6,
// 5.7 and 16.1). What `plan` decides from each state; whole workflows
// (provision, reprovision, drain, deprovision) run with simulated hosts;
// every command applied twice leaves the registry byte-identical; a boot
// node that crashes mid-step resumes without repeating the power action;
// deadlines, driver failures, retries and the manual driver's open wait;
// and a property test that injects lost and duplicated proposals, lost
// replies, driver failures at every operation, and engine and boot-node
// restarts, then requires every host to reach service once the faults
// stop, with no power action repeated within a step.

#define BOOST_TEST_MODULE metal_workflow_test

#include <boost/test/unit_test.hpp>

#include <kythira/metal/simulated_hosts.hpp>
#include <kythira/metal/workflow.hpp>

#include <algorithm>
#include <cstdint>
#include <memory>
#include <optional>
#include <ostream>
#include <random>
#include <string>
#include <utility>
#include <vector>

namespace m = kythira::metal;

namespace kythira::metal {
auto operator<<(std::ostream& os, host_state s) -> std::ostream& {
    return os << to_string(s);
}
auto operator<<(std::ostream& os, host_goal g) -> std::ostream& {
    return os << to_string(g);
}
}  // namespace kythira::metal

namespace {

using enum m::host_state;

/// A registry that can apply each proposal twice, lose it before it
/// applies, or lose the reply after it applied.
class faulty_registry final : public m::registry_access {
public:
    explicit faulty_registry(m::registry_access& inner) : _inner(inner) {}

    int duplicate_percent = 0;
    int lose_before_percent = 0;
    int lose_reply_percent = 0;
    std::mt19937_64 rng{1};

    auto propose(const m::registry_command& c) -> std::optional<m::registry_result> override {
        if (roll(lose_before_percent)) {
            return std::nullopt;
        }
        auto r = _inner.propose(c);
        if (roll(duplicate_percent)) {
            r = _inner.propose(c);
        }
        if (roll(lose_reply_percent)) {
            return std::nullopt;
        }
        return r;
    }
    auto read(const std::function<void(const m::registry_state_machine<>&)>& f) -> bool override {
        return _inner.read(f);
    }

private:
    auto roll(int percent) -> bool {
        return percent > 0 && static_cast<int>(rng() % 100) < percent;
    }
    m::registry_access& _inner;
};

/// A registry, simulated hosts, a boot node and the engine.
struct world {
    m::local_registry registry;
    faulty_registry faulty{registry};
    m::simulated_fleet fleet;
    m::simulated_drivers drivers{fleet};
    m::workflow_config cfg;
    std::unique_ptr<m::workflow_engine> engine = std::make_unique<m::workflow_engine>(faulty, cfg);
    std::unique_ptr<m::boot_agent> agent =
        std::make_unique<m::boot_agent>("bn-1", faulty, drivers.lookup());
    m::simulated_environment env{fleet, faulty};
    std::int64_t now = 1'000'000;
    bool environment_on = true;

    world() {
        const auto r =
            registry.propose({.now_ms = now,
                              .actor = "operator",
                              .op = m::put_boot_node_command{
                                  .id = "bn-1", .certificate_fingerprint = m::bytes(32, 1)}});
        BOOST_TEST_REQUIRE(r->ok());
    }

    auto add_host(std::uint64_t machine, m::power_driver driver = m::power_driver::simulated,
                  m::host_role role = m::host_role::khold) -> std::uint64_t {
        m::register_host_command c;
        c.role = role;
        c.kind =
            role == m::host_role::vm_host ? m::host_kind::antikythera : m::host_kind::linux_host;
        c.identity.macs = {"02:00:00:00:00:" + std::string(machine < 16 ? "0" : "") + [&] {
            char b[3];
            std::snprintf(b, sizeof(b), "%x", static_cast<unsigned>(machine));
            return std::string(b);
        }()};
        c.power.driver = driver;
        c.boot_node = "bn-1";
        const auto r = registry.propose({.now_ms = now, .actor = "operator", .op = c});
        BOOST_TEST_REQUIRE(r->ok(), r->detail);
        fleet.add(r->id);
        return r->id;
    }

    auto goal(std::uint64_t id, m::host_goal g) -> m::registry_result {
        return *registry.propose({.now_ms = now,
                                  .actor = "operator",
                                  .op = m::set_goal_command{.host_id = id, .goal = g}});
    }

    auto host(std::uint64_t id) -> m::host_record {
        m::host_record out;
        BOOST_TEST_REQUIRE(
            registry.read([&](const m::registry_state_machine<>& sm) { out = *sm.host(id); }));
        return out;
    }

    auto state_blob() -> std::vector<std::byte> {
        std::vector<std::byte> out;
        BOOST_TEST_REQUIRE(
            registry.read([&](const m::registry_state_machine<>& sm) { out = sm.get_state(); }));
        return out;
    }

    /// One round: engine, boot node, the rest of the world.
    auto round(std::int64_t step_ms = 1000) -> void {
        now += step_ms;
        engine->tick(now);
        agent->tick(now);
        if (environment_on) {
            env.tick(now);
        }
    }

    /// Rounds until `done` or `limit` rounds pass.
    template<typename F> auto until(F&& done, int limit = 200) -> bool {
        for (int i = 0; i < limit; ++i) {
            if (done()) {
                return true;
            }
            round();
        }
        return done();
    }

    auto in(std::uint64_t id, m::host_state s) {
        return [this, id, s] { return host(id).state == s; };
    }
};

}  // namespace

BOOST_AUTO_TEST_CASE(plan_from_each_state) {
    m::workflow_config cfg;
    m::host_record h;
    h.host_id = 7;
    h.version = 3;
    h.power.driver = m::power_driver::simulated;
    h.state_entered = 1;
    auto planned = [&]() { return m::plan(h, 5000, cfg); };

    // No goal: nothing, whatever the state.
    BOOST_TEST(!planned().has_value());

    h.goal = m::host_goal::in_service;
    auto op = planned();
    BOOST_TEST_REQUIRE(op.has_value());
    const auto* begin = std::get_if<m::begin_step_command>(&*op);
    BOOST_TEST_REQUIRE(begin != nullptr);
    BOOST_TEST((begin->kind == m::step_kind::netboot));
    BOOST_TEST(begin->deadline_ms == 5000 + cfg.step_deadline_ms);

    // A step under way: wait.
    h.step = {.seq = 1, .kind = m::step_kind::netboot, .state = registered, .state_entered = 1};
    BOOST_TEST(!planned().has_value());
    // Its deadline passed: failed, with why.
    h.step.deadline_ms = 4000;
    op = planned();
    const auto* t = std::get_if<m::transition_command>(&*op);
    BOOST_TEST_REQUIRE(t != nullptr);
    BOOST_TEST((t->to == failed));
    BOOST_TEST(t->expected_version == 3U);
    BOOST_TEST(t->reason.find("deadline") != std::string::npos);
    // A failed step: failed with the driver's error.
    h.step.deadline_ms = 0;
    h.step.status = m::step_status::failed;
    h.step.detail = "BMC timeout";
    op = planned();
    BOOST_TEST(std::get<m::transition_command>(*op).reason == "netboot failed: BMC timeout");

    auto next = [&](m::host_state s, m::host_goal g,
                    bool step_done) -> std::optional<m::host_state> {
        h.state = s;
        h.goal = g;
        h.state_entered = 9;
        h.step = {};
        if (step_done) {
            h.step = {.seq = 4, .state = s, .state_entered = 9, .status = m::step_status::done};
        }
        auto o = planned();
        if (!o) {
            return std::nullopt;
        }
        if (const auto* tr = std::get_if<m::transition_command>(&*o)) {
            return tr->to;
        }
        return s;  // a step begun in place
    };
    using G = m::host_goal;
    BOOST_TEST((next(discovered, G::in_service, false) == booting));
    BOOST_TEST((next(booting, G::in_service, false) == booting));
    BOOST_TEST((next(enrolling, G::in_service, false) == enrolling));
    BOOST_TEST((next(checking, G::in_service, true) == ready));
    BOOST_TEST((next(ready, G::in_service, true) == in_service));
    BOOST_TEST(!next(in_service, G::none, false).has_value());
    BOOST_TEST((next(in_service, G::reprovision, false) == cordoned));
    BOOST_TEST((next(cordoned, G::drained, false) == draining));
    BOOST_TEST((next(draining, G::drained, true) == drained));
    BOOST_TEST((next(drained, G::reprovision, false) == booting));
    BOOST_TEST((next(drained, G::retired, false) == wiping));
    BOOST_TEST((next(wiping, G::retired, true) == retired));
    BOOST_TEST(!next(drained, G::drained, false).has_value());
    BOOST_TEST(!next(lost, G::retired, false).has_value());

    // Failed: only a retry moves it, back where it was.
    h.state = failed;
    h.failed_from = booting;
    BOOST_TEST(!planned().has_value());
    h.retry_pending = true;
    BOOST_TEST((std::get<m::transition_command>(*planned()).to == booting));

    // A manual driver's power step waits without a deadline unless set.
    h = {};
    h.host_id = 1;
    h.state_entered = 1;
    h.goal = G::in_service;
    h.power.driver = m::power_driver::manual;
    BOOST_TEST(std::get<m::begin_step_command>(*planned()).deadline_ms == 0);
    cfg.manual_deadline_ms = 3'600'000;
    BOOST_TEST(std::get<m::begin_step_command>(*planned()).deadline_ms == 5000 + 3'600'000);
    // Per-role deadlines.
    h.power.driver = m::power_driver::simulated;
    cfg.role_deadline_ms[m::host_role::khold] = 60'000;
    BOOST_TEST(std::get<m::begin_step_command>(*planned()).deadline_ms == 65'000);
}

BOOST_AUTO_TEST_CASE(a_host_goes_from_registered_to_service_and_back_out) {
    world w;
    std::vector<std::string> acted;
    w.fleet.on_power_action([&](std::uint64_t host, std::string_view action) {
        acted.push_back(std::to_string(host) + " " + std::string(action));
    });
    const auto id = w.add_host(1);
    BOOST_TEST(w.goal(id, m::host_goal::in_service).ok());
    BOOST_TEST_REQUIRE(w.until(w.in(id, in_service)), "stuck in " << w.host(id).state);
    auto h = w.host(id);
    BOOST_TEST((h.goal == m::host_goal::none));
    BOOST_TEST(h.certificate_serial == "sim-1-2");
    BOOST_TEST(h.pinned_pcrs.size() == 3U);
    // Two netboots (discovery image, role image), one power action each:
    // power on, then a cycle of the running host.
    BOOST_TEST(w.fleet.machine(id)->network_boots == 2U);
    BOOST_TEST(w.fleet.machine(id)->power_actions == 2U);
    // Each is told to the fleet's observer, as the daemon logs it.
    const auto tag = std::to_string(id);
    const std::vector<std::string> told{tag + " power_on", tag + " power_cycle"};
    BOOST_TEST(acted == told, boost::test_tools::per_element());

    // Reprovision: drained and booted again, new certificate.
    BOOST_TEST(w.goal(id, m::host_goal::reprovision).ok());
    BOOST_TEST_REQUIRE(w.until([&] {
        const auto x = w.host(id);
        return x.state == in_service && x.goal == m::host_goal::none;
    }));
    BOOST_TEST(w.host(id).certificate_serial == "sim-1-3");

    // Drain, then deprovision.
    BOOST_TEST(w.goal(id, m::host_goal::drained).ok());
    BOOST_TEST_REQUIRE(w.until(w.in(id, drained)));
    BOOST_TEST(w.goal(id, m::host_goal::retired).ok());
    BOOST_TEST_REQUIRE(w.until(w.in(id, retired)));
    BOOST_TEST(w.fleet.machine(id)->power_actions == 4U);

    // The history reads as the workflow.
    std::vector<m::host_state> path;
    for (const auto& e : w.host(id).events) {
        if (e.kind == m::event_kind::transition) {
            path.push_back(e.to);
        }
    }
    const std::vector<m::host_state> want = {discovered, booting,  enrolling, checking,   ready,
                                             in_service, cordoned, draining,  drained,    booting,
                                             enrolling,  checking, ready,     in_service, cordoned,
                                             draining,   drained,  wiping,    retired};
    BOOST_TEST(path == want, boost::test_tools::per_element());
}

BOOST_AUTO_TEST_CASE(every_command_applied_twice_changes_nothing) {
    // The same rounds, once plainly and once with every proposal applied
    // twice: the registries end byte-identical.
    auto run = [](int duplicate) {
        world w;
        w.faulty.duplicate_percent = duplicate;
        const auto a = w.add_host(1);
        const auto b = w.add_host(2);
        w.goal(a, m::host_goal::in_service);
        w.goal(b, m::host_goal::in_service);
        w.until(w.in(a, in_service));
        w.goal(a, m::host_goal::retired);
        w.until(w.in(a, retired));
        for (int i = 0; i < 20; ++i) {
            w.round();
        }
        return std::make_pair(
            w.state_blob(), w.fleet.machine(a)->power_actions + w.fleet.machine(b)->power_actions);
    };
    const auto once = run(0);
    const auto twice = run(100);
    BOOST_TEST((once.first == twice.first));
    BOOST_TEST(once.second == twice.second);
}

BOOST_AUTO_TEST_CASE(a_boot_node_that_crashes_mid_step_does_not_act_twice) {
    world w;
    const auto id = w.add_host(1);
    w.goal(id, m::host_goal::in_service);
    w.engine->tick(++w.now);  // begins the netboot step
    BOOST_TEST_REQUIRE(w.host(id).step.seq == 1U);

    // The boot node acts, but its `done` report is lost, and then it
    // crashes. Its successor reads the power state, sees the host on, and
    // reports done without powering it again.
    w.faulty.lose_before_percent = 0;
    {
        // Lose only the second proposal (done): started applies.
        int n = 0;
        class lose_second final : public m::registry_access {
        public:
            lose_second(m::registry_access& in, int& n) : _in(in), _n(n) {}
            auto propose(const m::registry_command& c)
                -> std::optional<m::registry_result> override {
                if (++_n == 2) {
                    return std::nullopt;
                }
                return _in.propose(c);
            }
            auto read(const std::function<void(const m::registry_state_machine<>&)>& f)
                -> bool override {
                return _in.read(f);
            }

        private:
            m::registry_access& _in;
            int& _n;
        } lossy(w.registry, n);
        m::boot_agent crashing("bn-1", lossy, w.drivers.lookup());
        crashing.tick(++w.now);
    }
    BOOST_TEST((w.host(id).step.status == m::step_status::running));
    BOOST_TEST(w.fleet.machine(id)->power_actions == 1U);
    m::boot_agent successor("bn-1", w.registry, w.drivers.lookup());
    successor.tick(++w.now);
    BOOST_TEST((w.host(id).step.status == m::step_status::done));
    BOOST_TEST(w.fleet.machine(id)->power_actions == 1U);

    // A `started` whose reply was lost: the same agent acts once it sees
    // `running`, exactly once.
    world v;
    const auto vid = v.add_host(1);
    v.goal(vid, m::host_goal::in_service);
    v.engine->tick(++v.now);
    v.faulty.lose_reply_percent = 100;
    v.agent->tick(++v.now);  // started applied, reply lost: no action
    BOOST_TEST((v.host(vid).step.status == m::step_status::running));
    BOOST_TEST(v.fleet.machine(vid)->power_actions == 0U);
    v.faulty.lose_reply_percent = 0;
    v.agent->tick(++v.now);
    BOOST_TEST(v.fleet.machine(vid)->power_actions == 1U);
    BOOST_TEST((v.host(vid).step.status == m::step_status::done));
}

BOOST_AUTO_TEST_CASE(a_member_that_takes_over_plays_a_boot_it_never_saw) {
    // Each member keeps its simulated fleet in memory. The member that
    // powers the host dies before its environment plays the boot; the
    // member that leads next finds the netboot powered, plays the boot
    // itself, and the host goes on to service.
    world w;
    const auto id = w.add_host(1);
    w.goal(id, m::host_goal::in_service);
    w.engine->tick(++w.now);
    w.agent->tick(++w.now);
    const auto powered = w.host(id);
    BOOST_TEST_REQUIRE(powered.step.powered);
    BOOST_TEST((powered.state == registered));
    BOOST_TEST(w.fleet.machine(id)->power_actions == 1U);

    m::simulated_fleet fleet;
    m::simulated_drivers drivers{fleet};
    m::boot_agent agent("bn-1", w.registry, drivers.lookup());
    m::simulated_environment env{fleet, w.registry};
    for (int i = 0; i < 200 && w.host(id).state != in_service; ++i) {
        w.now += 1000;
        w.engine->tick(w.now);
        agent.tick(w.now);
        env.tick(w.now);
    }
    BOOST_TEST_REQUIRE((w.host(id).state == in_service), "stuck in " << w.host(id).state);
    // The first boot was played once, by the new member; the role image's
    // boot is the only power action the new member took.
    BOOST_TEST(fleet.machine(id)->network_boots == 2U);
    BOOST_TEST(fleet.machine(id)->power_actions == 1U);
}

BOOST_AUTO_TEST_CASE(deadlines_driver_failures_and_retries) {
    world w;
    const auto id = w.add_host(1);
    // No discovery report ever comes: the step's deadline fails the host.
    w.environment_on = false;
    w.goal(id, m::host_goal::in_service);
    for (int i = 0; i < 5; ++i) {
        w.round();
    }
    BOOST_TEST((w.host(id).state == registered));
    w.round(w.cfg.step_deadline_ms + 1);
    BOOST_TEST_REQUIRE(w.until(w.in(id, failed), 3));
    BOOST_TEST(w.host(id).failure_reason.find("discovery report") != std::string::npos);
    BOOST_TEST(w.fleet.machine(id)->power_actions == 1U);

    // Asking again retries from where it failed, with a new step.
    w.environment_on = true;
    BOOST_TEST(w.goal(id, m::host_goal::in_service).ok());
    BOOST_TEST_REQUIRE(w.until(w.in(id, in_service)));
    BOOST_TEST(w.host(id).step.seq > 1U);

    // A driver error fails the step with that error, and nothing retries
    // the power action.
    world d;
    const auto did = d.add_host(1);
    d.fleet.set_fault([](std::uint64_t, std::string_view op) -> std::optional<std::string> {
        if (op == "power_on") {
            return "BMC did not answer within 10 s";
        }
        return std::nullopt;
    });
    d.goal(did, m::host_goal::in_service);
    BOOST_TEST_REQUIRE(d.until(d.in(did, failed), 10));
    BOOST_TEST(d.host(did).failure_reason == "netboot failed: BMC did not answer within 10 s");
    for (int i = 0; i < 10; ++i) {
        d.round();
    }
    BOOST_TEST((d.host(did).state == failed));
    BOOST_TEST(d.fleet.machine(did)->power_actions == 0U);

    // Checks that fail stop the host before service.
    world c;
    const auto cid = c.add_host(1);
    c.env.checks_pass = [](std::uint64_t) { return false; };
    c.goal(cid, m::host_goal::in_service);
    BOOST_TEST_REQUIRE(c.until(c.in(cid, failed)));
    BOOST_TEST((c.host(cid).failed_from == checking));
    BOOST_TEST(c.host(cid).failure_reason ==
               "checks failed: drive sim-" + std::to_string(cid) + "-boot is unhealthy");
}

BOOST_AUTO_TEST_CASE(a_manual_driver_waits_without_a_deadline) {
    world w;
    m::register_host_command c;
    c.identity.macs = {"02:00:00:00:00:31"};
    c.power.driver = m::power_driver::manual;
    c.boot_node = "bn-1";
    const auto id = w.registry.propose({.now_ms = w.now, .actor = "operator", .op = c})->id;
    w.goal(id, m::host_goal::in_service);
    w.round();
    BOOST_TEST(w.host(id).step.deadline_ms == 0);
    // Requirement 5.5: the boot node posts the operator task and waits,
    // with no deadline, however long the operator takes.
    for (int i = 0; i < 50; ++i) {
        w.round();
    }
    auto h = w.host(id);
    BOOST_TEST((h.state == registered));
    BOOST_TEST((h.step.status == m::step_status::running));
    BOOST_TEST(h.step.detail ==
               "power on host " + std::to_string(id) +
                   ", or power cycle it if it is on, and choose network boot; then run "
                   "ConfirmPowerTask");
    BOOST_TEST(h.events.back().detail.find("power action started: power on host") !=
               std::string::npos);
    // The operator confirms each task (ConfirmPowerTask): the discovery
    // boot, then the role image's, and the host goes into service.
    int confirmed = 0;
    BOOST_TEST_REQUIRE(w.until(
        [&] {
            h = w.host(id);
            if (h.step.status == m::step_status::running && !h.step.powered &&
                m::needs_power(h.step.kind)) {
                const auto r =
                    w.registry.propose({.now_ms = w.now,
                                        .actor = "operator",
                                        .op = m::step_power_command{.host_id = id,
                                                                    .seq = h.step.seq,
                                                                    .phase = m::power_phase::done,
                                                                    .detail = {}}});
                BOOST_TEST_REQUIRE(r->ok(), r->detail);
                ++confirmed;
            }
            return h.state == in_service;
        },
        200));
    BOOST_TEST(confirmed == 2);
}

BOOST_AUTO_TEST_CASE(random_faults_then_every_host_reaches_service) {
    std::size_t failures = 0;
    std::size_t retries = 0;
    for (std::uint64_t seed = 1; seed <= 12; ++seed) {
        BOOST_TEST_CONTEXT("seed " << seed) {
            world w;
            std::mt19937_64 rng(seed);
            w.faulty.rng.seed(seed * 7919);
            w.faulty.duplicate_percent = 15;
            w.faulty.lose_before_percent = 10;
            w.faulty.lose_reply_percent = 10;
            bool driver_faults = true;
            w.fleet.set_fault([&](std::uint64_t, std::string_view) -> std::optional<std::string> {
                if (driver_faults && rng() % 100 < 4) {
                    return "injected driver timeout";
                }
                return std::nullopt;
            });
            w.cfg.step_deadline_ms = 20'000;
            w.engine = std::make_unique<m::workflow_engine>(w.faulty, w.cfg);
            std::vector<std::uint64_t> ids;
            for (std::uint64_t i = 1; i <= 6; ++i) {
                ids.push_back(w.add_host(i));
                w.goal(ids.back(), m::host_goal::in_service);
            }
            auto chaos_round = [&] {
                w.now += 1000;
                const auto r = rng() % 100;
                if (r < 5) {
                    // A new leader: a fresh engine.
                    w.engine = std::make_unique<m::workflow_engine>(w.faulty, w.cfg);
                } else if (r < 10) {
                    // The boot node crashes and restarts.
                    w.agent = std::make_unique<m::boot_agent>("bn-1", w.faulty, w.drivers.lookup());
                }
                if (rng() % 4 != 0) {
                    w.engine->tick(w.now);
                }
                if (rng() % 4 != 0) {
                    w.agent->tick(w.now);
                }
                if (rng() % 4 != 0) {
                    w.env.tick(w.now);  // reports lost or late
                }
                for (auto id : ids) {
                    if (w.host(id).state == failed && rng() % 10 == 0) {
                        ++retries;
                        w.goal(id, m::host_goal::in_service);
                    }
                }
            };
            for (int i = 0; i < 400; ++i) {
                chaos_round();
            }
            for (auto id : ids) {
                const auto h = w.host(id);
                failures += std::ranges::any_of(h.events,
                                                [](const m::host_event& e) {
                                                    return e.kind == m::event_kind::transition &&
                                                           e.to == failed;
                                                })
                                ? 1
                                : 0;
            }
            // The faults stop; the operator retries what failed.
            w.faulty.duplicate_percent = 0;
            w.faulty.lose_before_percent = 0;
            w.faulty.lose_reply_percent = 0;
            driver_faults = false;
            const bool all = w.until(
                [&] {
                    bool every = true;
                    for (auto id : ids) {
                        const auto h = w.host(id);
                        if (h.state == failed && !h.retry_pending) {
                            w.goal(id, m::host_goal::in_service);
                        }
                        every = every && h.state == in_service;
                    }
                    return every;
                },
                400);
            BOOST_TEST(all);
            for (auto id : ids) {
                const auto h = w.host(id);
                BOOST_TEST((h.state == in_service), "host " << id << " is " << h.state);
                // No power action repeated within a step: at most one per
                // power step begun.
                std::uint64_t power_steps = 0;
                for (const auto& e : h.events) {
                    power_steps +=
                        e.kind == m::event_kind::step && (e.detail.ends_with("netboot begun") ||
                                                          e.detail.ends_with("wipe begun"))
                            ? 1
                            : 0;
                }
                BOOST_TEST(w.fleet.machine(id)->power_actions <= power_steps,
                           "host " << id << ": " << w.fleet.machine(id)->power_actions
                                   << " power actions for " << power_steps << " power steps");
            }
        }
    }
    BOOST_TEST_MESSAGE("hosts that failed under faults " << failures << ", retries " << retries);
    BOOST_TEST(failures > 5U);
    BOOST_TEST(retries > 5U);
}

// az-cold-start task 3 (Requirements 5.2-5.4): the `simulated` driver
// holds a power-on policy as a BMC does, and the fleet applies it when
// mains power returns: every host that should come back does, after its
// own delay and in that order, with no driver action and without anything
// waiting on another host. A BMC with no delay powers on at once.
BOOST_AUTO_TEST_CASE(the_simulated_fleet_powers_on_by_policy_after_an_outage) {
    m::simulated_fleet fleet;
    m::simulated_drivers drivers(fleet);
    auto lookup = drivers.lookup();
    auto host = [](std::uint64_t id) {
        m::host_record h;
        h.host_id = id;
        h.power.driver = m::power_driver::simulated;
        return h;
    };
    // Hosts 1-3 wait 0, 65 and 185 s; 4 stays off; 5 comes back only if it
    // was on; 6's BMC has no delay.
    const std::vector<std::pair<std::uint64_t, m::power_on_policy>> policies{
        {1, {.restore = m::power_restore::always_on, .delay_s = 0}},
        {2, {.restore = m::power_restore::always_on, .delay_s = 65}},
        {3, {.restore = m::power_restore::always_on, .delay_s = 185}},
        {4, {.restore = m::power_restore::always_off, .delay_s = 0}},
        {5, {.restore = m::power_restore::last_state, .delay_s = 10}},
        {6, {.restore = m::power_restore::always_on, .delay_s = 300}},
    };
    fleet.add(6).delay_supported = false;
    for (const auto& [id, p] : policies) {
        auto* d = lookup(host(id));
        BOOST_TEST_REQUIRE(d != nullptr);
        auto got = d->apply_power_policy(p);
        BOOST_TEST_REQUIRE(got.ok(), got.error());
        BOOST_TEST(m::power_policy_fault(p, got.value()).has_value() == (id == 6));
        BOOST_TEST(!lookup(host(id))->power_on().has_value());
    }
    BOOST_TEST(!lookup(host(5))->power_off().has_value());  // 5 off before the outage

    fleet.lose_power();
    for (auto& [id, mm] : fleet.machines()) {
        BOOST_TEST((mm.power == m::power_state::off));
    }
    const std::int64_t t0 = 1'000'000;
    fleet.restore_power(t0);
    BOOST_TEST((fleet.advance(t0) == std::vector<std::uint64_t>{1, 6}));
    BOOST_TEST(fleet.advance(t0 + 64'999).empty());
    BOOST_TEST((fleet.advance(t0 + 65'000) == std::vector<std::uint64_t>{2}));
    BOOST_TEST((fleet.advance(t0 + 600'000) == std::vector<std::uint64_t>{3}));
    for (const auto& [id, want_on] : std::vector<std::pair<std::uint64_t, bool>>{
             {1, true}, {2, true}, {3, true}, {4, false}, {5, false}, {6, true}}) {
        const auto& mm = *fleet.machine(id);
        BOOST_TEST(((mm.power == m::power_state::on) == want_on), "host " << id);
        BOOST_TEST(mm.restored_boots == (want_on ? 1U : 0U), "host " << id);
        // The driver powered each on once before the outage, never after.
        BOOST_TEST(mm.power_actions == 1U, "host " << id);
    }

    // A second outage while 5 is on: `last_state` brings it back.
    BOOST_TEST(!lookup(host(5))->power_on().has_value());
    fleet.lose_power();
    fleet.restore_power(t0);
    BOOST_TEST((fleet.advance(t0 + 10'000) == std::vector<std::uint64_t>{1, 6, 5}));
    // Power lost again before 2 and 3 came back: nothing is left pending.
    fleet.lose_power();
    BOOST_TEST(fleet.advance(t0 + 600'000).empty());

    // A failing BMC call is the driver's error.
    fleet.set_fault([](std::uint64_t, std::string_view op) -> std::optional<std::string> {
        if (op == "apply_power_policy") {
            return "BMC busy";
        }
        return std::nullopt;
    });
    BOOST_TEST(!lookup(host(1))->apply_power_policy({}).ok());
}

// az-cold-start task 12 (Requirement 7): a new leader that finds the
// hosts' boot nodes silent begins recovery mode; under it no host fails for
// a missed deadline and no drain starts; it ends when enough hosts have
// reported, when its time runs out, or by the operator, recording the
// hosts still silent; and steps under way get their deadline again.
BOOST_AUTO_TEST_CASE(recovery_mode_holds_off_silence_until_the_fleet_reports) {
    world w;
    std::vector<std::uint64_t> ids;
    for (std::uint64_t k = 1; k <= 4; ++k) {
        ids.push_back(w.add_host(k));
        w.goal(ids.back(), m::host_goal::in_service);
    }
    // Every boot is played by the environment, so the boot node is seen.
    BOOST_TEST_REQUIRE(w.until([&] {
        return std::ranges::all_of(ids, [&](auto id) { return w.host(id).state == in_service; });
    }));
    auto recovery = [&] {
        m::recovery_record out;
        BOOST_TEST_REQUIRE(
            w.registry.read([&](const m::registry_state_machine<>& sm) { out = sm.recovery(); }));
        return out;
    };
    auto seen = [&] {
        BOOST_TEST_REQUIRE(w.registry
                               .propose({.now_ms = w.now,
                                         .actor = "boot-node/bn-1",
                                         .op = m::boot_node_seen_command{.id = "bn-1"}})
                               ->ok());
    };
    // A leader change with the boot node seen just now: no recovery.
    seen();
    w.engine = std::make_unique<m::workflow_engine>(w.faulty, w.cfg);
    w.round();
    BOOST_TEST(!recovery().active);
    BOOST_TEST(!w.engine->recovering());

    // The AZ loses power for an hour; the first leader after it finds the
    // boot node unseen, so every in-service host counts as unlinked.
    w.now += 3'600'000;
    w.engine = std::make_unique<m::workflow_engine>(w.faulty, w.cfg);
    w.round();
    auto rv = recovery();
    BOOST_TEST_REQUIRE(rv.active);
    BOOST_TEST((rv.entry == raft::recovery_entry::mass_silence_at_start));
    BOOST_TEST(rv.ends_by_ms == rv.began_ms + 30 * 60'000);
    // Only the first pass judges: the boot node stays silent, nothing more.
    w.round();
    BOOST_TEST(recovery().version == rv.version);

    // Under it: an operator's drain waits, and a host stuck in a step past
    // its deadline does not fail.
    const auto draining_host = ids[0];
    BOOST_TEST(w.goal(draining_host, m::host_goal::drained).ok());
    w.round();
    BOOST_TEST((w.host(draining_host).state == in_service));

    // Three of four report (an enrollment in place, say); 75 % < 95 %.
    auto report = [&](std::uint64_t id) {
        BOOST_TEST_REQUIRE(
            w.registry
                .propose({.now_ms = w.now,
                          .actor = "host/" + std::to_string(id) + " via boot-node/bn-1",
                          .op =
                              m::set_certificate_command{
                                  .host_id = id, .certificate_serial = "c" + std::to_string(id)}})
                ->ok());
    };
    for (const auto id : {ids[1], ids[2], ids[3]}) {
        report(id);
    }
    w.round();
    BOOST_TEST(recovery().active);
    report(ids[0]);
    w.round();
    rv = recovery();
    BOOST_TEST(!rv.active);
    BOOST_TEST((rv.exit == raft::recovery_exit::hosts_reported));
    BOOST_TEST(rv.still_silent.empty());
    // Out of it, the drain asked for starts.
    BOOST_TEST_REQUIRE(w.until(w.in(draining_host, drained)));

    // A drill: nobody reports, it times out with the silent hosts listed,
    // each given an event.
    BOOST_TEST(w.registry
                   .propose({.now_ms = w.now,
                             .actor = "operator",
                             .op = m::begin_recovery_command{.max_duration_ms = 60'000}})
                   ->ok());
    w.round(30'000);
    BOOST_TEST(recovery().active);
    w.round(31'000);
    rv = recovery();
    BOOST_TEST(!rv.active);
    BOOST_TEST((rv.exit == raft::recovery_exit::timed_out));
    BOOST_TEST((rv.still_silent == std::vector<std::uint64_t>{ids[1], ids[2], ids[3]}));
    const auto events = w.host(ids[1]).events;
    BOOST_TEST(events.back().detail.find("silent when recovery mode ended (timed_out)") !=
               std::string::npos);
}

// Requirement 7.2 and the hand-off of 7.4, step by step through `plan`: a
// missed deadline fails nothing in recovery mode, and a step begun before
// it ended gets its whole deadline from the end.
BOOST_AUTO_TEST_CASE(plan_withholds_deadlines_in_recovery_and_restarts_them_after) {
    m::workflow_config cfg;
    m::host_record h;
    h.host_id = 7;
    h.state = enrolling;
    h.state_entered = 3;
    h.step = {.seq = 1,
              .kind = m::step_kind::enroll,
              .state = enrolling,
              .state_entered = 3,
              .begun_ms = 1'000,
              .deadline_ms = 1'000 + cfg.step_deadline_ms,
              .status = m::step_status::running};
    const auto late = h.step.deadline_ms + 1;
    auto fails = [&](const m::plan_context& ctx, std::int64_t now) {
        const auto op = m::plan(h, now, cfg, ctx);
        const auto* t = op ? std::get_if<m::transition_command>(&*op) : nullptr;
        return t != nullptr && t->to == failed;
    };
    BOOST_TEST(fails({}, late));
    BOOST_TEST(!fails({.recovering = true}, late));
    // Recovery ended at `late`: the step has until late + its deadline.
    const m::plan_context after{.recovery_ended_ms = late};
    BOOST_TEST(!fails(after, late + cfg.step_deadline_ms));
    BOOST_TEST(fails(after, late + cfg.step_deadline_ms + 1));
    // A step begun after recovery ended keeps its own deadline.
    h.step.begun_ms = late + 1;
    h.step.deadline_ms = late + 2;
    BOOST_TEST(fails(after, late + 3));
}

// az-cold-start task 2b (Requirements 5.6, 5.7): the boot node sets each
// host's power-on policy through its driver once, sets it again when it
// changes or did not take in a way setting can mend, reads every BMC again
// a day later for the settings check, and leaves manual and helm hosts
// alone.
BOOST_AUTO_TEST_CASE(boot_nodes_push_power_on_policies_and_check_them_again) {
    world w;
    w.environment_on = false;
    const auto a = w.add_host(1);
    const auto b = w.add_host(2);
    const auto manual = w.add_host(3, m::power_driver::manual);
    w.round();
    for (const auto id : {a, b}) {
        const auto h = w.host(id);
        BOOST_TEST_REQUIRE(h.power_policy.has_value(), "host " << id);
        BOOST_TEST(!h.power_policy->fault().has_value(), *h.power_policy->fault());
        BOOST_TEST((w.fleet.machine(id)->policy == h.power_policy->policy));
    }
    BOOST_TEST(!w.host(manual).power_policy.has_value());
    // Nothing owed now: no BMC call on the next pass.
    std::vector<std::string> calls;
    w.fleet.set_fault([&](std::uint64_t id, std::string_view op) -> std::optional<std::string> {
        if (op.find("policy") != std::string_view::npos) {
            calls.push_back(std::to_string(id) + " " + std::string(op));
        }
        return std::nullopt;
    });
    w.round();
    BOOST_TEST(calls.empty());

    // A tier change moves b's delay: set again, once.
    BOOST_TEST_REQUIRE(w.registry
                           .propose({.now_ms = w.now,
                                     .actor = "operator",
                                     .op = m::set_power_on_command{.host_id = b, .tier = 3}})
                           ->ok());
    w.round();
    w.round();
    // (The simulated BMC reads back what it set, as the driver call does.)
    BOOST_TEST(std::ranges::count(calls, std::to_string(b) + " apply_power_policy") == 1);
    BOOST_TEST(std::ranges::count_if(calls, [&](const std::string& c) {
                   return !c.starts_with(std::to_string(b) + " ");
               }) == 0);
    BOOST_TEST(w.fleet.machine(b)->policy.delay_s >= 300U);

    // Someone changed a's BMC by hand: the daily re-read finds it, and the
    // next set mends it after the retry wait.
    calls.clear();
    w.fleet.machine(a)->policy.restore = m::power_restore::always_off;
    w.round(m::power_policy_recheck_ms);
    BOOST_TEST(std::ranges::count(calls, std::to_string(a) + " read_power_policy") == 1);
    BOOST_TEST(w.host(a).power_policy->fault().has_value());
    w.round(m::power_policy_retry_ms);
    BOOST_TEST(std::ranges::count(calls, std::to_string(a) + " apply_power_policy") == 1);
    BOOST_TEST(!w.host(a).power_policy->fault().has_value());

    // A BMC error is reported and tried again after the wait, not at once.
    calls.clear();
    bool failing = true;
    w.fleet.set_fault([&](std::uint64_t id, std::string_view op) -> std::optional<std::string> {
        if (op.find("policy") != std::string_view::npos) {
            calls.push_back(std::to_string(id) + " " + std::string(op));
            if (failing && id == a) {
                return "BMC busy";
            }
        }
        return std::nullopt;
    });
    BOOST_TEST_REQUIRE(w.registry
                           .propose({.now_ms = w.now,
                                     .actor = "operator",
                                     .op = m::set_power_on_command{.host_id = a, .tier = 2}})
                           ->ok());
    w.round();
    BOOST_TEST(w.host(a).power_policy->error == "BMC busy");
    w.round();
    BOOST_TEST(std::ranges::count(calls, std::to_string(a) + " apply_power_policy") == 1);
    failing = false;
    w.round(m::power_policy_retry_ms);
    BOOST_TEST(w.host(a).power_policy->error.empty());
    BOOST_TEST(!w.host(a).power_policy->fault().has_value());

    // A BMC without a delay is reported and not set again: it cannot do
    // more, so only the daily re-read calls it.
    calls.clear();
    w.fleet.machine(b)->delay_supported = false;
    w.round(m::power_policy_recheck_ms);
    BOOST_TEST(w.host(b).power_policy->fault().has_value());
    w.round(m::power_policy_retry_ms);
    BOOST_TEST(std::ranges::count(calls, std::to_string(b) + " apply_power_policy") == 0);
}

// At most power_policies_per_pass BMC calls a pass.
BOOST_AUTO_TEST_CASE(policy_pushes_are_bounded_per_pass) {
    world w;
    w.environment_on = false;
    for (std::uint64_t k = 1; k <= m::power_policies_per_pass + 3; ++k) {
        (void)w.add_host(k);
    }
    std::size_t calls = 0;
    w.fleet.set_fault([&](std::uint64_t, std::string_view op) -> std::optional<std::string> {
        calls += op == "apply_power_policy" ? 1 : 0;
        return std::nullopt;
    });
    w.round();
    BOOST_TEST(calls == m::power_policies_per_pass);
    w.round();
    BOOST_TEST(calls == m::power_policies_per_pass + 3);
}
