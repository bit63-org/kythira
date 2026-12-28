// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Task 11: joining hosts to their owning services and draining them
// (.kiro/specs/metal-host-lifecycle/ Requirements 8.1-8.5 and 10.1-10.7).
// Who owns which host; the wire, round-tripped and refused strictly, with
// seeded mutations through both decoders; and whole workflows through the
// service agent over simulated EC2, khold and S3: join and placement only
// in service, refreshes on cordon and on a re-spined rack, drains that move
// data over several passes, a storage vm_host with service VMs drained by
// all three at once, a refusal that fails the drain and a forced retry
// that finishes with what it left degraded, the EC2 deadline, an
// unreachable service, and a new leader's agent telling every service
// again.

#define BOOST_TEST_MODULE metal_service_link_test

#include <boost/test/unit_test.hpp>

#include <kythira/metal/service_link.hpp>
#include <kythira/metal/simulated_hosts.hpp>
#include <kythira/metal/workflow.hpp>

#include <cstdint>
#include <memory>
#include <ostream>
#include <random>
#include <string>
#include <tuple>
#include <vector>

namespace m = kythira::metal;

namespace kythira::metal {
auto operator<<(std::ostream& os, host_state s) -> std::ostream& {
    return os << to_string(s);
}
auto operator<<(std::ostream& os, link_status s) -> std::ostream& {
    return os << to_string(s);
}
}  // namespace kythira::metal

namespace {

using enum m::host_state;
using m::owning_service;

auto sample_layout() -> m::service_layout {
    return {.vms = {{.service = m::service_kind::khold,
                     .drives = {"D1"},
                     .cpus = "8-9",
                     .memory_mib = 4096,
                     .net = "vf 0000:41:00.0/1"},
                    {.service = m::service_kind::s3_storage,
                     .drives = {"D2"},
                     .cpus = "10-11",
                     .memory_mib = 4096,
                     .net = "vf 0000:41:00.0/2"}},
            .mixed = false};
}

/// A registry, simulated hosts and services, and the leader's three
/// passes: engine, boot agent, service agent.
struct world {
    m::local_registry registry;
    m::simulated_fleet fleet;
    m::simulated_drivers drivers{fleet};
    m::simulated_services services;
    m::workflow_config cfg;
    std::unique_ptr<m::workflow_engine> engine =
        std::make_unique<m::workflow_engine>(registry, cfg);
    m::boot_agent boot{"bn-1", registry, drivers.lookup()};
    std::unique_ptr<m::service_agent> agent =
        std::make_unique<m::service_agent>(registry, services.lookup());
    m::simulated_environment env{fleet, registry};
    std::int64_t now = 1'000'000;

    world() {
        env.play_services = false;
        put(m::put_boot_node_command{.id = "bn-1", .certificate_fingerprint = m::bytes(32, 1)});
        put(m::register_rack_command{.id = "r1", .spine = "spine-a", .power_domain = "pdu-1"});
    }

    auto put(m::registry_operation op) -> m::registry_result {
        const auto r =
            registry.propose({.now_ms = ++now, .actor = "operator", .op = std::move(op)});
        BOOST_TEST_REQUIRE(r.has_value());
        BOOST_TEST_REQUIRE(r->ok(), r->detail);
        return *r;
    }

    auto add_host(std::uint64_t machine, m::host_role role, m::service_layout layout = {})
        -> std::uint64_t {
        m::register_host_command c;
        c.role = role;
        c.kind =
            role == m::host_role::vm_host ? m::host_kind::antikythera : m::host_kind::linux_host;
        char mac[18];
        std::snprintf(mac, sizeof(mac), "02:00:00:00:01:%02x", static_cast<unsigned>(machine));
        c.identity = {.ek_hash = m::bytes(32, static_cast<std::uint8_t>(machine)),
                      .macs = {mac},
                      .serial = "SN-" + std::to_string(machine)};
        c.power.driver = m::power_driver::simulated;
        c.boot_node = "bn-1";
        c.rack = "r1";
        c.layout = std::move(layout);
        return put(c).id;
    }

    auto goal(std::uint64_t id, m::host_goal g, bool force = false, std::int64_t window = 0)
        -> m::registry_result {
        const auto r = registry.propose(
            {.now_ms = ++now,
             .actor = "operator",
             .op = m::set_goal_command{
                 .host_id = id, .goal = g, .force = force, .drain_window_ms = window}});
        return *r;
    }

    auto pass() -> void {
        now += 1000;
        (void)engine->tick(now);
        (void)boot.tick(now);
        (void)env.tick(now);
        (void)agent->tick(now);
    }

    auto host(std::uint64_t id) -> m::host_record {
        m::host_record out;
        BOOST_TEST_REQUIRE(
            registry.read([&](const m::registry_state_machine<>& sm) { out = *sm.host(id); }));
        return out;
    }

    template<typename Pred> auto until(Pred p, int passes = 200) -> bool {
        for (int i = 0; i < passes; ++i) {
            if (p()) {
                return true;
            }
            pass();
        }
        return p();
    }

    auto in(std::uint64_t id, m::host_state s) {
        return [this, id, s] { return host(id).state == s; };
    }

    auto provision(std::uint64_t id) -> void {
        BOOST_TEST_REQUIRE(goal(id, m::host_goal::in_service).ok());
        BOOST_TEST_REQUIRE(until(in(id, in_service)), "stuck in " << host(id).state);
        pass();  // the refresh that says in_service
    }
};

}  // namespace

BOOST_AUTO_TEST_CASE(who_owns_which_host) {
    m::host_record h;
    h.role = m::host_role::khold;
    BOOST_TEST((m::owning_services(h) == std::vector{owning_service::khold}));
    h.role = m::host_role::s3_storage;
    BOOST_TEST((m::owning_services(h) == std::vector{owning_service::s3_storage}));
    h.role = m::host_role::vm_host;
    BOOST_TEST((m::owning_services(h) == std::vector{owning_service::ec2}));
    h.layout = sample_layout();
    BOOST_TEST((m::owning_services(h) == std::vector{owning_service::ec2, owning_service::khold,
                                                     owning_service::s3_storage}));
    const auto v = m::service_view(h, nullptr);
    BOOST_TEST(v.dedicated());
    h.layout.mixed = true;
    BOOST_TEST(!m::service_view(h, nullptr).dedicated());
}

BOOST_AUTO_TEST_CASE(the_wire_round_trips_and_refuses_strictly) {
    m::link_request r{.call = m::link_call::drain,
                      .service = owning_service::khold,
                      .host = {.host_id = 7,
                               .cls = m::host_class::storage,
                               .role = m::host_role::vm_host,
                               .kind = m::host_kind::antikythera,
                               .state = draining,
                               .rack = "r1",
                               .spine = "spine-a",
                               .power_domain = "pdu-1",
                               .service_vms = {m::service_kind::khold},
                               .mixed = false,
                               .certificate_serial = "0a"},
                      .drain = {.force = true, .deadline_ms = 123'456}};
    auto d = m::decode_link_request(m::encode_link_request(r));
    BOOST_TEST_REQUIRE(d.ok(), d.error());
    BOOST_TEST((*d == r));
    r.call = m::link_call::join;
    r.drain = {};
    d = m::decode_link_request(m::encode_link_request(r));
    BOOST_TEST_REQUIRE(d.ok(), d.error());
    BOOST_TEST((*d == r));

    const m::link_answer a{
        .status = m::link_status::done, .detail = "x", .degraded = {"vol-1", "vol-2"}};
    auto da = m::decode_link_answer(m::encode_link_answer(a));
    BOOST_TEST_REQUIRE(da.ok(), da.error());
    BOOST_TEST((*da == a));

    for (const auto* bad : {
             R"({"Status":"done","Extra":1})",
             R"({"Status":"maybe"})",
             R"({"Status":"done","Degraded":[1]})",
             R"([])",
             R"(not json)",
         }) {
        BOOST_TEST(!m::decode_link_answer(bad).ok(), bad);
    }
    const auto good = m::encode_link_request(r);
    for (const auto& bad : {
             std::string(R"({"Call":"join","Service":"ec2"})"),
             std::string(R"({"Call":"merge","Service":"ec2","Host":{}})"),
             good.substr(0, good.size() - 1) + R"(,"Extra":true})",
         }) {
        BOOST_TEST(!m::decode_link_request(bad).ok(), bad);
    }
}

BOOST_AUTO_TEST_CASE(seeded_mutations_never_break_the_decoders) {
    m::link_request r{.call = m::link_call::drain,
                      .service = owning_service::s3_storage,
                      .host = {.host_id = 3,
                               .cls = m::host_class::storage,
                               .role = m::host_role::s3_storage,
                               .kind = m::host_kind::linux_host,
                               .state = draining,
                               .rack = "r1",
                               .spine = "",
                               .power_domain = "",
                               .service_vms = {},
                               .mixed = false,
                               .certificate_serial = ""},
                      .drain = {.force = false, .deadline_ms = 9}};
    const auto seeds = std::vector<std::string>{
        m::encode_link_request(r),
        m::encode_link_answer(
            {.status = m::link_status::pending, .detail = "2 left", .degraded = {"a"}})};
    std::mt19937_64 rng(11);
    std::size_t decoded = 0;
    for (int i = 0; i < 20'000; ++i) {
        auto s = seeds[rng() % seeds.size()];
        const auto flips = 1 + rng() % 4;
        for (std::size_t f = 0; f < flips; ++f) {
            s[rng() % s.size()] = static_cast<char>(rng() & 0x7FU);
        }
        BOOST_CHECK_NO_THROW({
            decoded += m::decode_link_request(s).ok() ? 1 : 0;
            decoded += m::decode_link_answer(s).ok() ? 1 : 0;
        });
    }
    BOOST_TEST_MESSAGE("decoded after mutation: " << decoded);
}

// The service's side over its own host_service, reached through the wire
// exactly as metal_node reaches a remote service.
BOOST_AUTO_TEST_CASE(a_remote_service_answers_through_the_wire) {
    m::simulated_services sim;
    std::string last_body;
    m::remote_host_service remote(owning_service::khold, [&](std::string body) {
        last_body = body;
        return std::optional(m::serve_link_request(body, sim.lookup()));
    });
    const m::service_host_view v{.host_id = 5,
                                 .cls = m::host_class::storage,
                                 .role = m::host_role::khold,
                                 .kind = m::host_kind::linux_host,
                                 .state = ready,
                                 .rack = "r1",
                                 .spine = "s",
                                 .power_domain = "p",
                                 .service_vms = {},
                                 .mixed = false,
                                 .certificate_serial = "01"};
    BOOST_TEST((remote.join(v).status == m::link_status::done));
    BOOST_TEST(sim.khold.hosts.at(5).units == 3U);
    BOOST_TEST((sim.khold.hosts.at(5).view == v));
    auto a = remote.drain(v, {.force = false, .deadline_ms = 1});
    BOOST_TEST((a.status == m::link_status::pending));
    BOOST_TEST(a.detail == "2 left to move");
    BOOST_TEST(last_body.find("\"Call\":\"drain\"") != std::string::npos);

    // A transport failure, an error status and garbage are all `pending`.
    m::remote_host_service down(owning_service::ec2, [](std::string) {
        return std::optional<std::pair<unsigned, std::string>>();
    });
    BOOST_TEST((down.join(v).status == m::link_status::pending));
    m::remote_host_service error(owning_service::ec2, [](std::string) {
        return std::optional(std::pair<unsigned, std::string>{500, "{}"});
    });
    BOOST_TEST(error.join(v).detail == "ec2 answered HTTP 500");
    m::remote_host_service garbage(owning_service::ec2, [](std::string) {
        return std::optional(std::pair<unsigned, std::string>{200, "{"});
    });
    BOOST_TEST((garbage.join(v).status == m::link_status::pending));
    BOOST_TEST((m::serve_link_request("{", sim.lookup()).first == 400U));
    BOOST_TEST((m::serve_link_request(m::encode_link_request({.call = m::link_call::join,
                                                              .service = owning_service::ec2,
                                                              .host = v,
                                                              .drain = {}}),
                                      [](owning_service) -> m::host_service* { return nullptr; })
                    .first == 404U));
}

// Requirements 8.1-8.3, 10.1, 10.3: a khold host joins, becomes placeable
// only in service, stops taking data when cordoned, and drains over several
// passes before it is drained.
BOOST_AUTO_TEST_CASE(a_khold_host_joins_and_drains_through_khold) {
    world w;
    const auto id = w.add_host(1, m::host_role::khold);
    w.provision(id);
    auto& k = w.services.khold;
    BOOST_TEST(k.joins >= 1U);
    BOOST_TEST(k.hosts.at(id).placeable);
    BOOST_TEST(k.hosts.at(id).view.spine == "spine-a");
    BOOST_TEST(w.services.ec2.hosts.empty());
    BOOST_TEST(w.services.s3.hosts.empty());

    k.initial_units = 0;  // only new hosts; this one holds 3
    BOOST_TEST_REQUIRE(w.goal(id, m::host_goal::drained).ok());
    BOOST_TEST_REQUIRE(w.until(w.in(id, draining)));
    w.pass();
    BOOST_TEST(!k.hosts.at(id).placeable);  // cordoned: nothing new
    BOOST_TEST_REQUIRE(w.until(w.in(id, drained)));
    BOOST_TEST(k.hosts.at(id).units == 0U);
    BOOST_TEST(k.drains >= 3U);
    // The drain had no deadline of its own: it waited on khold.
    BOOST_TEST(w.host(id).events.back().to == drained);
}

// Requirement 1.7, 8.1: the operator re-spines the rack; every owning
// service hears the host's new failure domains once.
BOOST_AUTO_TEST_CASE(a_failure_domain_change_reaches_the_services) {
    world w;
    const auto id = w.add_host(2, m::host_role::s3_storage);
    w.provision(id);
    const auto before = w.services.s3.refreshes;
    w.pass();
    BOOST_TEST(w.services.s3.refreshes == before);  // nothing changed: nothing sent
    m::update_rack_command u{.id = "r1"};
    u.spine = "spine-b";
    w.put(u);
    w.pass();
    BOOST_TEST(w.services.s3.refreshes == before + 1);
    BOOST_TEST(w.services.s3.hosts.at(id).view.spine == "spine-b");

    // A new leader's agent knows nothing it sent: it tells them again.
    w.agent = std::make_unique<m::service_agent>(w.registry, w.services.lookup());
    w.pass();
    BOOST_TEST(w.services.s3.refreshes == before + 2);
}

// Requirements 8.5, 10.2, 10.7, 17.8: a storage vm_host with a khold and
// an S3 service VM joins all three services, is dedicated, and drains as a
// vm_host and as each service VM's service at once, with EC2 given its
// scheduled events' deadline.
BOOST_AUTO_TEST_CASE(a_storage_vm_host_with_service_vms_drains_through_all_three) {
    world w;
    const auto id = w.add_host(3, m::host_role::vm_host, sample_layout());
    w.provision(id);
    for (auto* s : {&w.services.ec2, &w.services.khold, &w.services.s3}) {
        BOOST_TEST_REQUIRE(s->hosts.contains(id));
        BOOST_TEST(s->hosts.at(id).placeable);
        BOOST_TEST(s->hosts.at(id).view.dedicated());
    }
    w.services.s3.units_per_pass = 3;  // S3 finishes first, the others later
    BOOST_TEST_REQUIRE(w.goal(id, m::host_goal::drained, false, 2LL * 3600 * 1000).ok());
    BOOST_TEST_REQUIRE(w.until(w.in(id, draining)));
    w.pass();
    w.pass();
    BOOST_TEST(w.services.s3.hosts.at(id).units == 0U);
    BOOST_TEST(w.host(id).state == draining);  // still waiting on EC2 and khold
    const auto begun = w.host(id).step.begun_ms;
    BOOST_TEST(w.services.ec2.hosts.at(id).drain.deadline_ms == begun + 2LL * 3600 * 1000);
    BOOST_TEST_REQUIRE(w.until(w.in(id, drained)));
    BOOST_TEST(w.services.ec2.hosts.at(id).units == 0U);
    BOOST_TEST(w.services.khold.hosts.at(id).units == 0U);
    BOOST_TEST(!w.host(id).drain_force);  // options end with the goal
}

// Requirement 10.5: a drain that would strand replicas is refused and the
// host fails with the reason; DrainHost again with Force finishes it and
// history lists what it left degraded.
BOOST_AUTO_TEST_CASE(a_refused_drain_fails_and_a_forced_one_lists_the_damage) {
    world w;
    const auto id = w.add_host(4, m::host_role::khold);
    w.provision(id);
    w.services.khold.stranded = 2;
    BOOST_TEST_REQUIRE(w.goal(id, m::host_goal::retired).ok());
    BOOST_TEST_REQUIRE(w.until(w.in(id, failed)));
    auto h = w.host(id);
    BOOST_TEST(h.failed_from == draining);
    BOOST_TEST(h.failure_reason.find("khold refused the drain: 2 replica(s)") != std::string::npos);
    BOOST_TEST(w.services.khold.hosts.at(id).units == 3U);  // nothing moved

    BOOST_TEST_REQUIRE(w.goal(id, m::host_goal::retired, true).ok());
    BOOST_TEST(w.host(id).drain_force);
    BOOST_TEST_REQUIRE(w.until(w.in(id, retired)));
    bool listed = false;
    for (const auto& e : w.host(id).events) {
        listed = listed || e.detail.find("forced; left degraded: khold:khold-" +
                                         std::to_string(id) + "-0") != std::string::npos;
    }
    BOOST_TEST(listed);
}

// A service that cannot be reached holds the join; the join step's
// deadline fails the host, and once it is back a retry joins it. A
// refused join fails at once.
BOOST_AUTO_TEST_CASE(an_unreachable_or_refusing_service_holds_or_fails_the_join) {
    world w;
    w.cfg.step_deadline_ms = 60'000;
    w.engine = std::make_unique<m::workflow_engine>(w.registry, w.cfg);
    w.services.ec2.reachable = false;
    const auto id = w.add_host(5, m::host_role::vm_host);
    BOOST_TEST_REQUIRE(w.goal(id, m::host_goal::in_service).ok());
    BOOST_TEST_REQUIRE(w.until(w.in(id, failed)));
    BOOST_TEST(w.host(id).failed_from == ready);
    w.services.ec2.reachable = true;
    BOOST_TEST_REQUIRE(w.goal(id, m::host_goal::in_service).ok());
    BOOST_TEST_REQUIRE(w.until(w.in(id, in_service)));

    w.services.khold.refuse_join = true;
    const auto k = w.add_host(6, m::host_role::khold);
    BOOST_TEST_REQUIRE(w.goal(k, m::host_goal::in_service).ok());
    BOOST_TEST_REQUIRE(w.until(w.in(k, failed)));
    BOOST_TEST(w.host(k).failure_reason.find("khold refused the host") != std::string::npos);
}

// Task 21: a host's trust and the operator's hosted_software flag cross the
// link, so a service's placement can require `trust: tpm` (Requirement
// 6.9); a request from before them still decodes.
BOOST_AUTO_TEST_CASE(a_hosts_trust_crosses_the_link_for_placement) {
    m::host_record h;
    h.host_id = 4;
    h.cls = m::host_class::diskless;
    h.role = m::host_role::vm_host;
    h.kind = m::host_kind::antikythera;
    h.state = m::host_state::ready;
    h.trust_level = m::trust::hosted_software;
    h.allow_hosted_software = true;
    m::link_request req{.call = m::link_call::join,
                        .service = m::owning_service::ec2,
                        .host = m::service_view(h, nullptr)};
    const auto text = m::encode_link_request(req);
    auto back = m::decode_link_request(text);
    BOOST_TEST_REQUIRE(back.ok(), back.error());
    BOOST_TEST((back.value().host == req.host));
    BOOST_TEST(back.value().host.eligible(false));
    BOOST_TEST(!back.value().host.eligible(true));
    h.allow_hosted_software = false;
    BOOST_TEST(!m::service_view(h, nullptr).eligible(false));
    for (const auto [t, plain, tpm_only] :
         {std::tuple{m::trust::tpm, true, true}, std::tuple{m::trust::hosted_tpm, true, false},
          std::tuple{m::trust::window, true, false}, std::tuple{m::trust::none, false, false}}) {
        h.trust_level = t;
        BOOST_TEST(m::service_view(h, nullptr).eligible(false) == plain);
        BOOST_TEST(m::service_view(h, nullptr).eligible(true) == tpm_only);
    }

    auto o = boost::json::parse(text).as_object();
    o.at("Host").as_object().erase("Trust");
    o.at("Host").as_object().erase("AllowHostedSoftware");
    back = m::decode_link_request(boost::json::serialize(o));
    BOOST_TEST_REQUIRE(back.ok(), back.error());
    BOOST_TEST((back.value().host.trust_level == m::trust::none));
    o.at("Host").as_object()["Trust"] = "card";
    BOOST_TEST(!m::decode_link_request(boost::json::serialize(o)).ok());
}
