// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Task 19: changing a storage vm_host's service layout once it is enrolled
// (.kiro/specs/metal-host-lifecycle/ Requirements 17.7, 17.8 and 17.11).
// Which service VMs a change drains and which drives it releases; the
// socket split judged against a reported topology; the registry staging a
// change and applying it at the next boot, and refusing a mixed layout the
// topology does not allow; the checks of every boot failing a mixed host
// whose topology no longer meets the split; and the whole relayout through
// the engine, the boot agent and the service agent over simulated services:
// only the service VM losing drives is drained, the others and EC2 are
// asked to do without the host for a reboot (Requirement 12.3), a refusal
// fails it, released drives are sanitized before the boot, and the dropped
// service hears the host is gone.

#define BOOST_TEST_MODULE metal_layout_change_test

#include <boost/test/unit_test.hpp>

#include <kythira/metal/service_link.hpp>
#include <kythira/metal/simulated_hosts.hpp>
#include <kythira/metal/workflow.hpp>

#include <cstdint>
#include <memory>
#include <optional>
#include <ostream>
#include <string>
#include <vector>

namespace m = kythira::metal;

namespace kythira::metal {
auto operator<<(std::ostream& os, host_state s) -> std::ostream& {
    return os << to_string(s);
}
}  // namespace kythira::metal

namespace {

using enum m::host_state;
using m::service_kind;

auto vm(service_kind s, std::vector<std::string> drives, std::string cpus, std::string net)
    -> m::service_vm {
    return {.service = s,
            .drives = std::move(drives),
            .cpus = std::move(cpus),
            .memory_mib = 4096,
            .net = std::move(net)};
}

auto both() -> m::service_layout {
    return {.vms = {vm(service_kind::khold, {"D1"}, "8-9", "vf 0000:41:00.0/1"),
                    vm(service_kind::s3_storage, {"D2"}, "10-11", "vf 0000:41:00.0/2")},
            .mixed = false};
}

/// Two sockets of 16 cores with two threads each (CPU n and n+32 share a
/// core), drives D1-D3 on socket 0 and D4 on socket 1, strict IOMMU.
auto two_sockets() -> m::host_topology {
    m::host_topology t{.nodes = {{.id = 0, .cpus = "0-15,32-47", .memory_mib = 65536},
                                 {.id = 1, .cpus = "16-31,48-63", .memory_mib = 65536}},
                       .cores = {},
                       .drive_nodes = {{"D1", 0}, {"D2", 0}, {"D3", 0}, {"D4", 1}},
                       .iommu_strict = true};
    for (int c = 0; c < 32; ++c) {
        t.cores.push_back(std::to_string(c) + "," + std::to_string(c + 32));
    }
    return t;
}

auto mixed_layout() -> m::service_layout {
    return {.vms = {vm(service_kind::khold, {"D1", "D2"}, "8-9,40-41", "vf 0000:41:00.0/1")},
            .mixed = true};
}

/// A registry, simulated hosts and services, and the leader's passes.
struct world {
    m::local_registry registry;
    m::simulated_fleet fleet;
    m::simulated_drivers drivers{fleet};
    m::simulated_services services;
    m::workflow_config cfg;
    std::unique_ptr<m::workflow_engine> engine =
        std::make_unique<m::workflow_engine>(registry, cfg);
    m::boot_agent boot{"bn-1", registry, drivers.lookup()};
    m::service_agent agent{registry, services.lookup()};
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
        return *r;
    }

    auto add_host(std::uint64_t machine, m::service_layout layout) -> std::uint64_t {
        m::register_host_command c;
        c.role = m::host_role::vm_host;
        c.kind = m::host_kind::antikythera;
        char mac[18];
        std::snprintf(mac, sizeof(mac), "02:00:00:00:02:%02x", static_cast<unsigned>(machine));
        c.identity = {.ek_hash = m::bytes(32, static_cast<std::uint8_t>(machine)),
                      .macs = {mac},
                      .serial = "SN-" + std::to_string(machine)};
        c.power.driver = m::power_driver::simulated;
        c.boot_node = "bn-1";
        c.rack = "r1";
        c.layout = std::move(layout);
        const auto r = put(c);
        BOOST_TEST_REQUIRE(r.ok(), r.detail);
        return r.id;
    }

    auto relayout(std::uint64_t id, m::service_layout l) -> m::registry_result {
        m::update_host_command u{.host_id = id};
        u.layout = std::move(l);
        return put(u);
    }

    auto pass() -> void {
        now += 1000;
        (void)engine->tick(now);
        (void)boot.tick(now);
        (void)env.tick(now);
        (void)agent.tick(now);
    }

    auto host(std::uint64_t id) -> m::host_record {
        m::host_record out;
        BOOST_TEST_REQUIRE(
            registry.read([&](const m::registry_state_machine<>& sm) { out = *sm.host(id); }));
        return out;
    }

    template<typename Pred> auto until(Pred p, int passes = 300) -> bool {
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
        BOOST_TEST_REQUIRE(
            put(m::set_goal_command{.host_id = id, .goal = m::host_goal::in_service}).ok());
        BOOST_TEST_REQUIRE(until(in(id, in_service)), "stuck in " << host(id).state);
        pass();  // the refresh that says in_service
    }

    /// How many wipe steps finished on `id`.
    auto wipes(std::uint64_t id) -> std::size_t {
        std::size_t n = 0;
        for (const auto& e : host(id).events) {
            n += e.detail.find(" wipe done") != std::string::npos ? 1 : 0;
        }
        return n;
    }

    auto history_has(std::uint64_t id, const std::string& text) -> bool {
        for (const auto& e : host(id).events) {
            if (e.detail.find(text) != std::string::npos) {
                return true;
            }
        }
        return false;
    }
};

}  // namespace

// Requirement 17.7: a VM that loses a drive or goes is drained; one that
// only grows is not. Every drive leaving a VM is sanitized, even one the
// other service takes.
BOOST_AUTO_TEST_CASE(a_change_drains_what_it_takes_from_and_releases_its_drives) {
    const auto from = both();
    BOOST_TEST(m::changed_services(from, from).empty());
    BOOST_TEST(m::released_drives(from, from).empty());

    auto grown = from;
    grown.vms[0].drives.push_back("D3");
    grown.vms[0].memory_mib = 8192;
    BOOST_TEST(m::changed_services(from, grown).empty());
    BOOST_TEST(m::released_drives(from, grown).empty());

    // S3 goes and khold takes its drive.
    m::service_layout merged{
        .vms = {vm(service_kind::khold, {"D1", "D2"}, "8-11", "vf 0000:41:00.0/1")},
        .mixed = false};
    BOOST_TEST((m::changed_services(from, merged) == std::vector{service_kind::s3_storage}));
    BOOST_TEST((m::released_drives(from, merged) == std::vector<std::string>{"D2"}));

    // The drives swap services: both drain, both drives are released.
    m::service_layout swapped = from;
    swapped.vms[0].drives = {"D2"};
    swapped.vms[1].drives = {"D1"};
    BOOST_TEST((m::changed_services(from, swapped) ==
                std::vector{service_kind::khold, service_kind::s3_storage}));
    BOOST_TEST((m::released_drives(from, swapped) == std::vector<std::string>{"D1", "D2"}));

    BOOST_TEST((m::released_drives(from, {}) == std::vector<std::string>{"D1", "D2"}));
    BOOST_TEST(m::released_drives({}, from).empty());
}

// Requirement 17.11, hull-host-agent 11.10: every point of the socket
// split, and a report that cannot be any host's.
BOOST_AUTO_TEST_CASE(the_socket_split_is_judged_against_the_topology) {
    const auto t = two_sockets();
    BOOST_TEST(!m::topology_fault(t));
    BOOST_TEST(!m::socket_split_fault(mixed_layout(), t));
    // A dedicated layout needs none of it.
    auto dedicated = mixed_layout();
    dedicated.mixed = false;
    auto one = t;
    one.nodes.pop_back();
    one.drive_nodes.erase("D4");
    one.cores.clear();
    BOOST_TEST(!m::socket_split_fault(dedicated, one));

    auto split = [&](auto mutate_layout, auto mutate_topology) {
        auto l = mixed_layout();
        auto top = t;
        mutate_layout(l);
        mutate_topology(top);
        const auto f = m::socket_split_fault(l, top);
        return f.value_or("");
    };
    auto none = [](auto&) {};
    auto has = [](const std::string& f, const std::string& part) {
        return f.find(part) != std::string::npos;
    };
    BOOST_TEST(has(split(none,
                         [](auto& x) {
                             x.nodes.pop_back();
                             x.drive_nodes.erase("D4");
                             x.cores.clear();
                         }),
                   "two CPU sockets"));
    BOOST_TEST(has(split(none, [](auto& x) { x.iommu_strict = false; }), "strict mode"));
    BOOST_TEST(has(split([](auto& l) { l.vms[0].drives = {"D1", "D4"}; }, none), "two sockets"));
    BOOST_TEST(has(split([](auto& l) { l.vms[0].drives = {"D9"}; }, none), "not one the host"));
    BOOST_TEST(has(split([](auto& l) { l.vms[0].cpus = "16-17,48-49"; }, none), "not on socket"));
    BOOST_TEST(has(split([](auto& l) { l.vms[0].cpus = "8-9"; }, none), "physical core"));
    BOOST_TEST(has(split([](auto& l) { l.vms[0].memory_mib = 70000; }, none), "lock 70000 MiB"));
    // A VM on each socket leaves none for the tenants.
    BOOST_TEST(has(split(
                       [](auto& l) {
                           l.vms.push_back(
                               vm(service_kind::s3_storage, {"D4"}, "16,48", "vf 0000:41:00.0/2"));
                       },
                       none),
                   "no socket is left"));

    // Reports that are not any host's.
    auto bad = [&](auto mutate) {
        auto x = t;
        mutate(x);
        return m::topology_fault(x).has_value();
    };
    BOOST_TEST(bad([](auto& x) { x.nodes.clear(); }));
    BOOST_TEST(bad([](auto& x) { x.nodes[1].id = 0; }));
    BOOST_TEST(bad([](auto& x) { x.nodes[1].cpus = "15-31"; }));
    BOOST_TEST(bad([](auto& x) { x.cores.push_back("0"); }));
    BOOST_TEST(bad([](auto& x) { x.cores.push_back("99"); }));
    BOOST_TEST(bad([](auto& x) { x.drive_nodes["D5"] = 7; }));
    BOOST_TEST(bad([](auto& x) { x.drive_nodes["bad serial"] = 0; }));
}

// Requirement 17.11: the registry refuses a mixed layout a reported
// topology does not allow, and fails the checks of a mixed host whose
// topology from this boot is missing or no longer meets the split.
BOOST_AUTO_TEST_CASE(a_mixed_host_needs_the_split_at_every_boot) {
    world w;
    w.env.topology_for = [](const m::host_record&) { return two_sockets(); };
    const auto id = w.add_host(1, mixed_layout());
    w.provision(id);
    auto h = w.host(id);
    BOOST_TEST_REQUIRE(h.topology.has_value());
    BOOST_TEST(w.history_has(id, "topology: 2 NUMA nodes, IOMMU strict"));

    // A change the topology does not allow is refused outright.
    auto half_cores = mixed_layout();
    half_cores.vms[0].cpus = "8-11";
    const auto r = w.relayout(id, half_cores);
    BOOST_TEST((r.status == m::registry_status::invalid_parameter));
    BOOST_TEST(r.detail.find("the socket split is not met") != std::string::npos);

    // The firmware now reports one socket (a BIOS setting): the next boot's
    // checks fail the host.
    w.env.topology_for = [](const m::host_record&) {
        auto t = two_sockets();
        t.nodes.pop_back();
        t.drive_nodes.erase("D4");
        t.cores.clear();
        for (int c = 0; c < 16; ++c) {
            t.cores.push_back(std::to_string(c) + "," + std::to_string(c + 32));
        }
        return std::optional(t);
    };
    BOOST_TEST_REQUIRE(
        w.put(m::set_goal_command{.host_id = id, .goal = m::host_goal::reprovision}).ok());
    BOOST_TEST_REQUIRE(w.until(w.in(id, failed)));
    h = w.host(id);
    BOOST_TEST(h.failed_from == checking);
    BOOST_TEST(h.failure_reason.find("needs two CPU sockets") != std::string::npos);

    // A mixed host that reports nothing fails too.
    world w2;
    w2.env.topology_for = [](const m::host_record&) { return std::nullopt; };
    const auto id2 = w2.add_host(2, mixed_layout());
    BOOST_TEST_REQUIRE(
        w2.put(m::set_goal_command{.host_id = id2, .goal = m::host_goal::in_service}).ok());
    BOOST_TEST_REQUIRE(w2.until(w2.in(id2, failed)));
    BOOST_TEST(w2.host(id2).failure_reason.find("reported no topology") != std::string::npos);
}

// Requirements 17.7, 12.3, 8.5: S3's VM goes and khold takes its drive.
// Only S3 drains; khold and EC2 are asked to do without the host for one
// reboot and keep what they hold; the drive is sanitized in `drained`; the
// host boots into the new layout, khold rejoins, and S3 hears the host is
// retired for it.
BOOST_AUTO_TEST_CASE(a_relayout_drains_only_what_it_takes_from) {
    world w;
    const auto id = w.add_host(3, both());
    w.provision(id);
    auto& khold = w.services.khold;
    auto& s3 = w.services.s3;
    BOOST_TEST(khold.hosts.at(id).units == 3U);
    BOOST_TEST(s3.hosts.at(id).units == 3U);

    m::service_layout merged{
        .vms = {vm(service_kind::khold, {"D1", "D2"}, "8-11", "vf 0000:41:00.0/1")},
        .mixed = false};
    BOOST_TEST_REQUIRE(w.relayout(id, merged).ok());
    BOOST_TEST((w.host(id).goal == m::host_goal::relayout));
    // Nothing runs it until the next boot.
    BOOST_TEST((w.host(id).layout == both()));

    BOOST_TEST_REQUIRE(w.until(w.in(id, drained)));
    BOOST_TEST(s3.hosts.at(id).units == 0U);     // drained
    BOOST_TEST(khold.hosts.at(id).units == 3U);  // kept: one reboot's absence
    BOOST_TEST(khold.drains == 0U);
    BOOST_TEST(khold.absences >= 1U);
    BOOST_TEST(w.services.ec2.drains == 0U);
    BOOST_TEST(w.services.ec2.hosts.at(id).reboot_deadline_ms.has_value());

    BOOST_TEST_REQUIRE(w.until(w.in(id, in_service)), "stuck in " << w.host(id).state);
    w.pass();
    const auto h = w.host(id);
    BOOST_TEST((h.layout == merged));
    BOOST_TEST(!h.pending_layout.has_value());
    BOOST_TEST((h.goal == m::host_goal::none));
    BOOST_TEST(w.history_has(id, "sanitize done: 1 drives sanitized"));
    BOOST_TEST(w.history_has(id, "applied layout khold (2 drives)"));
    BOOST_TEST(khold.hosts.at(id).placeable);
    BOOST_TEST(khold.hosts.at(id).units == 3U);
    BOOST_TEST(s3.hosts.at(id).view.state == retired);
    BOOST_TEST(!s3.hosts.at(id).placeable);

    // The sanitize came before the boot that hands the drive on.
    std::uint64_t sanitized = 0;
    std::uint64_t booted = 0;
    for (const auto& e : h.events) {
        if (e.detail.find("sanitize done") != std::string::npos) {
            sanitized = e.seq;
        }
        if (e.kind == m::event_kind::transition && e.to == booting && sanitized != 0 &&
            booted == 0) {
            booted = e.seq;
        }
    }
    BOOST_TEST(sanitized != 0U);
    BOOST_TEST(booted > sanitized);
}

// Requirement 12.3: a service that cannot do without the host for a
// reboot fails the relayout's drain, and the host keeps its layout.
BOOST_AUTO_TEST_CASE(a_service_that_cannot_spare_the_host_fails_the_relayout) {
    world w;
    const auto id = w.add_host(4, both());
    w.provision(id);
    w.services.khold.refuse_absence = "group g7 would lose its quorum";
    auto grown = both();
    grown.vms[1].drives.push_back("D3");  // S3 grows: nothing drains
    BOOST_TEST_REQUIRE(w.relayout(id, grown).ok());
    BOOST_TEST_REQUIRE(w.until(w.in(id, failed)));
    const auto h = w.host(id);
    BOOST_TEST(h.failed_from == draining);
    BOOST_TEST(h.failure_reason.find("khold cannot do without the host for a reboot: group g7") !=
               std::string::npos);
    BOOST_TEST((h.layout == both()));
    BOOST_TEST((*h.pending_layout == grown));
    BOOST_TEST(w.services.s3.hosts.at(id).units == 3U);
}

namespace {

/// hull's sanitize as a test drives it: pending once, then done or failed.
struct fake_sanitizer final : m::drive_sanitizer {
    int calls = 0;
    bool fail = false;
    std::vector<std::string> drives;
    [[nodiscard]] auto sanitize(const m::host_record&, const std::vector<std::string>& d)
        -> m::link_answer override {
        drives = d;
        if (++calls == 1) {
            return {.status = m::link_status::pending, .detail = {}, .degraded = {}};
        }
        if (fail) {
            return {.status = m::link_status::refused,
                    .detail = "D2: sanitize not supported",
                    .degraded = {}};
        }
        return {.status = m::link_status::done, .detail = {}, .degraded = {}};
    }
};

}  // namespace

// hull-host-agent Requirement 11.6: the sanitize agent polls hull until
// every released drive is done; a drive it cannot sanitize fails the host
// in `drained`, and it boots nothing.
BOOST_AUTO_TEST_CASE(the_sanitize_agent_finishes_or_fails_the_step) {
    for (const bool fail : {false, true}) {
        world w;
        w.env.play_sanitize = false;
        fake_sanitizer hull;
        hull.fail = fail;
        m::sanitize_agent sanitizer(w.registry, [&](const m::host_record&) { return &hull; });
        const auto id = w.add_host(5, both());
        w.provision(id);
        BOOST_TEST_REQUIRE(w.relayout(id, {}).ok());
        BOOST_TEST_REQUIRE(w.until([&] {
            (void)sanitizer.tick(w.now);
            const auto h = w.host(id);
            return fail ? h.state == failed : h.state == in_service && h.layout.empty();
        }));
        BOOST_TEST((hull.drives == std::vector<std::string>{"D1", "D2"}));
        BOOST_TEST(hull.calls == 2);
        const auto h = w.host(id);
        if (fail) {
            BOOST_TEST(h.failed_from == drained);
            BOOST_TEST(h.failure_reason.find("sanitize failed: D2") != std::string::npos);
            BOOST_TEST(!h.layout.empty());
        } else {
            BOOST_TEST(h.layout.empty());
            BOOST_TEST(w.services.khold.hosts.at(id).view.state == retired);
        }
    }
}

// The wire carries `absence` like a drain, and the remote side answers it.
BOOST_AUTO_TEST_CASE(absence_goes_over_the_wire) {
    m::link_request r{.call = m::link_call::absence,
                      .service = m::owning_service::ec2,
                      .host = {.host_id = 9,
                               .cls = m::host_class::storage,
                               .role = m::host_role::vm_host,
                               .kind = m::host_kind::antikythera,
                               .state = draining,
                               .rack = {},
                               .spine = {},
                               .power_domain = {},
                               .service_vms = {service_kind::khold},
                               .mixed = true,
                               .certificate_serial = {}},
                      .drain = {.force = false, .deadline_ms = 77}};
    auto d = m::decode_link_request(m::encode_link_request(r));
    BOOST_TEST_REQUIRE(d.ok(), d.error());
    BOOST_TEST((*d == r));

    m::simulated_services::service ec2(m::owning_service::ec2);
    m::remote_host_service remote(m::owning_service::ec2, [&](std::string body) {
        return std::optional(m::serve_link_request(
            body, [&](m::owning_service) -> m::host_service* { return &ec2; }));
    });
    const auto a = remote.absence(r.host, r.drain);
    BOOST_TEST((a.status == m::link_status::done));
    BOOST_TEST(ec2.hosts.at(9).reboot_deadline_ms.value_or(0) == 77);
}

namespace {

/// The step an operator takes to move a storage host between a
/// bare-metal role and a service VM on a vm_host (Requirements 17.9,
/// 12.4): reprovision it with the new role and layout (task 13), which
/// drains it, wipes its data drives and boots it in the new role.
auto move_to(world& w, std::uint64_t id, m::host_role role, m::host_kind kind,
             m::service_layout layout) -> void {
    const auto r = w.put(m::set_goal_command{
        .host_id = id,
        .goal = m::host_goal::reprovision,
        .role = m::role_change{
            .role = role, .kind = kind, .image_id = 0, .layout = std::move(layout)}});
    BOOST_TEST_REQUIRE(r.ok(), r.detail);
    BOOST_TEST_REQUIRE(w.until([&] {
        const auto h = w.host(id);
        return h.state == in_service && h.goal == m::host_goal::none;
    }),
                       "stuck in " << w.host(id).state);
    w.pass();  // the refresh that says in_service
}

}  // namespace

// Task 20, Requirements 17.9 and 12.4: a bare-metal khold host becomes a
// vm_host whose khold service VM owns its drives, and goes back; the same
// for S3. Each way is a role change (task 13): the service drains the node
// before the move, the data drives are wiped, and the service takes it on
// again after, as the same server (one host id, one rack).
BOOST_AUTO_TEST_CASE(a_storage_host_moves_between_bare_metal_and_a_service_vm) {
    for (const auto kind : {service_kind::khold, service_kind::s3_storage}) {
        world w;
        auto& svc = w.services.get(m::owner_of(kind));
        const auto bare =
            kind == service_kind::khold ? m::host_role::khold : m::host_role::s3_storage;
        m::register_host_command c;
        c.role = bare;
        c.kind = m::host_kind::linux_host;
        c.identity = {.ek_hash = m::bytes(32, 6), .macs = {"02:00:00:00:03:01"}, .serial = "SN-6"};
        c.power.driver = m::power_driver::simulated;
        c.boot_node = "bn-1";
        c.rack = "r1";
        const auto id = w.put(c).id;
        w.provision(id);
        BOOST_TEST_REQUIRE(svc.hosts.at(id).placeable);
        BOOST_TEST(svc.hosts.at(id).units == 3U);

        // Bare metal to a service VM on the same machine.
        const m::service_layout one{.vms = {vm(kind, {"D1", "D2"}, "8-11", "vf 0000:41:00.0/1")},
                                    .mixed = false};
        move_to(w, id, m::host_role::vm_host, m::host_kind::antikythera, one);
        auto h = w.host(id);
        BOOST_TEST((h.role == m::host_role::vm_host));
        BOOST_TEST((h.layout == one));
        BOOST_TEST(svc.moved_units == 3U);  // drained off before the move
        BOOST_TEST(svc.hosts.at(id).placeable);
        BOOST_TEST((svc.hosts.at(id).view.role == m::host_role::vm_host));
        BOOST_TEST((svc.hosts.at(id).view.service_vms == std::vector{kind}));
        BOOST_TEST(svc.hosts.at(id).view.rack == "r1");  // the same server
        BOOST_TEST(w.services.ec2.hosts.at(id).view.dedicated());
        // A role change wipes every data drive before the new role boots
        // (task 13, Requirement 12.2), revoking the certificate first; the
        // host keeps its id and identity and enrolls again.
        BOOST_TEST(w.wipes(id) == 1U);
        BOOST_TEST(h.revoked_serials.size() == 1U);
        BOOST_TEST(!h.certificate_serial.empty());
        BOOST_TEST((h.identity.ek_hash == m::bytes(32, 6)));
        BOOST_TEST(!w.history_has(id, " sanitize done"));  // the wipe covers it

        // And back, wiped again.
        move_to(w, id, bare, m::host_kind::linux_host, {});
        h = w.host(id);
        BOOST_TEST((h.role == bare));
        BOOST_TEST(h.layout.empty());
        BOOST_TEST(w.wipes(id) == 2U);
        BOOST_TEST(h.revoked_serials.size() == 2U);
        BOOST_TEST(svc.hosts.at(id).placeable);
        BOOST_TEST((svc.hosts.at(id).view.role == bare));
        BOOST_TEST(svc.hosts.at(id).view.service_vms.empty());
        // EC2 owned it only as a vm_host: it hears the host is gone.
        BOOST_TEST(!w.services.ec2.hosts.at(id).placeable);
        BOOST_TEST(w.services.ec2.hosts.at(id).view.state == retired);
        BOOST_TEST(svc.hosts.at(id).view.state == in_service);
    }
}
