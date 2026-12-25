// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Task 13: reprovisioning and role changes
// (.kiro/specs/metal-host-lifecycle/ Requirement 12). The registry's rules
// for a role change staged with the reprovision goal and its codec; and the
// whole path through the engine, the boot agent and the service agent over
// simulated hosts and services: an image upgrade that keeps the role asks
// khold and S3 to do without the host for one reboot and keeps the data
// drives (12.3), a refusal fails it, EC2 drains for it (12.1), and a role
// change drains every owner, wipes the data drives and boots the new role
// with the host's id and identity (12.1, 12.2), refusing to boot over a
// drive the wipe could not sanitize.

#define BOOST_TEST_MODULE metal_reprovision_test

#include <boost/test/unit_test.hpp>

#include <kythira/metal/service_link.hpp>
#include <kythira/metal/simulated_hosts.hpp>
#include <kythira/metal/workflow.hpp>

#include <cstdint>
#include <cstdio>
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

auto khold_vm() -> m::service_layout {
    return {.vms = {{.service = service_kind::khold,
                     .drives = {"D1", "D2"},
                     .cpus = "8-11",
                     .memory_mib = 4096,
                     .net = "vf 0000:41:00.0/1"}},
            .mixed = false};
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
    }

    auto put(m::registry_operation op) -> m::registry_result {
        const auto r =
            registry.propose({.now_ms = ++now, .actor = "operator", .op = std::move(op)});
        BOOST_TEST_REQUIRE(r.has_value());
        return *r;
    }

    auto image(m::host_role role, m::host_kind kind, std::uint8_t n) -> std::uint64_t {
        const auto r = put(m::put_image_command{.name = "img-" + std::to_string(n),
                                                .role = role,
                                                .kind = kind,
                                                .s3_bucket = "images",
                                                .s3_key = "img-" + std::to_string(n) + ".efi",
                                                .digest = m::bytes(32, n),
                                                .pcr11 = m::bytes(32, n + 1)});
        BOOST_TEST_REQUIRE(r.ok(), r.detail);
        return r.id;
    }

    auto add_host(std::uint64_t machine, m::host_role role, m::service_layout layout = {},
                  std::uint64_t image_id = 0) -> std::uint64_t {
        m::register_host_command c;
        c.role = role;
        c.kind =
            role == m::host_role::vm_host ? m::host_kind::antikythera : m::host_kind::linux_host;
        char mac[18];
        std::snprintf(mac, sizeof(mac), "02:00:00:00:04:%02x", static_cast<unsigned>(machine));
        c.identity = {.ek_hash = m::bytes(32, static_cast<std::uint8_t>(machine)),
                      .macs = {mac},
                      .serial = "SN-" + std::to_string(machine)};
        c.power.driver = m::power_driver::simulated;
        c.boot_node = "bn-1";
        c.image_id = image_id;
        c.layout = std::move(layout);
        const auto r = put(c);
        BOOST_TEST_REQUIRE(r.ok(), r.detail);
        return r.id;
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

    auto back_in_service(std::uint64_t id) {
        return [this, id] {
            const auto h = host(id);
            return h.state == in_service && h.goal == m::host_goal::none;
        };
    }

    auto provision(std::uint64_t id) -> void {
        BOOST_TEST_REQUIRE(
            put(m::set_goal_command{.host_id = id, .goal = m::host_goal::in_service}).ok());
        BOOST_TEST_REQUIRE(until(back_in_service(id)), "stuck in " << host(id).state);
        pass();  // the refresh that says in_service
    }

    auto reprovision(std::uint64_t id, std::optional<m::role_change> role = std::nullopt)
        -> m::registry_result {
        return put(m::set_goal_command{
            .host_id = id, .goal = m::host_goal::reprovision, .role = std::move(role)});
    }

    /// The states `id` passed through, in order, from its events.
    auto passed(std::uint64_t id) -> std::vector<m::host_state> {
        std::vector<m::host_state> out;
        for (const auto& e : host(id).events) {
            if (e.kind == m::event_kind::transition) {
                out.push_back(e.to);
            }
        }
        return out;
    }

    auto entered(std::uint64_t id, m::host_state s) -> std::size_t {
        std::size_t n = 0;
        for (const auto t : passed(id)) {
            n += t == s ? 1 : 0;
        }
        return n;
    }
};

}  // namespace

// Requirement 12.3: an image upgrade on a bare-metal khold host asks
// khold whether it can do without the host for one reboot, drains
// nothing, keeps the data drives (no wipe, the certificate kept until the
// host renews at enrollment) and boots the new image.
BOOST_AUTO_TEST_CASE(an_image_upgrade_keeps_the_data_drives) {
    world w;
    const auto old_image = w.image(m::host_role::khold, m::host_kind::linux_host, 10);
    const auto new_image = w.image(m::host_role::khold, m::host_kind::linux_host, 20);
    const auto id = w.add_host(1, m::host_role::khold, {}, old_image);
    w.provision(id);
    BOOST_TEST(w.services.khold.hosts.at(id).units == 3U);

    m::update_host_command u{.host_id = id};
    u.image_id = new_image;
    BOOST_TEST_REQUIRE(w.put(u).ok());
    BOOST_TEST_REQUIRE(w.reprovision(id).ok());
    BOOST_TEST_REQUIRE(w.until(w.back_in_service(id)), "stuck in " << w.host(id).state);
    w.pass();

    const auto h = w.host(id);
    BOOST_TEST(h.image_id == new_image);
    BOOST_TEST(w.services.khold.absences >= 1U);
    BOOST_TEST(w.services.khold.drains == 0U);
    BOOST_TEST(w.services.khold.moved_units == 0U);
    BOOST_TEST(w.services.khold.hosts.at(id).units == 3U);  // its data stayed
    BOOST_TEST(w.services.khold.hosts.at(id).placeable);
    BOOST_TEST(w.entered(id, wiping) == 0U);
    BOOST_TEST(h.revoked_serials.empty());
    BOOST_TEST(w.entered(id, booting) == 2U);
}

// Requirement 12.3: a khold that cannot spare the host refuses the
// upgrade, which fails in draining with khold's reason and keeps the
// host's data where it is.
BOOST_AUTO_TEST_CASE(a_service_that_cannot_spare_the_host_refuses_the_upgrade) {
    world w;
    const auto id = w.add_host(2, m::host_role::khold);
    w.provision(id);
    w.services.khold.refuse_absence = "group g3 would lose its quorum";
    BOOST_TEST_REQUIRE(w.reprovision(id).ok());
    BOOST_TEST_REQUIRE(w.until([&] { return w.host(id).state == failed; }));
    const auto h = w.host(id);
    BOOST_TEST(h.failed_from == draining);
    BOOST_TEST(h.failure_reason.find("khold cannot do without the host for a reboot: group g3") !=
               std::string::npos);
    BOOST_TEST(h.failure_reason.find("DrainHost first") != std::string::npos);
    BOOST_TEST(w.services.khold.drains == 0U);
    BOOST_TEST(w.services.khold.hosts.at(id).units == 3U);
}

// Requirements 12.1 and 12.3 on a storage vm_host: EC2 drains its
// instances, the khold service VM is asked to do without the host, and
// the layout is kept.
BOOST_AUTO_TEST_CASE(an_upgrade_of_a_vm_host_drains_ec2_and_spares_its_service_vms) {
    world w;
    const auto id = w.add_host(3, m::host_role::vm_host, khold_vm());
    w.provision(id);
    BOOST_TEST_REQUIRE(w.reprovision(id).ok());
    BOOST_TEST_REQUIRE(w.until(w.back_in_service(id)), "stuck in " << w.host(id).state);
    w.pass();
    BOOST_TEST(w.services.ec2.drains >= 1U);
    BOOST_TEST(w.services.ec2.absences == 0U);
    BOOST_TEST(w.services.khold.drains == 0U);
    BOOST_TEST(w.services.khold.absences >= 1U);
    BOOST_TEST(w.services.khold.hosts.at(id).units == 3U);
    BOOST_TEST((w.host(id).layout == khold_vm()));
    BOOST_TEST(w.entered(id, wiping) == 0U);
}

// Requirements 12.1, 12.2 and 12.4: khold to S3 on bare metal. khold
// drains the node, the host is wiped (revoked first), boots the S3 image
// as the same host, and S3 takes it on; khold hears it is gone.
BOOST_AUTO_TEST_CASE(a_role_change_drains_wipes_and_boots_the_new_role) {
    world w;
    const auto khold_image = w.image(m::host_role::khold, m::host_kind::linux_host, 10);
    const auto s3_image = w.image(m::host_role::s3_storage, m::host_kind::linux_host, 30);
    const auto id = w.add_host(4, m::host_role::khold, {}, khold_image);
    w.provision(id);
    const auto before = w.host(id);
    BOOST_TEST_REQUIRE(!before.certificate_serial.empty());

    const m::role_change to_s3{.role = m::host_role::s3_storage,
                               .kind = m::host_kind::linux_host,
                               .image_id = s3_image,
                               .layout = {}};
    BOOST_TEST_REQUIRE(w.reprovision(id, to_s3).ok());
    BOOST_TEST((*w.host(id).pending_role == to_s3));
    BOOST_TEST((w.host(id).role == m::host_role::khold));
    BOOST_TEST_REQUIRE(w.until(w.back_in_service(id)), "stuck in " << w.host(id).state);
    w.pass();

    const auto h = w.host(id);
    BOOST_TEST((h.role == m::host_role::s3_storage));
    BOOST_TEST(h.image_id == s3_image);
    BOOST_TEST(!h.pending_role.has_value());
    BOOST_TEST((h.identity == before.identity));
    BOOST_TEST(h.host_id == before.host_id);
    // The path: drained, wiped, booted again.
    const auto path = w.passed(id);
    const std::vector<m::host_state> tail = {cordoned,  draining, drained, wiping,    booting,
                                             enrolling, checking, ready,   in_service};
    BOOST_TEST_REQUIRE(path.size() >= tail.size());
    BOOST_TEST(
        (std::vector(path.end() - static_cast<std::ptrdiff_t>(tail.size()), path.end()) == tail));
    BOOST_TEST((h.revoked_serials == std::vector{before.certificate_serial}));
    BOOST_TEST(!h.certificate_serial.empty());
    BOOST_TEST_REQUIRE(h.wipe.has_value());
    BOOST_TEST(h.wipe->tpm_cleared);
    // khold drained the node fully, then heard the host left it; S3 took
    // it on as a new node.
    BOOST_TEST(w.services.khold.moved_units == 3U);
    BOOST_TEST(w.services.khold.absences == 0U);
    BOOST_TEST(w.services.khold.hosts.at(id).view.state == retired);
    BOOST_TEST(w.services.s3.hosts.at(id).placeable);
    BOOST_TEST((w.services.s3.hosts.at(id).view.role == m::host_role::s3_storage));
}

// Requirement 12.2: a drive the wipe could not sanitize fails the wipe
// step of a role change (a retirement would list it for destruction), and
// the host boots nothing until the drive is replaced and the operator asks
// again with the same role change; the retry wipes again under a new token.
BOOST_AUTO_TEST_CASE(a_role_change_boots_only_over_sanitized_drives) {
    world w;
    const auto id = w.add_host(5, m::host_role::khold);
    w.provision(id);
    int draws = 0;
    w.cfg.wipe_token = [&] {
        ++draws;
        return m::bytes(32, static_cast<std::uint8_t>(draws));
    };
    w.engine = std::make_unique<m::workflow_engine>(w.registry, w.cfg);
    int wipes = 0;
    auto healthy = w.env.wipe_for;
    w.env.wipe_for = [&](const m::host_record& h) {
        auto r = healthy(h);
        if (wipes++ == 0 && !r.drives.empty()) {
            r.drives.front().sanitized = false;
            r.drives.front().detail = "sanitize log reports failure";
        }
        return r;
    };
    const m::role_change to_s3{.role = m::host_role::s3_storage,
                               .kind = m::host_kind::linux_host,
                               .image_id = 0,
                               .layout = {}};
    BOOST_TEST_REQUIRE(w.reprovision(id, to_s3).ok());
    BOOST_TEST_REQUIRE(w.until([&] { return w.host(id).state == failed; }),
                       "stuck in " << w.host(id).state);
    auto h = w.host(id);
    BOOST_TEST(h.failed_from == wiping);
    BOOST_TEST(h.failure_reason.find("a role change needs every drive sanitized") !=
               std::string::npos);
    BOOST_TEST((h.role == m::host_role::khold));
    BOOST_TEST(h.pending_role.has_value());

    // Neither back to the old role nor anywhere but on: only the same role
    // change or retirement.
    BOOST_TEST((w.reprovision(id).status == m::registry_status::wrong_state));
    BOOST_TEST((w.put(m::set_goal_command{.host_id = id, .goal = m::host_goal::none}).status ==
                m::registry_status::wrong_state));
    auto other = to_s3;
    other.role = m::host_role::vm_host;
    other.kind = m::host_kind::antikythera;
    BOOST_TEST((w.reprovision(id, other).status == m::registry_status::wrong_state));

    BOOST_TEST_REQUIRE(w.reprovision(id, to_s3).ok());  // the retry
    BOOST_TEST_REQUIRE(w.until(w.back_in_service(id)), "stuck in " << w.host(id).state);
    h = w.host(id);
    BOOST_TEST((h.role == m::host_role::s3_storage));
    BOOST_TEST(w.entered(id, wiping) == 2U);
    BOOST_TEST(wipes == 2);
    BOOST_TEST(draws == 2);  // each wipe under its own token
}

// The registry refuses a role change it could not boot: not with another
// goal, not the role the host has, not one its class or kind cannot take,
// not without an image for the role when the host has one, and not a
// layout the new role cannot carry.
BOOST_AUTO_TEST_CASE(a_role_change_is_judged_as_the_host_it_makes) {
    world w;
    const auto khold_image = w.image(m::host_role::khold, m::host_kind::linux_host, 10);
    const auto s3_image = w.image(m::host_role::s3_storage, m::host_kind::linux_host, 30);
    const auto vm_image = w.image(m::host_role::vm_host, m::host_kind::antikythera, 40);
    const auto id = w.add_host(6, m::host_role::khold, {}, khold_image);
    w.provision(id);
    auto refused = [&](m::registry_operation op, const std::string& why) {
        const auto r = w.put(std::move(op));
        BOOST_TEST(!r.ok());
        BOOST_TEST(r.detail.find(why) != std::string::npos, r.detail);
    };
    const m::role_change s3{.role = m::host_role::s3_storage,
                            .kind = m::host_kind::linux_host,
                            .image_id = s3_image,
                            .layout = {}};
    refused(m::set_goal_command{.host_id = id, .goal = m::host_goal::drained, .role = s3},
            "only with the reprovision goal");
    auto same = s3;
    same.role = m::host_role::khold;
    same.image_id = khold_image;
    refused(m::set_goal_command{.host_id = id, .goal = m::host_goal::reprovision, .role = same},
            "that is the host's role");
    auto linux_vm = s3;
    linux_vm.role = m::host_role::vm_host;
    refused(m::set_goal_command{.host_id = id, .goal = m::host_goal::reprovision, .role = linux_vm},
            "a vm_host is always antikythera");
    auto no_image = s3;
    no_image.image_id = 0;
    refused(m::set_goal_command{.host_id = id, .goal = m::host_goal::reprovision, .role = no_image},
            "needs an image for the new role");
    auto wrong_image = s3;
    wrong_image.image_id = khold_image;
    refused(
        m::set_goal_command{.host_id = id, .goal = m::host_goal::reprovision, .role = wrong_image},
        "is for khold/linux");
    auto laid_out = s3;
    laid_out.layout = khold_vm();
    refused(m::set_goal_command{.host_id = id, .goal = m::host_goal::reprovision, .role = laid_out},
            "only a storage vm_host carries a service layout");
    BOOST_TEST(!w.host(id).pending_role.has_value());

    // A vm_host with a khold service VM is accepted, shown as the next
    // layout, and leaves no other layout to be staged beside it.
    const m::role_change vm{.role = m::host_role::vm_host,
                            .kind = m::host_kind::antikythera,
                            .image_id = vm_image,
                            .layout = khold_vm()};
    const auto r =
        w.put(m::set_goal_command{.host_id = id, .goal = m::host_goal::reprovision, .role = vm});
    BOOST_TEST_REQUIRE(r.ok(), r.detail);
    BOOST_TEST((w.host(id).next_layout() == khold_vm()));
    m::update_host_command u{.host_id = id};
    u.layout = m::service_layout{};
    refused(u, "comes with its role change");
    // Asking for the same again changes nothing; the goal with no role
    // drops the change while the host has not been wiped.
    BOOST_TEST(
        w.put(m::set_goal_command{.host_id = id, .goal = m::host_goal::reprovision, .role = vm})
            .existing);
    BOOST_TEST_REQUIRE(w.reprovision(id).ok());
    BOOST_TEST(!w.host(id).pending_role.has_value());
}

// The role change travels in the log and the snapshot; a goal written
// before task 13 still decodes, as none.
BOOST_AUTO_TEST_CASE(a_role_change_survives_the_log_and_the_snapshot) {
    const m::set_goal_command plain{.host_id = 7, .goal = m::host_goal::reprovision};
    const m::registry_command c{.now_ms = 5, .actor = "me", .op = plain};
    const auto plain_bytes = m::encode_command(c);
    BOOST_TEST((m::decode_command(plain_bytes) == c));

    auto with = plain;
    with.role = m::role_change{.role = m::host_role::vm_host,
                               .kind = m::host_kind::antikythera,
                               .image_id = 9,
                               .layout = khold_vm()};
    const m::registry_command cw{.now_ms = 5, .actor = "me", .op = with};
    const auto with_bytes = m::encode_command(cw);
    BOOST_TEST((m::decode_command(with_bytes) == cw));
    BOOST_TEST(with_bytes.size() > plain_bytes.size());

    world w;
    const auto id = w.add_host(8, m::host_role::khold);
    w.provision(id);
    auto staged = *with.role;
    staged.image_id = 0;  // the host has none
    const auto r = w.reprovision(id, staged);
    BOOST_TEST_REQUIRE(r.ok(), r.detail);
    m::registry_state_machine<> copy;
    w.registry.read([&](const m::registry_state_machine<>& sm) {
        copy.restore_from_snapshot(sm.get_state(), 1);
        BOOST_TEST((copy.get_state() == sm.get_state()));
    });
    BOOST_TEST((copy.host(id)->pending_role == staged));
}
