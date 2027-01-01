// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Task 2: the host registry (.kiro/specs/metal-host-lifecycle/
// Requirements 1.1-1.6, 2.3 and 2.5). The transition table checked against
// an independent copy of Requirement 1.3 and applied from every state; the
// registration, update, enrollment, image, boot-node and unclaimed rules;
// client tokens; the codec; and a property test that drives random
// operations through a simulated Raft log with leader changes (entries lost
// or kept, clients retrying through the new leader) and replicas restored
// from each other's snapshots, then checks that every allowed transition was
// taken, every replica agrees byte for byte, ids are never reused, every
// history is append-only and replays through the table, and no two live
// hosts share an identity.

#define BOOST_TEST_MODULE metal_registry_test

#include <boost/test/unit_test.hpp>

#include <kythira/metal/registry.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <map>
#include <ostream>
#include <memory>
#include <optional>
#include <random>
#include <set>
#include <string>
#include <utility>
#include <vector>

namespace m = kythira::metal;

namespace kythira::metal {
auto operator<<(std::ostream& os, host_state s) -> std::ostream& {
    return os << to_string(s);
}
auto operator<<(std::ostream& os, registry_status s) -> std::ostream& {
    return os << static_cast<int>(s);
}
}  // namespace kythira::metal

namespace {

using sm_type = m::registry_state_machine<>;
using enum m::host_state;

auto mac_of(std::uint64_t machine, std::uint8_t port = 0) -> std::string {
    char buf[18];
    std::snprintf(buf, sizeof(buf), "02:00:%02x:%02x:%02x:%02x", static_cast<unsigned>(port),
                  static_cast<unsigned>((machine >> 16U) & 0xFFU),
                  static_cast<unsigned>((machine >> 8U) & 0xFFU),
                  static_cast<unsigned>(machine & 0xFFU));
    return buf;
}

auto hash_of(std::uint64_t seed) -> m::bytes {
    m::bytes out(32);
    for (std::size_t i = 0; i < out.size(); ++i) {
        out[i] = static_cast<std::uint8_t>((seed * 131U + i * 7U) & 0xFFU);
    }
    return out;
}

/// antikythera's HostImage descriptor of a hull image with `digest`, as
/// far as metal reads it (task 16c-3).
auto hull_descriptor(const m::bytes& digest) -> m::bytes {
    m::bytes d(m::host_image_descriptor_size, 0);
    d[0] = 'A';
    d[1] = 'K';
    d[2] = 'H';
    d[3] = 'I';
    d[4] = 1;
    d[6] = 9;
    d[0x08] = 41;
    d[0x10] = 0x10;
    d[0x18] = m::host_image_kind_hull;
    std::ranges::copy(digest, d.begin() + 0x20);
    std::fill(d.begin() + 0x40, d.end(), std::uint8_t{0x5A});
    return d;
}

auto identity_of(std::uint64_t machine) -> m::host_identity {
    return {.ek_hash = hash_of(machine),
            .macs = {mac_of(machine), mac_of(machine, 1)},
            .serial = "SN-" + std::to_string(machine)};
}

/// A khold and an S3 service VM on drives no other host names.
auto sample_layout() -> m::service_layout {
    return {.vms = {{.service = m::service_kind::khold,
                     .drives = {"S1", "S2"},
                     .cpus = "8-10",
                     .memory_mib = 8192,
                     .net = "vf 0000:41:00.0/3"},
                    {.service = m::service_kind::s3_storage,
                     .drives = {"S3"},
                     .cpus = "11,12",
                     .memory_mib = 6144,
                     .net = "port 0000:42:00.1"}},
            .mixed = false};
}

/// A registry and a clock, applying commands one log entry at a time.
struct harness {
    sm_type sm;
    std::uint64_t index = 0;
    std::int64_t now = 1'000'000;

    auto run(m::registry_operation op, std::string token = {}, std::string actor = "operator")
        -> m::registry_result {
        now += 1000;
        return m::decode_result(sm.apply(m::encode_command({.now_ms = now,
                                                            .client_token = std::move(token),
                                                            .actor = std::move(actor),
                                                            .op = std::move(op)}),
                                         ++index));
    }

    auto register_machine(std::uint64_t machine, m::host_role role = m::host_role::khold)
        -> m::registry_result {
        m::register_host_command c;
        c.cls = m::host_class::storage;
        c.role = role;
        c.kind =
            role == m::host_role::vm_host ? m::host_kind::antikythera : m::host_kind::linux_host;
        c.identity = identity_of(machine);
        c.power = {.driver = m::power_driver::simulated};
        return run(c);
    }

    /// One transition with whatever it needs: a reason for `failed`, a
    /// certificate for `enrolling → checking`, a wipe token into `wiping`.
    auto move(std::uint64_t id, m::host_state from, m::host_state to) -> m::registry_result {
        m::transition_command c{.host_id = id, .from = from, .to = to};
        if (to == failed) {
            c.reason = "step deadline passed";
        }
        if (to == wiping) {
            c.wipe_token = m::bytes(32, static_cast<std::uint8_t>(id));
        }
        if (from == enrolling && to == checking) {
            c.certificate_serial = "0a1b";
            c.pinned_pcrs = {{0, hash_of(100)}, {2, hash_of(102)}, {7, hash_of(107)}};
        }
        return run(c);
    }

    auto walk(std::uint64_t id, std::initializer_list<m::host_state> path) -> void {
        auto from = sm.host(id)->state;
        for (auto to : path) {
            const auto r = move(id, from, to);
            BOOST_TEST_REQUIRE(r.ok(), "move to " << m::to_string(to) << ": " << r.detail);
            from = to;
        }
    }

    /// A new host in `target` (not `failed`; see `failed_from`).
    auto reach(m::host_state target, std::uint64_t machine) -> std::uint64_t {
        const auto r = register_machine(machine);
        BOOST_TEST_REQUIRE(r.ok(), r.detail);
        const auto id = r.id;
        static const std::vector<m::host_state> path = {discovered, booting, enrolling,
                                                        checking,   ready,   in_service};
        if (target == registered) {
            return id;
        }
        for (auto s : path) {
            walk(id, {s});
            if (s == target) {
                return id;
            }
        }
        switch (target) {
            case cordoned:
                walk(id, {cordoned});
                break;
            case draining:
                walk(id, {cordoned, draining});
                break;
            case drained:
                walk(id, {cordoned, draining, drained});
                break;
            case wiping:
                walk(id, {cordoned, draining, drained, wiping});
                break;
            case retired:
                walk(id, {cordoned, draining, drained, wiping, retired});
                break;
            case lost:
                walk(id, {lost});
                break;
            default:
                BOOST_FAIL("cannot reach " << m::to_string(target));
        }
        return id;
    }

    /// A new host that failed from `from`.
    auto failed_from(m::host_state from, std::uint64_t machine) -> std::uint64_t {
        const auto id = reach(from, machine);
        walk(id, {failed});
        return id;
    }
};

/// Requirement 1.3 written out edge by edge, apart from the code's switch.
auto spec_allows(m::host_state from, m::host_state to, m::host_state failed_from) -> bool {
    static const std::set<std::pair<m::host_state, m::host_state>> edges = {
        {registered, discovered}, {discovered, booting},  {booting, enrolling},
        {enrolling, checking},    {checking, ready},      {ready, in_service},
        {in_service, cordoned},   {cordoned, in_service}, {cordoned, draining},
        {draining, drained},      {drained, booting},     {drained, wiping},
        {wiping, retired},        {wiping, booting},      {lost, retired},
    };
    static const std::set<m::host_state> after_enrolling = {checking, ready,   in_service, cordoned,
                                                            draining, drained, wiping};
    if (to == failed) {
        return from != retired && from != failed;
    }
    if (from == failed) {
        return to == failed_from || (to == lost && after_enrolling.contains(failed_from));
    }
    if (to == lost) {
        return after_enrolling.contains(from);
    }
    return edges.contains({from, to});
}

}  // namespace

BOOST_AUTO_TEST_CASE(the_table_is_requirement_1_3) {
    std::size_t allowed = 0;
    for (auto from : m::all_host_states()) {
        for (auto to : m::all_host_states()) {
            if (from == failed) {
                for (auto ff : m::all_host_states()) {
                    if (ff == failed || ff == retired) {
                        continue;
                    }
                    BOOST_TEST(m::allowed_transition(from, to, ff) == spec_allows(from, to, ff),
                               "failed (from " << m::to_string(ff) << ") -> " << m::to_string(to));
                }
                continue;
            }
            const bool a = m::allowed_transition(from, to);
            BOOST_TEST(a == spec_allows(from, to, failed), m::to_string(from)
                                                               << " -> " << m::to_string(to));
            allowed += a ? 1 : 0;
        }
    }
    // 15 edges, 12 states into failed, 7 into lost.
    BOOST_TEST(allowed == 15U + 12U + 7U);
}

BOOST_AUTO_TEST_CASE(every_transition_applies_from_every_state_iff_allowed) {
    std::uint64_t machine = 1;
    auto check_from = [&](harness& base, std::uint64_t id) {
        const auto from = base.sm.host(id)->state;
        const auto ff = base.sm.host(id)->failed_from;
        for (auto to : m::all_host_states()) {
            BOOST_TEST_CONTEXT(m::to_string(from) << " (failed from " << m::to_string(ff) << ") -> "
                                                  << m::to_string(to)) {
                harness h = base;
                const auto events = h.sm.host(id)->events.size();
                const auto r = h.move(id, from, to);
                // `wiping -> booting` is a role change's (task 13): the
                // registry takes it only with one staged, tested apart.
                const bool role_change_boot = from == wiping && to == booting;
                const bool want = m::allowed_transition(from, to, ff) && !role_change_boot;
                BOOST_TEST(r.ok() == want, r.detail);
                const auto* rec = h.sm.host(id);
                if (want) {
                    BOOST_TEST(rec->state == to);
                    BOOST_TEST_REQUIRE(rec->events.size() == events + 1);
                    BOOST_TEST(rec->events.back().from == from);
                    BOOST_TEST(rec->events.back().to == to);
                    BOOST_TEST(rec->version == rec->events.size());
                    // The same command again finds the host moved: a step
                    // resumed after a leader change does not move it twice.
                    const auto again = h.move(id, from, to);
                    BOOST_TEST(!again.ok());
                    BOOST_TEST(h.sm.host(id)->events.size() == events + 1);
                } else {
                    BOOST_TEST(r.status == (role_change_boot
                                                ? m::registry_status::wrong_state
                                                : m::registry_status::transition_not_allowed));
                    BOOST_TEST(rec->state == from);
                    // A refusal changes nothing but the clock.
                    harness unchanged = base;
                    unchanged.now = h.now;
                    unchanged.run(m::discard_unclaimed_command{.mac = mac_of(999999)});
                    BOOST_TEST((h.sm.hosts() == unchanged.sm.hosts()));
                }
            }
        }
    };
    for (auto s : m::all_host_states()) {
        if (s == failed) {
            continue;
        }
        harness h;
        const auto id = h.reach(s, machine++);
        check_from(h, id);
    }
    for (auto s : m::all_host_states()) {
        if (s == failed || s == retired) {
            continue;
        }
        harness h;
        const auto id = h.failed_from(s, machine++);
        check_from(h, id);
    }
}

BOOST_AUTO_TEST_CASE(a_stale_from_state_is_refused_with_where_the_host_is) {
    harness h;
    const auto id = h.reach(booting, 1);
    const auto r = h.move(id, registered, discovered);
    BOOST_TEST((r.status == m::registry_status::wrong_state));
    BOOST_TEST((r.state == booting));
    BOOST_TEST(h.move(77, registered, discovered).status == m::registry_status::not_found);
    // A named version that moved on is refused too.
    m::transition_command c{.host_id = id, .from = booting, .to = enrolling, .expected_version = 1};
    BOOST_TEST((h.run(c).status == m::registry_status::version_mismatch));
}

BOOST_AUTO_TEST_CASE(registration_checks_the_record) {
    harness h;
    auto base = [] {
        m::register_host_command c;
        c.identity = identity_of(1);
        c.power = {.driver = m::power_driver::simulated};
        return c;
    };
    auto refused = [&](m::register_host_command c) {
        const auto r = h.run(c);
        BOOST_TEST((r.status == m::registry_status::invalid_parameter));
        return r.detail;
    };
    auto c = base();
    c.cls = m::host_class::diskless;
    BOOST_TEST(refused(c).find("diskless") != std::string::npos);
    c = base();
    c.role = m::host_role::vm_host;
    BOOST_TEST(refused(c).find("antikythera") != std::string::npos);
    c = base();
    c.power.driver = m::power_driver::helm;
    BOOST_TEST(refused(c).find("helm") != std::string::npos);
    c = base();
    c.power = {.driver = m::power_driver::redfish, .address = "https://10.0.0.5"};
    BOOST_TEST(refused(c).find("redfish") != std::string::npos);
    c = base();
    c.power = {.driver = m::power_driver::ipmi, .address = "10.0.0.5"};
    BOOST_TEST(refused(c).find("ipmi") != std::string::npos);
    c = base();
    c.identity.macs.clear();
    BOOST_TEST(refused(c).find("MAC") != std::string::npos);
    c = base();
    c.identity.macs = {"02:00:00:00:00:0A"};
    BOOST_TEST(refused(c).find("canonical") != std::string::npos);
    c = base();
    c.identity.macs = {mac_of(1), mac_of(1)};
    BOOST_TEST(refused(c).find("twice") != std::string::npos);
    c = base();
    c.identity.ek_hash = {1, 2, 3};
    BOOST_TEST(refused(c).find("SHA-256") != std::string::npos);
    c = base();
    c.image_id = 5;
    BOOST_TEST(refused(c).find("no image") != std::string::npos);
    c = base();
    c.boot_node = "bn-1";
    BOOST_TEST(refused(c).find("no boot node") != std::string::npos);
    // None of those used an id.
    BOOST_TEST(h.sm.next_host_id() == 1U);

    // A vm_host on helm, and a storage host on redfish, are fine.
    c = base();
    c.role = m::host_role::vm_host;
    c.kind = m::host_kind::antikythera;
    c.power.driver = m::power_driver::helm;
    auto r = h.run(c);
    BOOST_TEST_REQUIRE(r.ok(), r.detail);
    BOOST_TEST(r.id == 1U);
    BOOST_TEST((h.sm.host(1)->events.front().kind == m::event_kind::registered));
    c = base();
    c.identity = identity_of(2);
    c.power = {.driver = m::power_driver::redfish,
               .address = "https://10.0.0.6",
               .credentials = {9, 9, 9},
               .certificate_pin = hash_of(6)};
    r = h.run(c);
    BOOST_TEST_REQUIRE(r.ok(), r.detail);
    BOOST_TEST(r.id == 2U);
}

BOOST_AUTO_TEST_CASE(live_hosts_never_share_an_identity_and_ids_are_never_reused) {
    harness h;
    const auto first = h.register_machine(1);
    BOOST_TEST_REQUIRE(first.ok());

    // Any shared part is refused, naming the holder.
    for (int part = 0; part < 3; ++part) {
        auto id = identity_of(2);
        if (part == 0) {
            id.ek_hash = identity_of(1).ek_hash;
        } else if (part == 1) {
            id.macs.push_back(mac_of(1, 1));
        } else {
            id.serial = "SN-1";
        }
        m::register_host_command c;
        c.identity = id;
        c.power = {.driver = m::power_driver::simulated};
        const auto r = h.run(c);
        BOOST_TEST((r.status == m::registry_status::identity_in_use));
        BOOST_TEST(r.id == first.id);
    }
    BOOST_TEST((h.sm.host_by_mac(mac_of(1, 1)) == first.id));
    BOOST_TEST((h.sm.host_by_ek(identity_of(1).ek_hash) == first.id));
    BOOST_TEST((h.sm.host_by_serial("SN-1") == first.id));

    // A lost host still holds its identity; retired, it is a tombstone and
    // the same machine registered again gets a new id (Requirement 1.6).
    h.walk(first.id, {discovered, booting, enrolling, checking, lost});
    BOOST_TEST(!h.register_machine(1).ok());
    h.walk(first.id, {retired});
    BOOST_TEST(!h.sm.host_by_mac(mac_of(1)).has_value());
    const auto again = h.register_machine(1);
    BOOST_TEST_REQUIRE(again.ok(), again.detail);
    BOOST_TEST(again.id == 2U);
    const auto* tomb = h.sm.host(first.id);
    BOOST_TEST_REQUIRE(tomb != nullptr);
    BOOST_TEST((tomb->state == retired));
    BOOST_TEST(tomb->events.size() == 7U);
    BOOST_TEST((h.sm.host_by_mac(mac_of(1)) == again.id));

    // Ids keep growing across a snapshot.
    sm_type copy;
    copy.restore_from_snapshot(h.sm.get_state(), h.index);
    BOOST_TEST(copy.next_host_id() == 3U);
    BOOST_TEST((copy.host_by_mac(mac_of(1)) == again.id));
    BOOST_TEST((copy.get_state() == h.sm.get_state()));
}

BOOST_AUTO_TEST_CASE(updates_follow_the_state_and_keep_credentials_out_of_history) {
    harness h;
    const auto id = h.register_machine(1).id;
    const m::bytes secret = {'k', 'm', 's', '-', 'c', 'i', 'p', 'h', 'e', 'r'};

    m::update_host_command u{.host_id = id};
    u.power = m::power_settings{
        .driver = m::power_driver::ipmi, .address = "10.9.8.7", .credentials = secret};
    auto r = h.run(u);
    BOOST_TEST_REQUIRE(r.ok(), r.detail);
    BOOST_TEST(h.sm.host(id)->power.credentials == secret);
    for (const auto& e : h.sm.host(id)->events) {
        BOOST_TEST(e.detail.find("10.9.8.7") == std::string::npos);
        BOOST_TEST(e.detail.find("kms-cipher") == std::string::npos);
    }
    BOOST_TEST(h.sm.host(id)->events.back().detail == "ipmi driver settings");

    // The same values again change nothing and add no event.
    const auto events = h.sm.host(id)->events.size();
    r = h.run(u);
    BOOST_TEST(r.existing);
    BOOST_TEST(h.sm.host(id)->events.size() == events);

    // A stale version is refused.
    m::update_host_command stale{.host_id = id, .expected_version = 1};
    stale.boot_node = "";
    BOOST_TEST((h.run(stale).status == m::registry_status::version_mismatch));

    // Identity before enrollment: fine. After: refused.
    m::update_host_command ident{.host_id = id};
    ident.identity = identity_of(5);
    BOOST_TEST_REQUIRE(h.run(ident).ok());
    BOOST_TEST((h.sm.host_by_mac(mac_of(5)) == id));
    BOOST_TEST(!h.sm.host_by_mac(mac_of(1)).has_value());
    h.walk(id, {discovered, booting, enrolling});
    ident.identity = identity_of(6);
    BOOST_TEST((h.run(ident).status == m::registry_status::wrong_state));

    // After enrollment a role change is never an update, not even while
    // drained: it is the reprovision goal's, which wipes the drives first
    // (task 13).
    m::update_host_command role{.host_id = id};
    role.placement = m::host_placement{.cls = m::host_class::storage,
                                       .role = m::host_role::s3_storage,
                                       .kind = m::host_kind::linux_host};
    BOOST_TEST((h.run(role).status == m::registry_status::wrong_state));
    h.walk(id, {checking, ready, in_service, cordoned, draining, drained});
    BOOST_TEST((h.run(role).status == m::registry_status::wrong_state));
    r = h.run(m::set_goal_command{.host_id = id,
                                  .goal = m::host_goal::reprovision,
                                  .role = m::role_change{.role = m::host_role::s3_storage,
                                                         .kind = m::host_kind::linux_host,
                                                         .image_id = 0,
                                                         .layout = {}}});
    BOOST_TEST_REQUIRE(r.ok(), r.detail);
    BOOST_TEST((h.sm.host(id)->role == m::host_role::khold));
    h.walk(id, {wiping, booting});
    BOOST_TEST((h.sm.host(id)->role == m::host_role::s3_storage));
    BOOST_TEST(!h.sm.host(id)->pending_role.has_value());

    // Retired hosts do not change.
    h.walk(id,
           {enrolling, checking, ready, in_service, cordoned, draining, drained, wiping, retired});
    m::update_host_command late{.host_id = id};
    late.boot_node = "";
    BOOST_TEST((h.run(late).status == m::registry_status::wrong_state));
}

BOOST_AUTO_TEST_CASE(failure_records_why_and_retry_returns_where_it_was) {
    harness h;
    const auto id = h.reach(booting, 1);
    m::transition_command fail{.host_id = id, .from = booting, .to = failed};
    BOOST_TEST((h.run(fail).status == m::registry_status::invalid_parameter));
    fail.reason = "BMC unreachable";
    BOOST_TEST_REQUIRE(h.run(fail).ok());
    const auto* rec = h.sm.host(id);
    BOOST_TEST((rec->failed_from == booting));
    BOOST_TEST(rec->failure_reason == "BMC unreachable");
    BOOST_TEST(rec->events.back().detail == "BMC unreachable");
    // Only back to booting; not lost (booting is before enrollment).
    BOOST_TEST(!h.move(id, failed, enrolling).ok());
    BOOST_TEST(!h.move(id, failed, lost).ok());
    BOOST_TEST_REQUIRE(h.move(id, failed, booting).ok());
    BOOST_TEST(h.sm.host(id)->failure_reason.empty());
    BOOST_TEST((h.sm.host(id)->failed_from == failed));

    // Failed after enrollment: lost is open.
    const auto other = h.failed_from(in_service, 2);
    BOOST_TEST(h.move(other, failed, lost).ok());
}

BOOST_AUTO_TEST_CASE(enrollment_records_the_certificate_and_pins_firmware_once) {
    harness h;
    const auto id = h.reach(enrolling, 1);
    // Checking needs the certificate; other transitions may not carry one.
    m::transition_command c{.host_id = id, .from = enrolling, .to = checking};
    BOOST_TEST((h.run(c).status == m::registry_status::invalid_parameter));
    c.certificate_serial = "01";
    c.pinned_pcrs = {{0, hash_of(1)}, {7, hash_of(7)}};
    BOOST_TEST_REQUIRE(h.run(c).ok());
    BOOST_TEST(h.sm.host(id)->certificate_serial == "01");
    BOOST_TEST(h.sm.host(id)->pinned_pcrs.size() == 2U);
    m::transition_command bad{.host_id = id, .from = checking, .to = ready};
    bad.certificate_serial = "02";
    BOOST_TEST((h.run(bad).status == m::registry_status::invalid_parameter));
    h.walk(id, {ready, in_service});

    // Renewal.
    BOOST_TEST(h.run(m::set_certificate_command{.host_id = id, .certificate_serial = "02"}).ok());
    BOOST_TEST(h.sm.host(id)->certificate_serial == "02");
    BOOST_TEST((h.sm.host(id)->events.back().kind == m::event_kind::certificate));
    BOOST_TEST(
        h.run(m::set_certificate_command{.host_id = id, .certificate_serial = "02"}).existing);

    // Reprovision: the same pins pass, different ones are refused.
    h.walk(id, {cordoned, draining, drained, booting, enrolling});
    BOOST_TEST(
        (h.run(m::set_certificate_command{.host_id = id, .certificate_serial = "03"}).status ==
         m::registry_status::wrong_state));
    c.certificate_serial = "04";
    c.pinned_pcrs = {{0, hash_of(1)}, {7, hash_of(8)}};
    BOOST_TEST((h.run(c).status == m::registry_status::invalid_parameter));
    c.pinned_pcrs = {{0, hash_of(1)}, {7, hash_of(7)}};
    BOOST_TEST(h.run(c).ok());
    BOOST_TEST(h.sm.host(id)->certificate_serial == "04");
}

BOOST_AUTO_TEST_CASE(goals_end_when_the_host_arrives) {
    harness h;
    const auto id = h.reach(registered, 1);
    auto goal = [&](m::host_goal g) {
        return h.run(m::set_goal_command{.host_id = id, .goal = g});
    };
    BOOST_TEST((goal(m::host_goal::drained).status == m::registry_status::wrong_state));
    BOOST_TEST_REQUIRE(goal(m::host_goal::in_service).ok());
    BOOST_TEST(goal(m::host_goal::in_service).existing);
    BOOST_TEST((h.sm.host(id)->events.back().kind == m::event_kind::goal));
    h.walk(id, {discovered, booting, enrolling, checking, ready});
    BOOST_TEST((h.sm.host(id)->goal == m::host_goal::in_service));
    h.walk(id, {in_service});
    BOOST_TEST((h.sm.host(id)->goal == m::host_goal::none));

    // Reprovision survives a cordon and uncordon, and ends at in_service
    // only after booting again.
    BOOST_TEST_REQUIRE(goal(m::host_goal::reprovision).ok());
    h.walk(id, {cordoned, in_service});
    BOOST_TEST((h.sm.host(id)->goal == m::host_goal::reprovision));
    h.walk(id, {cordoned, draining, drained, booting, enrolling, checking, ready, in_service});
    BOOST_TEST((h.sm.host(id)->goal == m::host_goal::none));

    BOOST_TEST_REQUIRE(goal(m::host_goal::drained).ok());
    h.walk(id, {cordoned, draining, drained});
    BOOST_TEST((h.sm.host(id)->goal == m::host_goal::none));
    BOOST_TEST_REQUIRE(goal(m::host_goal::retired).ok());
    h.walk(id, {wiping, retired});
    BOOST_TEST((h.sm.host(id)->goal == m::host_goal::none));
    BOOST_TEST((goal(m::host_goal::none).status == m::registry_status::wrong_state));

    // A lost host retires by a transition, not a goal.
    const auto lost_id = h.reach(lost, 2);
    BOOST_TEST(
        (h.run(m::set_goal_command{.host_id = lost_id, .goal = m::host_goal::retired}).status ==
         m::registry_status::wrong_state));
}

BOOST_AUTO_TEST_CASE(enrollment_windows_close_at_enrollment) {
    harness h;
    const auto id = h.reach(discovered, 1);
    BOOST_TEST((h.run(m::open_window_command{.host_id = id, .duration_ms = 0}).status ==
                m::registry_status::invalid_parameter));
    BOOST_TEST((
        h.run(m::open_window_command{.host_id = id, .duration_ms = m::max_enrollment_window_ms + 1})
            .status == m::registry_status::invalid_parameter));
    BOOST_TEST_REQUIRE(h.run(m::open_window_command{.host_id = id, .duration_ms = 600'000}).ok());
    BOOST_TEST(h.sm.host(id)->window_expires_ms == h.now + 600'000);
    h.walk(id, {booting, enrolling, checking});
    BOOST_TEST(h.sm.host(id)->window_expires_ms == 0);
    // It enrolled without a quote, so it is a window host: once enrolled it
    // gets another window only to enroll again in place (az-cold-start
    // Requirement 9.3), and from no state without a certificate.
    BOOST_TEST((h.sm.host(id)->trust_level == m::trust::window));
    BOOST_TEST_REQUIRE(h.run(m::open_window_command{.host_id = id, .duration_ms = 600'000}).ok());
    BOOST_TEST(h.sm.host(id)->state == checking);
    // Antikythera hosts enroll only with a TPM.
    const auto vm = h.register_machine(2, m::host_role::vm_host).id;
    BOOST_TEST((h.run(m::open_window_command{.host_id = vm, .duration_ms = 600'000}).status ==
                m::registry_status::invalid_parameter));
}

BOOST_AUTO_TEST_CASE(images_and_boot_nodes) {
    harness h;
    m::put_image_command img{.name = "khold-2026.11",
                             .role = m::host_role::khold,
                             .kind = m::host_kind::linux_host,
                             .s3_bucket = "images",
                             .s3_key = "khold/2026.11.efi",
                             .digest = hash_of(1),
                             .pcr11 = hash_of(2)};
    auto r = h.run(img);
    BOOST_TEST_REQUIRE(r.ok(), r.detail);
    const auto image_id = r.id;
    r = h.run(img);
    BOOST_TEST((r.ok() && r.existing && r.id == image_id));
    auto other = img;
    other.digest = hash_of(3);
    BOOST_TEST((h.run(other).status == m::registry_status::image_exists));
    auto vm = img;
    vm.name = "vm";
    vm.role = m::host_role::vm_host;
    BOOST_TEST((h.run(vm).status == m::registry_status::invalid_parameter));

    BOOST_TEST((
        h.run(m::put_boot_node_command{.id = "BN", .certificate_fingerprint = hash_of(9)}).status ==
        m::registry_status::invalid_parameter));
    r = h.run(m::put_boot_node_command{
        .id = "bn-1.az1", .certificate_fingerprint = hash_of(9), .address = "10.0.0.2"});
    BOOST_TEST_REQUIRE(r.ok(), r.detail);
    BOOST_TEST(h.run(m::boot_node_seen_command{.id = "bn-1.az1"}).ok());
    BOOST_TEST(h.sm.boot_node("bn-1.az1")->last_seen_ms == h.now);

    // A host boots the image through the boot node; neither can go while
    // it is not retired. An s3_storage host cannot boot a khold image.
    const auto id = h.register_machine(1).id;
    m::update_host_command u{.host_id = id};
    u.image_id = image_id;
    u.boot_node = "bn-1.az1";
    BOOST_TEST_REQUIRE(h.run(u).ok());
    const auto s3 = h.register_machine(2, m::host_role::s3_storage).id;
    m::update_host_command wrong{.host_id = s3};
    wrong.image_id = image_id;
    BOOST_TEST((h.run(wrong).status == m::registry_status::invalid_parameter));
    BOOST_TEST((h.run(m::delete_image_command{.image_id = image_id}).status ==
                m::registry_status::in_use));
    BOOST_TEST((h.run(m::remove_boot_node_command{.id = "bn-1.az1"}).status ==
                m::registry_status::in_use));
    h.walk(id, {discovered, booting, enrolling, checking, lost, retired});
    BOOST_TEST(h.run(m::delete_image_command{.image_id = image_id}).ok());
    BOOST_TEST(h.run(m::remove_boot_node_command{.id = "bn-1.az1"}).ok());
    // Image ids are not reused either.
    img.name = "khold-2026.12";
    BOOST_TEST(h.run(img).id == image_id + 1);
}

// Task 16c-3: a vm_host image carries antikythera's signed hull descriptor
// and, per model, the profile hosts boot it with; both survive a snapshot,
// and a version 18 snapshot restores its images without them.
BOOST_AUTO_TEST_CASE(a_vm_host_image_carries_its_hull_descriptor_and_profile) {
    harness h;
    m::put_image_command img{.name = "hull-41-r640",
                             .role = m::host_role::vm_host,
                             .kind = m::host_kind::antikythera,
                             .s3_bucket = "images",
                             .s3_key = "UNIQUEKEY",
                             .digest = hash_of(1),
                             .pcr11 = hash_of(2),
                             .descriptor = hull_descriptor(hash_of(1)),
                             .profile_sha256 = hash_of(5)};
    const auto bad = [&](auto change) {
        auto c = img;
        c.name = "bad";
        change(c);
        return h.run(c).status == m::registry_status::invalid_parameter;
    };
    BOOST_TEST(bad([](auto& c) { c.descriptor.pop_back(); }));
    BOOST_TEST(bad([](auto& c) { c.descriptor[0] = 'X'; }));
    BOOST_TEST(bad([](auto& c) { c.descriptor[6] = 0; }));                 // no image key
    BOOST_TEST(bad([](auto& c) { c.descriptor[0x18] = 2; }));              // not a hull
    BOOST_TEST(bad([](auto& c) { c.digest = hash_of(7); }));               // another image
    BOOST_TEST(bad([](auto& c) { c.profile_sha256 = m::bytes(32, 0); }));  // all zero
    BOOST_TEST(bad([](auto& c) { c.profile_sha256.pop_back(); }));
    BOOST_TEST(bad([](auto& c) { c.descriptor.clear(); }));  // a profile needs a descriptor
    BOOST_TEST(bad([](auto& c) {
        c.role = m::host_role::khold;
        c.kind = m::host_kind::linux_host;
    }));
    auto r = h.run(img);
    BOOST_TEST_REQUIRE(r.ok(), r.detail);
    const auto id = r.id;
    BOOST_TEST((h.sm.image(id)->descriptor == img.descriptor));
    BOOST_TEST((h.sm.image(id)->profile_sha256 == img.profile_sha256));
    // The same again is the same image; another profile under the name is not.
    BOOST_TEST(h.run(img).existing);
    auto other = img;
    other.profile_sha256 = hash_of(6);
    BOOST_TEST((h.run(other).status == m::registry_status::image_exists));
    // Without a profile: a hull with a baked config.
    auto baked = img;
    baked.name = "hull-41-baked";
    baked.s3_key = "baked";
    baked.profile_sha256.clear();
    BOOST_TEST_REQUIRE(h.run(baked).ok());
    sm_type copy;
    copy.restore_from_snapshot(h.sm.get_state(), h.index);
    BOOST_TEST((copy.image(id)->descriptor == img.descriptor));
    BOOST_TEST((copy.image(id)->profile_sha256 == img.profile_sha256));
    BOOST_TEST((copy.get_state() == h.sm.get_state()));
    // A version 18 snapshot: no descriptor or profile after PCR 13.
    harness one;
    BOOST_TEST_REQUIRE(one.run(img).ok());
    auto state = one.sm.get_state();
    const std::string_view key = "UNIQUEKEY";
    const auto at = std::search(state.begin(), state.end(), key.begin(), key.end(),
                                [](std::byte b, char c) { return b == std::byte(c); });
    BOOST_TEST_REQUIRE((at != state.end()));
    // After the key: digest and PCR 11 (4 + 32 each), an empty PCR 13 (4).
    const auto descriptor_at = at + static_cast<std::ptrdiff_t>(key.size()) + 36 + 36 + 4;
    state.erase(descriptor_at, descriptor_at + 4 + 128 + 4 + 32 + 4);
    state[0] = std::byte{18};
    sm_type old;
    old.restore_from_snapshot(state, one.index);
    const auto first = old.images().begin()->first;
    BOOST_TEST(old.image(first)->descriptor.empty());
    BOOST_TEST(old.image(first)->profile_sha256.empty());
    BOOST_TEST(old.image(first)->name == img.name);
}

// antikythera storage-vm-nvme task 6d: a vm_host image may name the
// storage VM image its release ships beside the hull; it needs the hull
// descriptor, survives a snapshot, and a version 19 snapshot restores
// without it.
BOOST_AUTO_TEST_CASE(a_vm_host_image_may_carry_its_storage_vm_descriptor) {
    harness h;
    auto storage_vm = hull_descriptor(hash_of(9));
    storage_vm[0x18] = m::host_image_kind_storage_vm;
    m::put_image_command img{.name = "hull-41-r640",
                             .role = m::host_role::vm_host,
                             .kind = m::host_kind::antikythera,
                             .s3_bucket = "images",
                             .s3_key = "UNIQUEKEY",
                             .digest = hash_of(1),
                             .pcr11 = hash_of(2),
                             .descriptor = hull_descriptor(hash_of(1)),
                             .profile_sha256 = hash_of(5),
                             .storage_vm_descriptor = storage_vm};
    const auto bad = [&](auto change) {
        auto c = img;
        c.name = "bad";
        change(c);
        return h.run(c).status == m::registry_status::invalid_parameter;
    };
    BOOST_TEST(bad([](auto& c) { c.storage_vm_descriptor.pop_back(); }));
    BOOST_TEST(bad([](auto& c) { c.storage_vm_descriptor[0] = 'X'; }));
    BOOST_TEST(bad([](auto& c) { c.storage_vm_descriptor[6] = 0; }));           // no image key
    BOOST_TEST(bad([&](auto& c) { c.storage_vm_descriptor = c.descriptor; }));  // a hull's
    BOOST_TEST(bad([](auto& c) {
        c.descriptor.clear();  // needs the hull's
        c.profile_sha256.clear();
    }));
    auto r = h.run(img);
    BOOST_TEST_REQUIRE(r.ok(), r.detail);
    BOOST_TEST((h.sm.image(r.id)->storage_vm_descriptor == storage_vm));
    BOOST_TEST(h.run(img).existing);
    auto other = img;
    other.storage_vm_descriptor[0x40] ^= 1;
    BOOST_TEST((h.run(other).status == m::registry_status::image_exists));
    sm_type copy;
    copy.restore_from_snapshot(h.sm.get_state(), h.index);
    BOOST_TEST((copy.image(r.id)->storage_vm_descriptor == storage_vm));
    BOOST_TEST((copy.get_state() == h.sm.get_state()));
    // A version 19 snapshot: no storage VM descriptor after the profile.
    auto state = h.sm.get_state();
    const std::string_view key = "UNIQUEKEY";
    const auto at = std::search(state.begin(), state.end(), key.begin(), key.end(),
                                [](std::byte b, char c) { return b == std::byte(c); });
    BOOST_TEST_REQUIRE((at != state.end()));
    // After the key: digest and PCR 11 (4 + 32 each), an empty PCR 13
    // (4), the descriptor (4 + 128) and the profile (4 + 32).
    const auto storage_at = at + static_cast<std::ptrdiff_t>(key.size()) + 36 + 36 + 4 + 132 + 36;
    state.erase(storage_at, storage_at + 4 + 128);
    state[0] = std::byte{19};
    sm_type old;
    old.restore_from_snapshot(state, h.index);
    BOOST_TEST(old.image(r.id)->storage_vm_descriptor.empty());
    BOOST_TEST((old.image(r.id)->descriptor == img.descriptor));
}

// Task 2b, Requirement 1.7: racks name a spine and a power domain; a host
// names its rack in any state, and only a rack that exists.
BOOST_AUTO_TEST_CASE(racks_name_the_failure_domains_above_a_host) {
    harness h;
    BOOST_TEST((h.run(m::register_rack_command{.id = "Rack 1"}).status ==
                m::registry_status::invalid_parameter));
    BOOST_TEST((h.run(m::register_rack_command{.id = "r1", .spine = "Spine A"}).status ==
                m::registry_status::invalid_parameter));
    auto r =
        h.run(m::register_rack_command{.id = "r1", .spine = "spine-a", .power_domain = "pdu-1"});
    BOOST_TEST_REQUIRE(r.ok(), r.detail);
    BOOST_TEST(r.version == 1U);
    r = h.run(m::register_rack_command{.id = "r1", .spine = "spine-a", .power_domain = "pdu-1"});
    BOOST_TEST((r.ok() && r.existing && r.version == 1U));
    BOOST_TEST((h.run(m::register_rack_command{.id = "r1", .spine = "spine-b"}).status ==
                m::registry_status::exists));
    BOOST_TEST(h.run(m::register_rack_command{.id = "r2"}).ok());

    // A host names a rack that exists, at registration or later.
    m::register_host_command reg;
    reg.identity = identity_of(1);
    reg.power = {.driver = m::power_driver::simulated};
    reg.rack = "r9";
    BOOST_TEST((h.run(reg).status == m::registry_status::invalid_parameter));
    reg.rack = "r1";
    r = h.run(reg);
    BOOST_TEST_REQUIRE(r.ok(), r.detail);
    const auto id = r.id;
    BOOST_TEST(h.sm.host(id)->rack == "r1");

    // Moving the machine is recorded in any state, in its history.
    h.walk(id, {discovered, booting, enrolling, checking, ready, in_service});
    m::update_host_command move{.host_id = id};
    move.rack = "r2";
    BOOST_TEST_REQUIRE(h.run(move).ok());
    BOOST_TEST(h.sm.host(id)->rack == "r2");
    BOOST_TEST(h.sm.host(id)->events.back().detail == "rack r2");
    BOOST_TEST(h.run(move).existing);
    move.rack = "";
    BOOST_TEST_REQUIRE(h.run(move).ok());
    BOOST_TEST(h.sm.host(id)->rack.empty());

    // The spine changes under every host in the rack at once.
    m::update_rack_command spine{.id = "r1", .expected_version = 1};
    spine.spine = "spine-c";
    r = h.run(spine);
    BOOST_TEST_REQUIRE(r.ok(), r.detail);
    BOOST_TEST(r.version == 2U);
    BOOST_TEST(h.sm.rack("r1")->spine == "spine-c");
    BOOST_TEST(h.sm.rack("r1")->power_domain == "pdu-1");
    BOOST_TEST((h.run(spine).status == m::registry_status::version_mismatch));
    spine.expected_version = 0;
    BOOST_TEST(h.run(spine).existing);
    spine.spine = "Spine";
    BOOST_TEST((h.run(spine).status == m::registry_status::invalid_parameter));
    BOOST_TEST((h.run(m::update_rack_command{.id = "r7"}).status == m::registry_status::not_found));

    // Racks and the host's rack survive a snapshot.
    sm_type restored;
    restored.restore_from_snapshot(h.sm.get_state(), h.index);
    BOOST_TEST((restored.get_state() == h.sm.get_state()));
    BOOST_TEST(restored.racks().size() == 2U);
}

// Task 18, Requirements 17.1-17.3 and 17.7: a service layout belongs to a
// storage vm_host, follows the rules a record alone can check, and changes
// only where nothing runs it until task 19's workflow.
BOOST_AUTO_TEST_CASE(service_layouts_follow_their_rules) {
    harness h;
    auto reg = [&](std::uint64_t machine, m::host_class cls, m::host_role role,
                   m::service_layout layout, bool tpm = true) {
        m::register_host_command c;
        c.cls = cls;
        c.role = role;
        c.kind =
            role == m::host_role::vm_host ? m::host_kind::antikythera : m::host_kind::linux_host;
        c.identity = identity_of(machine);
        if (!tpm) {
            c.identity.ek_hash.clear();
        }
        c.power = {.driver = m::power_driver::simulated};
        c.layout = std::move(layout);
        return h.run(c);
    };
    using enum m::host_class;
    const auto layout = sample_layout();
    BOOST_TEST((reg(1, storage, m::host_role::khold, layout).status ==
                m::registry_status::invalid_parameter));
    BOOST_TEST((reg(1, diskless, m::host_role::vm_host, layout).status ==
                m::registry_status::invalid_parameter));
    // An S3 service VM needs the host's TPM; a khold one does not.
    BOOST_TEST((reg(1, storage, m::host_role::vm_host, layout, false).status ==
                m::registry_status::invalid_parameter));
    auto khold_only = layout;
    khold_only.vms.pop_back();
    BOOST_TEST(reg(2, storage, m::host_role::vm_host, khold_only, false).ok());

    // The layout's own rules.
    auto bad = [&](auto mutate) {
        auto l = sample_layout();
        mutate(l);
        return reg(3, storage, m::host_role::vm_host, l).status ==
               m::registry_status::invalid_parameter;
    };
    BOOST_TEST(bad([](auto& l) { l.vms[1].service = m::service_kind::khold; }));
    BOOST_TEST(bad([](auto& l) { l.vms[1].drives = {"S2"}; }));
    BOOST_TEST(bad([](auto& l) { l.vms[1].drives.clear(); }));
    BOOST_TEST(bad([](auto& l) { l.vms[1].drives = {"S 3"}; }));
    BOOST_TEST(bad([](auto& l) { l.vms[1].cpus = "10-12"; }));
    BOOST_TEST(bad([](auto& l) { l.vms[1].cpus = "12,11"; }));
    BOOST_TEST(bad([](auto& l) { l.vms[1].cpus = "11,"; }));
    BOOST_TEST(bad([](auto& l) { l.vms[1].cpus = "011"; }));
    BOOST_TEST(bad([](auto& l) { l.vms[1].memory_mib = 100; }));
    BOOST_TEST(bad([](auto& l) { l.vms[1].net = "vf 0000:41:00.0/3"; }));
    BOOST_TEST(bad([](auto& l) { l.vms[1].net = "port 41:00.1"; }));
    BOOST_TEST(bad([](auto& l) { l.vms[1].net = "vf 0000:41:00.0"; }));
    BOOST_TEST(bad([](auto& l) {
        l.vms.clear();
        l.mixed = true;
    }));

    auto r = reg(4, storage, m::host_role::vm_host, layout);
    BOOST_TEST_REQUIRE(r.ok(), r.detail);
    const auto id = r.id;
    BOOST_TEST((h.sm.host(id)->layout == layout));

    // Before enrollment it changes at once.
    m::update_host_command u{.host_id = id};
    u.layout = khold_only;
    BOOST_TEST_REQUIRE(h.run(u).ok());
    BOOST_TEST(h.sm.host(id)->events.back().detail == "layout khold (2 drives)");
    BOOST_TEST(!h.sm.host(id)->pending_layout.has_value());
    // While the host boots after enrollment it does not change at all.
    h.walk(id, {discovered, booting, enrolling, checking});
    u.layout = layout;
    BOOST_TEST((h.run(u).status == m::registry_status::wrong_state));
    // In service it is staged for the next boot, with the relayout goal
    // (task 19); asking for the running layout again drops it.
    h.walk(id, {ready, in_service});
    BOOST_TEST_REQUIRE(h.run(u).ok());
    BOOST_TEST((h.sm.host(id)->layout == khold_only));
    BOOST_TEST((*h.sm.host(id)->pending_layout == layout));
    BOOST_TEST((h.sm.host(id)->goal == m::host_goal::relayout));
    BOOST_TEST(h.sm.host(id)->events.back().detail ==
               "staged layout khold (2 drives), s3_storage (1 drives) for the next boot, goal "
               "relayout");
    BOOST_TEST(h.run(u).existing);
    u.layout = khold_only;
    BOOST_TEST_REQUIRE(h.run(u).ok());
    BOOST_TEST(!h.sm.host(id)->pending_layout.has_value());
    BOOST_TEST((h.sm.host(id)->goal == m::host_goal::none));
    // SetGoal cannot ask for relayout itself.
    BOOST_TEST((h.run(m::set_goal_command{.host_id = id, .goal = m::host_goal::relayout}).status ==
                m::registry_status::wrong_state));
    h.walk(id, {cordoned, draining, drained});
    u.layout = layout;
    BOOST_TEST_REQUIRE(h.run(u).ok());
    BOOST_TEST((h.sm.host(id)->goal == m::host_goal::none));
    // A role change away from vm_host (task 13) carries no layout: one is
    // judged against the new role and refused. The role change's layout
    // replaces the staged one, and no other may be staged beside it.
    m::role_change away{.role = m::host_role::khold,
                        .kind = m::host_kind::linux_host,
                        .image_id = 0,
                        .layout = layout};
    m::set_goal_command role{.host_id = id, .goal = m::host_goal::reprovision, .role = away};
    BOOST_TEST((h.run(role).status == m::registry_status::invalid_parameter));
    role.role->layout = {};
    BOOST_TEST_REQUIRE(h.run(role).ok());
    BOOST_TEST((h.sm.host(id)->layout == khold_only));
    BOOST_TEST(h.sm.host(id)->next_layout().empty());
    BOOST_TEST((h.run(u).status == m::registry_status::wrong_state));
    // The boot after the wipe applies it, and the event says so.
    h.walk(id, {wiping, booting});
    BOOST_TEST(h.sm.host(id)->layout.empty());
    BOOST_TEST(!h.sm.host(id)->pending_layout.has_value());
    BOOST_TEST((h.sm.host(id)->role == m::host_role::khold));
    BOOST_TEST(h.sm.host(id)->events.back().detail.ends_with("applied role khold/linux, image 0"));

    sm_type restored;
    restored.restore_from_snapshot(h.sm.get_state(), h.index);
    BOOST_TEST((restored.get_state() == h.sm.get_state()));
}

// Entries written before task 2b carry no rack field; they still decode,
// as naming no rack, and a version-1 snapshot still restores.
BOOST_AUTO_TEST_CASE(entries_and_snapshots_from_before_racks_still_decode) {
    m::register_host_command reg;
    reg.identity = identity_of(1);
    reg.power = {.driver = m::power_driver::simulated};
    const m::registry_command c{.now_ms = 5, .actor = "me", .op = reg};
    auto bytes = m::encode_command(c);
    // The rack and the layout are the last fields: an empty string's four
    // length bytes, then an empty layout's flag and count.
    bytes.resize(bytes.size() - 5);
    BOOST_TEST((m::decode_command(bytes) == c));
    bytes.resize(bytes.size() - 4);
    BOOST_TEST((m::decode_command(bytes) == c));
    m::update_host_command upd{.host_id = 1};
    upd.boot_node = "bn";
    const m::registry_command u{.now_ms = 5, .actor = "me", .op = upd};
    bytes = m::encode_command(u);
    bytes.resize(bytes.size() - 1);  // the absent storage link override's flag
    BOOST_TEST((m::decode_command(bytes) == u));
    bytes.resize(bytes.size() - 1);  // the absent layout's flag
    BOOST_TEST((m::decode_command(bytes) == u));
    bytes.resize(bytes.size() - 1);  // the absent rack's flag
    BOOST_TEST((m::decode_command(bytes) == u));
    const m::registry_command t{
        .now_ms = 5,
        .actor = "me",
        .op = m::transition_command{.host_id = 1, .from = cordoned, .to = in_service}};
    bytes = m::encode_command(t);
    bytes.resize(bytes.size() - 1);  // the absent wipe token's flag (task 12)
    BOOST_TEST((m::decode_command(bytes) == t));

    // One host, no token, image, boot node, unclaimed report, rack or
    // layout: the current snapshot ends with the host's empty rack (4),
    // empty layout (5), drain options (9), no staged layout or topology
    // (10), no self-check report (1), no storage link override (4), no
    // revoked serials, wipe token or wipe report (9), no role change (1),
    // no attestation key or enrollment session (5), no certificate issuer
    // (4), no service VM credentials (4), no key custody, trust or hosted
    // software flag (3), no window confirmation or fingerprint (5), no
    // attested PCR 15 (4), no helm report (1), the power-on tier (1, the
    // khold role's tier 1), domain (4) and inrush (4), no BMC report (1),
    // six empty counts (24), and recovery mode never entered (43: flags,
    // times, two empty host lists and its version), all zero bytes but the
    // tier. Version 17 has no recovery record (az-cold-start task 12),
    // version 16
    // has no power-on fields or power domain count (and takes its role's
    // tier), version 15 has no helm report, version 14 no attested PCR 15, version 13 no window
    // confirmation, version 12 has no custody, trust or flag, version 11 no service VM
    // credentials, version 10 no
    // issuer, version 9 no attestation key or session,
    // version 8 no role change, version 7 no revocations or wipe,
    // version 6 no override,
    // version 5 no report, version 4 no staged layout or topology,
    // version 3 no drain options, version 2 no layout, and version 1
    // neither rack nor the last count.
    harness h;
    const auto id = h.register_machine(1).id;
    h.walk(id, {discovered});
    const auto current = h.sm.get_state();
    constexpr std::size_t tail_now = 146;
    BOOST_TEST_REQUIRE(current.size() > tail_now);
    for (std::size_t i = 1; i <= tail_now; ++i) {
        const auto want = i == 77 ? std::byte{1} : std::byte{0};
        BOOST_TEST_REQUIRE((current[current.size() - i] == want), "byte " << i << " from the end");
    }
    auto older = [&](std::uint8_t version, std::size_t tail) {
        std::vector<std::byte> out(current.begin(), current.end() - tail_now);
        out.resize(out.size() + tail, std::byte{0});
        out[0] = std::byte{version};
        return out;
    };
    auto v1 = older(1, 16);
    for (const auto& old_bytes :
         {v1, older(2, 24), older(3, 29), older(4, 38), older(5, 48), older(6, 49), older(7, 53),
          older(8, 62), older(9, 63), older(10, 68), older(11, 72), older(12, 76), older(13, 79),
          older(14, 84), older(15, 88), older(16, 89), [&] {
              auto v17 = older(17, 103);
              v17[v17.size() - 34] = std::byte{1};  // its tier, recorded
              return v17;
          }()}) {
        sm_type old;
        old.restore_from_snapshot(old_bytes, h.index);
        BOOST_TEST((old.get_state() == current));
        BOOST_TEST(old.host(id)->state == discovered);
    }
    v1[0] = std::byte{21};
    sm_type none;
    BOOST_CHECK_THROW(none.restore_from_snapshot(v1, h.index), m::registry_codec_error);
}

BOOST_AUTO_TEST_CASE(unclaimed_reports_expire_and_are_bounded) {
    harness h;
    const auto host = h.register_machine(1).id;
    // A MAC a host claims is not stored.
    auto r = h.run(m::report_unclaimed_command{.mac = mac_of(1)});
    BOOST_TEST((r.ok() && r.existing && r.id == host));
    BOOST_TEST(h.sm.unclaimed().empty());

    r = h.run(m::report_unclaimed_command{
        .mac = mac_of(50), .macs = {mac_of(50)}, .serial = "SN-50", .ek_hash = hash_of(50)});
    BOOST_TEST_REQUIRE(r.ok(), r.detail);
    r = h.run(m::report_unclaimed_command{.mac = mac_of(50), .serial = "SN-50"});
    BOOST_TEST(h.sm.unclaimed().at(mac_of(50)).reports == 2U);
    BOOST_TEST((h.run(m::report_unclaimed_command{.mac = "02-00-00-00-00-32"}).status ==
                m::registry_status::invalid_parameter));

    // Seven days after the last report it is gone.
    h.now += m::unclaimed_lifetime_ms;
    h.run(m::discard_unclaimed_command{.mac = mac_of(999)});
    BOOST_TEST(h.sm.unclaimed().empty());

    // A flood of invented MACs stops at the cap.
    std::size_t refused = 0;
    for (std::size_t i = 0; i < m::max_unclaimed_reports + 10; ++i) {
        refused += h.run(m::report_unclaimed_command{.mac = mac_of(100000 + i)}).status ==
                           m::registry_status::full
                       ? 1
                       : 0;
    }
    BOOST_TEST(h.sm.unclaimed().size() == m::max_unclaimed_reports);
    BOOST_TEST(refused == 10U);
    BOOST_TEST(h.run(m::discard_unclaimed_command{.mac = mac_of(100000)}).ok());
}

BOOST_AUTO_TEST_CASE(client_tokens_answer_retries_with_the_first_result) {
    harness h;
    m::register_host_command c;
    c.identity = identity_of(1);
    c.power = {.driver = m::power_driver::simulated};
    const auto first = h.sm.apply(
        m::encode_command({.now_ms = 10, .client_token = "t-1", .actor = "alice", .op = c}), 1);
    // The retry comes through another leader with another clock.
    const auto retry = h.sm.apply(
        m::encode_command({.now_ms = 99, .client_token = "t-1", .actor = "alice", .op = c}), 2);
    BOOST_TEST((first == retry));
    BOOST_TEST(h.sm.hosts().size() == 1U);
    // The same token on anything else is refused.
    auto c2 = c;
    c2.identity = identity_of(2);
    auto r = m::decode_result(h.sm.apply(
        m::encode_command({.now_ms = 100, .client_token = "t-1", .actor = "alice", .op = c2}), 3));
    BOOST_TEST((r.status == m::registry_status::token_mismatch));
    r = m::decode_result(h.sm.apply(
        m::encode_command({.now_ms = 100, .client_token = "t-1", .actor = "bob", .op = c}), 4));
    BOOST_TEST((r.status == m::registry_status::token_mismatch));
    BOOST_TEST(h.sm.client_token_count() == 1U);

    // A day later the token has expired: the command applies again (and
    // finds the machine registered).
    r = m::decode_result(
        h.sm.apply(m::encode_command({.now_ms = 100 + m::client_token_lifetime_ms + 1,
                                      .client_token = "t-1",
                                      .actor = "alice",
                                      .op = c}),
                   5));
    BOOST_TEST((r.status == m::registry_status::identity_in_use));
}

BOOST_AUTO_TEST_CASE(commands_round_trip_and_garbage_changes_nothing) {
    std::vector<m::registry_operation> ops;
    m::register_host_command reg;
    reg.identity = identity_of(1);
    reg.power = {.driver = m::power_driver::redfish,
                 .address = "https://bmc",
                 .credentials = {1, 2},
                 .certificate_pin = hash_of(3)};
    reg.image_id = 4;
    reg.boot_node = "bn";
    reg.rack = "r1";
    reg.layout = sample_layout();
    ops.emplace_back(reg);
    auto hosted = reg;  // task 21's custody, appended
    hosted.custody = m::key_custody::tpm;
    ops.emplace_back(hosted);
    m::update_host_command upd{.host_id = 3, .expected_version = 9};
    upd.placement = m::host_placement{};
    upd.identity = identity_of(2);
    upd.power = reg.power;
    upd.image_id = 0;
    upd.boot_node = "";
    upd.rack = "r2";
    upd.layout = m::service_layout{};
    upd.storage_link_mbps = 1000;
    ops.emplace_back(upd);
    auto custody_upd = upd;  // task 21's custody and flag, appended
    custody_upd.custody = m::key_custody::software;
    custody_upd.allow_hosted_software = true;
    ops.emplace_back(custody_upd);
    ops.emplace_back(m::update_host_command{.host_id = 1, .allow_hosted_software = false});
    ops.emplace_back(m::update_host_command{.host_id = 1});
    ops.emplace_back(m::transition_command{.host_id = 3,
                                           .from = enrolling,
                                           .to = checking,
                                           .expected_version = 2,
                                           .reason = "r",
                                           .certificate_serial = "ab",
                                           .pinned_pcrs = {{0, hash_of(0)}, {7, hash_of(7)}},
                                           .ak_public = hash_of(4),
                                           .certificate_issuer = hash_of(6)});
    ops.emplace_back(m::transition_command{.host_id = 3,  // task 16's attested PCR 15
                                           .from = enrolling,
                                           .to = checking,
                                           .certificate_serial = "ab",
                                           .ak_public = hash_of(4),
                                           .provisioning_pcr = hash_of(15)});
    ops.emplace_back(m::transition_command{
        .host_id = 3, .from = drained, .to = wiping, .wipe_token = hash_of(9)});
    ops.emplace_back(m::set_certificate_command{.host_id = 3, .certificate_serial = "cd"});
    ops.emplace_back(m::set_certificate_command{
        .host_id = 3, .certificate_serial = "ef", .certificate_issuer = hash_of(6)});
    ops.emplace_back(m::set_certificate_command{
        .host_id = 3, .certificate_serial = "ef", .provisioning_pcr = hash_of(15)});
    ops.emplace_back(m::set_certificate_command{.host_id = 3,
                                                .certificate_serial = "f0",
                                                .certificate_issuer = hash_of(6),
                                                .ak_public = hash_of(8)});
    ops.emplace_back(
        m::set_certificate_command{.host_id = 3, .certificate_serial = "f1", .by_window = true});
    ops.emplace_back(m::put_image_command{.name = "i",
                                          .role = m::host_role::vm_host,
                                          .kind = m::host_kind::antikythera,
                                          .s3_bucket = "b",
                                          .s3_key = "k",
                                          .digest = hash_of(1),
                                          .pcr11 = hash_of(2)});
    ops.emplace_back(m::put_image_command{.name = "hull",
                                          .role = m::host_role::vm_host,
                                          .kind = m::host_kind::antikythera,
                                          .s3_bucket = "b",
                                          .s3_key = "h",
                                          .digest = hash_of(1),
                                          .pcr11 = hash_of(2),
                                          .pcr13 = hash_of(3)});
    ops.emplace_back(m::put_image_command{.name = "hull-profiled",
                                          .role = m::host_role::vm_host,
                                          .kind = m::host_kind::antikythera,
                                          .s3_bucket = "b",
                                          .s3_key = "p",
                                          .digest = hash_of(1),
                                          .pcr11 = hash_of(2),
                                          .descriptor = hull_descriptor(hash_of(1)),
                                          .profile_sha256 = hash_of(4)});
    ops.emplace_back(m::delete_image_command{.image_id = 8});
    ops.emplace_back(m::put_boot_node_command{
        .id = "bn", .certificate_fingerprint = hash_of(5), .address = "a"});
    ops.emplace_back(m::boot_node_seen_command{.id = "bn"});
    ops.emplace_back(m::remove_boot_node_command{.id = "bn"});
    ops.emplace_back(m::report_unclaimed_command{.mac = mac_of(1),
                                                 .macs = {mac_of(1), mac_of(2)},
                                                 .serial = "s",
                                                 .ek_hash = hash_of(1),
                                                 .boot_node = "bn"});
    ops.emplace_back(m::discard_unclaimed_command{.mac = mac_of(1)});
    ops.emplace_back(m::set_goal_command{.host_id = 3,
                                         .goal = m::host_goal::retired,
                                         .expected_version = 4,
                                         .force = true,
                                         .drain_window_ms = 3'600'000});
    ops.emplace_back(m::open_window_command{.host_id = 3, .duration_ms = 60'000});
    ops.emplace_back(m::begin_step_command{.host_id = 3,
                                           .state = booting,
                                           .state_entered = 4,
                                           .kind = m::step_kind::netboot,
                                           .deadline_ms = 99});
    ops.emplace_back(m::step_power_command{
        .host_id = 3, .seq = 2, .phase = m::power_phase::failed, .detail = "BMC timeout"});
    ops.emplace_back(m::report_step_command{.host_id = 3, .seq = 2, .ok = false, .detail = "x"});
    ops.emplace_back(
        m::register_rack_command{.id = "r1", .spine = "spine-a", .power_domain = "pdu-1"});
    m::update_rack_command rk{.id = "r1", .expected_version = 3};
    rk.spine = "spine-b";
    ops.emplace_back(rk);
    ops.emplace_back(m::update_rack_command{.id = "r1"});
    ops.emplace_back(m::report_topology_command{
        .host_id = 3,
        .topology = {.nodes = {{.id = 0, .cpus = "0-7", .memory_mib = 4096},
                               {.id = 1, .cpus = "8-15", .memory_mib = 4096}},
                     .cores = {"0,8"},
                     .drive_nodes = {{"S1", 0}},
                     .iommu_strict = true}});
    ops.emplace_back(m::report_checks_command{
        .host_id = 3,
        .seq = 2,
        .report = {.memory_bytes = 1U << 30U,
                   .cpus = 8,
                   .drives = {{.serial = "S1", .healthy = true, .iommu_group = 4, .alone = true}},
                   .links = {{.name = "eth0", .mbps = 25'000, .storage = true}},
                   .iommu = true,
                   .secure_boot = false,
                   .topology = std::nullopt}});
    ops.emplace_back(
        m::report_wipe_command{.host_id = 3,
                               .seq = 2,
                               .token = hash_of(9),
                               .report = {.drives = {{.serial = "S1",
                                                      .key_destroyed = true,
                                                      .method = m::sanitize_method::block_erase,
                                                      .sanitized = false,
                                                      .detail = "sanitize log: failed"}},
                                          .tpm_cleared = true}});
    ops.emplace_back(m::begin_enrollment_command{.host_id = 3,
                                                 .session = {.ek_public = hash_of(2),
                                                             .ak_public = hash_of(3),
                                                             .credential_digest = hash_of(4),
                                                             .nonce = hash_of(5),
                                                             .pcrs = {0, 2, 7, 11, 15},
                                                             .expires_ms = 600'000,
                                                             .renewal = false}});
    ops.emplace_back(m::begin_service_enrollment_command{.host_id = 3,
                                                         .service = m::service_kind::s3_storage,
                                                         .session = {.ek_public = {},
                                                                     .ak_public = hash_of(3),
                                                                     .credential_digest = {},
                                                                     .nonce = hash_of(5),
                                                                     .pcrs = {0, 2, 7, 11, 13, 15},
                                                                     .expires_ms = 600'000,
                                                                     .renewal = true}});
    ops.emplace_back(m::set_service_certificate_command{.host_id = 3,
                                                        .service = m::service_kind::s3_storage,
                                                        .certificate_serial = "a1",
                                                        .ak_public = hash_of(3),
                                                        .certificate_issuer = hash_of(6)});
    ops.emplace_back(m::confirm_window_command{.host_id = 3, .fingerprint = std::string(64, 'a')});
    ops.emplace_back(
        m::report_helm_command{.host_id = 3,
                               .report = {.profile = "kvm",
                                          .custody = m::key_custody::tpm,
                                          .service_vms = 1,
                                          .split = 1,
                                          .vms = {{.service = m::service_kind::khold,
                                                   .state = m::helm_vm_state::sanitizing,
                                                   .restarts = 65535}},
                                          .changed_ms = 9}});
    ops.emplace_back(m::set_power_on_command{.host_id = 3,
                                             .expected_version = 2,
                                             .tier = std::uint8_t{0},
                                             .power_domain = "pdu-2",
                                             .inrush_w = 900});
    ops.emplace_back(m::set_power_on_command{.host_id = 3});
    ops.emplace_back(m::put_power_domain_command{
        .id = "pdu-2", .expected_version = 1, .budget_w = 4000, .hosts_per_slot = 2});
    ops.emplace_back(m::report_power_policy_command{
        .host_id = 3,
        .policy = {.restore = m::power_restore::always_on, .delay_s = 67},
        .state = m::power_policy_state{.restore = m::power_restore::always_on, .delay_s = {}},
        .error = {}});
    ops.emplace_back(m::report_power_policy_command{
        .host_id = 3,
        .policy = {.restore = m::power_restore::last_state, .delay_s = 0},
        .state = std::nullopt,
        .error = "ipmitool exited 1"});
    ops.emplace_back(m::begin_recovery_command{.entry = raft::recovery_entry::mass_silence_at_start,
                                               .max_duration_ms = 600'000});
    ops.emplace_back(
        m::end_recovery_command{.exit = raft::recovery_exit::timed_out, .still_silent = {3, 9}});
    BOOST_TEST(ops.size() == std::variant_size_v<m::registry_operation> + 15);

    std::mt19937_64 rng(42);
    sm_type a;
    sm_type b;
    std::uint64_t index = 0;
    std::size_t invalid = 0;
    for (const auto& op : ops) {
        const m::registry_command c{.now_ms = 5, .client_token = "tok", .actor = "me", .op = op};
        const auto bytes = m::encode_command(c);
        BOOST_TEST((m::decode_command(bytes) == c));
        // Every truncation, and seeded mutations, decode to `invalid` or
        // apply; nothing throws, and two replicas agree.
        // The exceptions: a register or update cut just before the fields
        // task 2b (rack), task 18 (layout) or task 9b-2 (storage link
        // override) appended is an entry from before them, and valid, and
        // so is a transition cut before task 12's or task 8b's fields.
        std::set<std::size_t> older;
        auto layout_bytes = [](const m::service_layout& l) {
            m::registry_codec::writer w;
            put(w, l);
            return w.view().size();
        };
        if (const auto* g = std::get_if<m::register_host_command>(&op)) {
            const auto before_custody = bytes.size() - (g->custody != m::key_custody::none ? 1 : 0);
            const auto before_layout = before_custody - layout_bytes(g->layout);
            older = {before_layout, before_layout - 4 - g->rack.size()};
            if (g->custody != m::key_custody::none) {
                older.insert(before_custody);
            }
        } else if (const auto* u = std::get_if<m::update_host_command>(&op)) {
            const bool hosted = u->custody || u->allow_hosted_software;
            const auto before_custody =
                bytes.size() -
                (hosted ? 2 + (u->custody ? 1 : 0) + (u->allow_hosted_software ? 1 : 0) : 0);
            const auto before_link = before_custody - 1 - (u->storage_link_mbps ? 4 : 0);
            const auto before_layout = before_link - 1 - (u->layout ? layout_bytes(*u->layout) : 0);
            older = {before_link, before_layout,
                     before_layout - 1 - (u->rack ? 4 + u->rack->size() : 0)};
            if (hosted) {
                older.insert(before_custody);
            }
        } else if (std::holds_alternative<m::set_goal_command>(op)) {
            older = {bytes.size() - 9};  // before task 11's force and window
        } else if (const auto* t = std::get_if<m::transition_command>(&op)) {
            // Before task 12's wipe token flag, before task 8b's
            // attestation key, before task 14a-2's issuer and before task
            // 16's attested PCR 15.
            const bool pcr = !t->provisioning_pcr.empty();
            const bool issuer_written = !t->certificate_issuer.empty() || pcr;
            const bool ak_written = !t->ak_public.empty() || issuer_written;
            const auto before_pcr = bytes.size() - (pcr ? 4 + t->provisioning_pcr.size() : 0);
            const auto before_issuer =
                before_pcr - (issuer_written ? 4 + t->certificate_issuer.size() : 0);
            const auto before_ak = before_issuer - (ak_written ? 4 + t->ak_public.size() : 0);
            older = {before_ak - 1 - (t->wipe_token.empty() ? 0 : 4 + t->wipe_token.size())};
            if (ak_written) {
                older.insert(before_ak);
            }
            if (issuer_written) {
                older.insert(before_issuer);
            }
            if (pcr) {
                older.insert(before_pcr);
            }
        } else if (const auto* pi = std::get_if<m::put_image_command>(&op)) {
            // Before antikythera storage-vm task 6d's storage VM
            // descriptor, task 16c-3's descriptor and profile, and task
            // 7c's PCR 13.
            const bool storage_vm = !pi->storage_vm_descriptor.empty();
            const bool hull = !pi->descriptor.empty() || !pi->profile_sha256.empty() || storage_vm;
            const auto before_storage_vm =
                bytes.size() - (storage_vm ? 4 + pi->storage_vm_descriptor.size() : 0);
            if (storage_vm) {
                older.insert(before_storage_vm);
            }
            const auto before_descriptor =
                before_storage_vm -
                (hull ? 8 + pi->descriptor.size() + pi->profile_sha256.size() : 0);
            if (hull) {
                older.insert(before_descriptor);
            }
            if (!pi->pcr13.empty() || hull) {
                older.insert(before_descriptor - 4 - pi->pcr13.size());
            }
        } else if (std::holds_alternative<m::open_window_command>(op)) {
            older = {bytes.size() - 1};  // before task 21b's confirmation flag
        } else if (const auto* sc = std::get_if<m::set_certificate_command>(&op)) {
            // Before task 14a-2's issuer, before task 16's PCR 15, and
            // before az-cold-start task 10's re-enrollment fields.
            const bool again = !sc->ak_public.empty() || sc->by_window;
            const bool pcr = !sc->provisioning_pcr.empty() || again;
            const auto before_again = bytes.size() - (again ? 4 + sc->ak_public.size() + 1 : 0);
            const auto before_pcr = before_again - (pcr ? 4 + sc->provisioning_pcr.size() : 0);
            if (again) {
                older.insert(before_again);
            }
            if (pcr) {
                older.insert(before_pcr);
            }
            if (!sc->certificate_issuer.empty() || pcr) {
                older.insert(before_pcr - 4 - sc->certificate_issuer.size());
            }
        }
        for (std::size_t cut = 0; cut < bytes.size(); ++cut) {
            std::vector<std::byte> t(bytes.begin(), bytes.begin() + static_cast<long>(cut));
            const auto r = m::decode_result(a.apply(t, ++index));
            BOOST_TEST(((r.status == m::registry_status::invalid) == !older.contains(cut)));
            b.apply(t, index);
            ++invalid;
        }
        for (int i = 0; i < 300; ++i) {
            auto mutated = bytes;
            const auto flips = 1 + rng() % 4;
            for (std::size_t f = 0; f < flips; ++f) {
                mutated[rng() % mutated.size()] = static_cast<std::byte>(rng() & 0xFFU);
            }
            std::vector<std::byte> ra;
            BOOST_CHECK_NO_THROW(ra = a.apply(mutated, ++index));
            BOOST_TEST((ra == b.apply(mutated, index)));
        }
    }
    BOOST_TEST(invalid > 100U);
    BOOST_TEST((a.get_state() == b.get_state()));
    sm_type c;
    c.restore_from_snapshot(a.get_state(), index);
    BOOST_TEST((c.get_state() == a.get_state()));
    BOOST_CHECK_THROW(c.restore_from_snapshot({std::byte{9}}, 1), m::registry_codec_error);
}

// ---- the property test ------------------------------------------------------

namespace {

/// Random operations a leader might propose, chosen against the leader's
/// view so most are plausible and some are stale or wrong.
class operation_generator {
public:
    explicit operation_generator(std::uint64_t seed) : _rng(seed) {}

    auto next(const sm_type& view) -> m::registry_operation {
        const auto roll = pick(100);
        std::vector<std::uint64_t> live;
        for (const auto& [id, h] : view.hosts()) {
            if (h.state != retired) {
                live.push_back(id);
            }
        }
        if (roll < 12 || live.empty()) {
            m::register_host_command c;
            const auto machine = 1 + pick(machines);
            const auto role = static_cast<m::host_role>(1 + pick(3));
            c.role = role;
            c.kind = role == m::host_role::vm_host || pick(4) == 0 ? m::host_kind::antikythera
                                                                   : m::host_kind::linux_host;
            c.cls = role == m::host_role::vm_host && pick(2) == 0 ? m::host_class::diskless
                                                                  : m::host_class::storage;
            c.identity = identity_of(machine);
            c.power = {.driver = c.kind == m::host_kind::antikythera && pick(2) == 0
                                     ? m::power_driver::helm
                                     : m::power_driver::simulated};
            if (pick(2) == 0) {
                c.rack = rack_name();  // may not exist yet: refused then
            }
            if (pick(3) == 0) {
                c.layout = random_layout();  // refused unless a storage vm_host
            }
            return c;
        }
        // Racks (task 2b): registered again, re-spined, and named by hosts.
        if (roll >= 93 && roll < 97) {
            if (pick(2) == 0) {
                return m::register_rack_command{.id = rack_name(),
                                                .spine = "spine-" + std::to_string(pick(2)),
                                                .power_domain = pick(2) == 0 ? "" : "pdu-1"};
            }
            m::update_rack_command u{.id = rack_name()};
            u.spine = "spine-" + std::to_string(pick(3));
            if (const auto* rk = view.rack(u.id); rk != nullptr && pick(2) == 0) {
                u.expected_version = rk->version;
            }
            return u;
        }
        const auto id = live[pick(live.size())];
        const auto& h = *view.host(id);
        if (roll < 80) {
            return transition(h);
        }
        if (roll < 93 && h.cls == m::host_class::storage && h.role == m::host_role::vm_host &&
            (h.state == in_service || h.state == cordoned) && pick(3) == 0) {
            // A layout change after enrollment (task 19), staged for the
            // next boot.
            m::update_host_command u{.host_id = id};
            u.layout = random_layout();
            return u;
        }
        if (roll < 93 && (h.state == draining || h.state == drained) && pick(3) == 0) {
            // A role change (task 13): staged with the goal, it takes the
            // host through wiping and boots it from there.
            const auto role =
                h.role == m::host_role::khold ? m::host_role::s3_storage : m::host_role::khold;
            return m::set_goal_command{
                .host_id = id,
                .goal = m::host_goal::reprovision,
                .role = m::role_change{
                    .role = role, .kind = m::host_kind::linux_host, .image_id = 0, .layout = {}}};
        }
        if (roll < 84) {
            m::update_host_command u{.host_id = id};
            if (pick(2) == 0) {
                u.power = m::power_settings{.driver = m::power_driver::ipmi,
                                            .address = "10.0.0." + std::to_string(pick(9)),
                                            .credentials = hash_of(pick(5))};
            } else {
                u.boot_node = pick(3) == 0 ? "" : "bn-" + std::to_string(pick(2));
            }
            if (pick(5) == 0) {
                u.identity = identity_of(1 + pick(machines));
            }
            if (pick(3) == 0) {
                u.rack = pick(4) == 0 ? "" : rack_name();
            }
            if (pick(4) == 0) {
                u.layout = random_layout();
            }
            return u;
        }
        if (roll < 87) {
            return m::set_certificate_command{.host_id = id,
                                              .certificate_serial = std::to_string(pick(1000))};
        }
        if (roll < 90) {
            return m::put_boot_node_command{.id = "bn-" + std::to_string(pick(2)),
                                            .certificate_fingerprint = hash_of(pick(2))};
        }
        if (roll < 93) {
            return m::report_unclaimed_command{.mac = mac_of(1 + pick(machines * 2))};
        }
        if (pick(2) == 0) {
            // The checks' topology (task 19): two sockets or one.
            m::host_topology t{.nodes = {{.id = 0, .cpus = "0-15", .memory_mib = 65536}},
                               .cores = {},
                               .drive_nodes = {{"S1", 0}, {"S2", 0}, {"S3", 0}, {"S4", 0}},
                               .iommu_strict = pick(4) != 0};
            if (pick(2) == 0) {
                t.nodes.push_back({.id = 1, .cpus = "16-31", .memory_mib = 65536});
            }
            return m::report_topology_command{.host_id = id, .topology = std::move(t)};
        }
        return m::boot_node_seen_command{.id = "bn-" + std::to_string(pick(3))};
    }

    auto pick(std::size_t n) -> std::size_t { return static_cast<std::size_t>(_rng() % n); }

private:
    static constexpr std::size_t machines = 24;

    auto rack_name() -> std::string { return "r" + std::to_string(pick(4)); }

    /// None, the sample, the sample's khold VM alone, or one that breaks a
    /// rule (two khold VMs).
    auto random_layout() -> m::service_layout {
        auto l = sample_layout();
        switch (pick(4)) {
            case 0:
                return {};
            case 1:
                l.vms.pop_back();
                return l;
            case 2:
                l.vms[1].service = m::service_kind::khold;
                return l;
            default:
                l.mixed = pick(3) == 0;  // judged against a reported topology
                return l;
        }
    }

    auto transition(const m::host_record& h) -> m::transition_command {
        std::vector<m::host_state> targets;
        for (auto to : m::all_host_states()) {
            if (to != failed && m::allowed_transition(h.state, to, h.failed_from)) {
                targets.push_back(to);
            }
        }
        m::host_state to = failed;
        const auto r = pick(100);
        // Lost and retired end a host's walk; keep them rarer than the
        // moves that go on, so the late states are reached often.
        if (targets.size() > 1 && pick(4) != 0) {
            std::erase(targets, lost);
        }
        if (r < 5 || targets.empty()) {
            to = static_cast<m::host_state>(1 + pick(m::last_host_state));  // anything
        } else if (r < 13 && h.state != failed) {
            to = failed;
        } else if (h.state == wiping && h.pending_role && pick(2) == 0) {
            to = booting;  // the role change's boot
        } else if (h.state == drained && pick(8) == 0) {
            to = lost;  // rare on a walk, so taken on purpose
        } else if (h.state == drained && pick(2) == 0) {
            // Toward retirement as often as back to booting, so the wipe
            // path is walked as much as reprovisioning.
            to = wiping;
        } else {
            to = targets[pick(targets.size())];
        }
        m::transition_command c{.host_id = h.host_id, .from = h.state, .to = to};
        // Mostly what a workflow step sends: the version it read, so a
        // re-proposal after a leader change cannot apply twice even if the
        // host came back to the same state in between.
        if (pick(5) != 0) {
            c.expected_version = h.version;
        }
        if (to == failed) {
            c.reason = "injected driver failure";
        }
        if (h.state == enrolling && to == checking) {
            c.certificate_serial = std::to_string(1000 + pick(1000));
            c.pinned_pcrs = {{0, hash_of(h.host_id)}, {7, hash_of(h.host_id + 7)}};
        }
        if (to == wiping) {
            c.wipe_token = hash_of(h.host_id + 50);
        }
        if (pick(10) == 0) {
            c.from = static_cast<m::host_state>(1 + pick(m::last_host_state));  // stale
        }
        return c;
    }

    std::mt19937_64 _rng;
};

/// A client request and every log position it was committed at.
struct request {
    m::registry_command command;
    std::vector<std::size_t> committed;
};

/// Replays a host's history through the table, as an independent check
/// that the registry never took a move the table forbids.
auto replay_fault(const m::host_record& h) -> std::optional<std::string> {
    if (h.events.empty() || h.events.front().kind != m::event_kind::registered) {
        return "history does not start with registration";
    }
    m::host_state state = registered;
    m::host_state failed_from = failed;
    std::int64_t last = 0;
    for (std::size_t i = 0; i < h.events.size(); ++i) {
        const auto& e = h.events[i];
        if (e.seq != i + 1) {
            return "event sequence has a gap";
        }
        if (e.time_ms < last) {
            return "event time went backwards";
        }
        last = e.time_ms;
        if (e.from != state) {
            return "event " + std::to_string(e.seq) + " starts from the wrong state";
        }
        if (e.kind == m::event_kind::transition) {
            if (!m::allowed_transition(state, e.to, failed_from)) {
                return "event " + std::to_string(e.seq) + " is not in the table";
            }
            failed_from = e.to == failed ? state : failed;
            state = e.to;
        } else if (e.to != state || (i > 0 && e.kind == m::event_kind::registered)) {
            return "event " + std::to_string(e.seq) + " changes state outside a transition";
        }
    }
    if (state != h.state || (h.state == failed && failed_from != h.failed_from)) {
        return "history does not end in the host's state";
    }
    if (h.version != h.events.size()) {
        return "version is not the number of changes";
    }
    return std::nullopt;
}

auto identity_fault(const sm_type& sm) -> std::optional<std::string> {
    std::map<std::string, std::uint64_t> macs;
    std::map<m::bytes, std::uint64_t> eks;
    std::map<std::string, std::uint64_t> serials;
    for (const auto& [id, h] : sm.hosts()) {
        if (h.state == retired) {
            if (sm.host_by_mac(h.identity.macs.front()) == id) {
                return "a tombstone is still indexed";
            }
            continue;
        }
        for (const auto& mac : h.identity.macs) {
            if (!macs.emplace(mac, id).second) {
                return "two live hosts share " + mac;
            }
            if (sm.host_by_mac(mac) != id) {
                return "the MAC index is wrong";
            }
        }
        if (!eks.emplace(h.identity.ek_hash, id).second) {
            return "two live hosts share an EK";
        }
        if (!serials.emplace(h.identity.serial, id).second) {
            return "two live hosts share a serial";
        }
    }
    return std::nullopt;
}

}  // namespace

BOOST_AUTO_TEST_CASE(random_operations_with_leader_changes) {
    std::set<std::pair<m::host_state, m::host_state>> taken;
    std::size_t leader_changes = 0;
    std::size_t retried_twice_committed = 0;
    std::size_t restores = 0;
    std::size_t retired_hosts = 0;
    std::size_t laid_out_total = 0;
    std::size_t staged_total = 0;
    for (std::uint64_t seed = 1; seed <= 16; ++seed) {
        BOOST_TEST_CONTEXT("seed " << seed) {
            operation_generator gen(seed);
            std::vector<std::vector<std::byte>> log;
            std::vector<request> requests;
            std::vector<std::size_t> in_flight;  // request ids the leader holds
            // The view applies each entry as it commits; it is what the
            // leader proposes against and what answers the clients.
            sm_type view;
            std::vector<m::registry_result> results;
            // Followers apply at their own pace and restart from snapshots.
            std::vector<std::unique_ptr<sm_type>> followers;
            std::vector<std::size_t> applied(3, 0);
            for (int i = 0; i < 3; ++i) {
                followers.push_back(std::make_unique<sm_type>());
            }
            std::int64_t now = 1'000'000;
            std::int64_t skew = 0;
            std::map<std::uint64_t, std::vector<m::host_event>> seen_history;

            auto commit = [&](std::size_t req) {
                requests[req].committed.push_back(log.size());
                log.push_back(m::encode_command(requests[req].command));
                results.push_back(m::decode_result(view.apply(log.back(), log.size())));
                const auto& r = results.back();
                if (const auto* t = std::get_if<m::transition_command>(&requests[req].command.op);
                    t != nullptr && r.ok()) {
                    taken.emplace(t->from, t->to);
                }
            };

            for (int step = 0; step < 1500; ++step) {
                const auto what = gen.pick(100);
                if (what < 45) {
                    now += static_cast<std::int64_t>(1 + gen.pick(120'000));
                    m::registry_command c{
                        .now_ms = now + skew,
                        .client_token =
                            gen.pick(10) < 7 ? "tok-" + std::to_string(requests.size()) : "",
                        .actor = gen.pick(2) == 0 ? "workflow" : "operator",
                        .op = gen.next(view)};
                    requests.push_back({.command = std::move(c), .committed = {}});
                    in_flight.push_back(requests.size() - 1);
                } else if (what < 80) {
                    if (!in_flight.empty()) {
                        commit(in_flight.front());
                        in_flight.erase(in_flight.begin());
                    }
                } else if (what < 85) {
                    // Leader change: each held entry either made it into
                    // the log or was lost; its client never heard back and
                    // retries through the new leader, whose clock may be
                    // behind.
                    ++leader_changes;
                    skew = -static_cast<std::int64_t>(gen.pick(5000));
                    auto held = std::move(in_flight);
                    in_flight.clear();
                    for (auto req : held) {
                        if (gen.pick(2) == 0) {
                            commit(req);
                        }
                    }
                    for (auto req : held) {
                        now += 1;
                        requests[req].command.now_ms = now + skew;
                        in_flight.push_back(req);
                    }
                } else if (what < 97) {
                    const auto f = gen.pick(followers.size());
                    const auto upto = std::min(log.size(), applied[f] + 1 + gen.pick(20));
                    for (; applied[f] < upto; ++applied[f]) {
                        followers[f]->apply(log[applied[f]], applied[f] + 1);
                    }
                } else {
                    // A follower restarts from another's snapshot.
                    ++restores;
                    const auto from = gen.pick(followers.size());
                    const auto to = gen.pick(followers.size());
                    auto fresh = std::make_unique<sm_type>();
                    fresh->restore_from_snapshot(followers[from]->get_state(), applied[from]);
                    applied[to] = applied[from];
                    followers[to] = std::move(fresh);
                }

                // History only ever grows.
                if (step % 50 == 0) {
                    for (const auto& [id, h] : view.hosts()) {
                        auto& old = seen_history[id];
                        BOOST_TEST_REQUIRE(old.size() <= h.events.size());
                        BOOST_TEST_REQUIRE(std::equal(old.begin(), old.end(), h.events.begin()),
                                           "host " << id << " history was rewritten");
                        old = h.events;
                        // A staged layout seen at any point, not only at
                        // the end, which a walk rarely leaves one in.
                        staged_total += h.pending_layout ? 1 : 0;
                    }
                }
            }

            // Drain: commit what is held, catch every follower up.
            for (auto req : in_flight) {
                commit(req);
            }
            for (std::size_t f = 0; f < followers.size(); ++f) {
                for (; applied[f] < log.size(); ++applied[f]) {
                    followers[f]->apply(log[applied[f]], applied[f] + 1);
                }
                BOOST_TEST((followers[f]->get_state() == view.get_state()));
            }

            // A request committed more than once answered the same each
            // time when it had a token; without one, a transition that
            // named the version it read applied at most once.
            for (const auto& req : requests) {
                if (req.committed.size() < 2) {
                    continue;
                }
                ++retried_twice_committed;
                const auto& first = results[req.committed.front()];
                for (auto pos : req.committed) {
                    if (!req.command.client_token.empty()) {
                        BOOST_TEST((results[pos] == first));
                    } else if (const auto* t = std::get_if<m::transition_command>(&req.command.op);
                               t != nullptr && t->expected_version != 0 &&
                               pos != req.committed.front()) {
                        BOOST_TEST(!(first.ok() && results[pos].ok()),
                                   "a transition applied twice");
                    }
                }
            }

            // Ids: every id below the allocator was used exactly once.
            BOOST_TEST(view.hosts().size() == view.next_host_id() - 1);
            std::uint64_t expect = 1;
            for (const auto& [id, h] : view.hosts()) {
                BOOST_TEST(id == expect++);
                BOOST_TEST(h.host_id == id);
                const auto fault = replay_fault(h);
                BOOST_TEST(!fault.has_value(), "host " << id << ": " << fault.value_or(""));
                retired_hosts += h.state == retired ? 1 : 0;
            }
            const auto ident = identity_fault(view);
            BOOST_TEST(!ident.has_value(), ident.value_or(""));
            // A host only ever names a rack that exists, and some do.
            std::size_t racked = 0;
            for (const auto& [id, h] : view.hosts()) {
                BOOST_TEST((h.rack.empty() || view.rack(h.rack) != nullptr));
                racked += h.rack.empty() ? 0 : 1;
            }
            BOOST_TEST(racked > 0U);
            // The layout a host boots next only ever stands on a storage
            // vm_host, by its rules; a staged one (task 19) is never seen
            // while the host boots, since that boot applied it.
            std::size_t laid_out = 0;
            for (const auto& [id, h] : view.hosts()) {
                const auto& next = h.next_layout();
                if (!next.empty()) {
                    ++laid_out;
                    BOOST_TEST(
                        (h.cls == m::host_class::storage && h.role == m::host_role::vm_host));
                    BOOST_TEST(!m::layout_fault(next).has_value());
                }
                if (h.pending_layout) {
                    ++staged_total;
                    const auto s = h.state == failed ? h.failed_from : h.state;
                    BOOST_TEST((s == in_service || s == cordoned || s == draining || s == drained ||
                                s == lost),
                               "staged layout on a " << m::to_string(h.state) << " host");
                }
            }
            laid_out_total += laid_out;
            BOOST_TEST(!view.racks().empty());
        }
    }

    // Every allowed transition was taken somewhere.
    std::size_t missing = 0;
    for (auto from : m::all_host_states()) {
        for (auto to : m::all_host_states()) {
            bool allowed = false;
            for (auto ff : m::all_host_states()) {
                // A host fails from any state but these two.
                if (ff != failed && ff != retired) {
                    allowed = allowed || m::allowed_transition(from, to, ff);
                }
            }
            if (allowed && !taken.contains({from, to})) {
                ++missing;
                BOOST_TEST_MESSAGE("never taken: " << m::to_string(from) << " -> "
                                                   << m::to_string(to));
            }
        }
    }
    BOOST_TEST_MESSAGE("transitions " << taken.size() << ", leader changes " << leader_changes
                                      << ", committed twice " << retried_twice_committed
                                      << ", restores " << restores << ", retired "
                                      << retired_hosts);
    BOOST_TEST(missing == 0U);
    BOOST_TEST(leader_changes > 100U);
    BOOST_TEST(retried_twice_committed > 50U);
    BOOST_TEST(restores > 50U);
    BOOST_TEST(retired_hosts > 5U);
    BOOST_TEST(laid_out_total > 0U);
    BOOST_TEST(staged_total > 0U);
}

// az-cold-start task 2 (Requirements 5.1, 5.2 and 5.5): every host has a
// tier, a power domain (its own, else its rack's) and a slot in that
// domain and tier, at most 4 hosts to a slot by default, within the
// domain's budget. The slots are the state's alone: a replica restored
// from a snapshot holds the same ones, and a host leaving moves the hosts
// after it up.
BOOST_AUTO_TEST_CASE(power_on_tiers_domains_and_slots) {
    harness h;
    BOOST_TEST_REQUIRE(
        h.run(m::register_rack_command{.id = "r1", .spine = "s", .power_domain = "pdu-1"}).ok());
    std::vector<std::uint64_t> ids;
    for (std::uint64_t i = 1; i <= 6; ++i) {
        ids.push_back(h.register_machine(i).id);
    }
    const auto vm = h.register_machine(7, m::host_role::vm_host).id;
    for (const auto id : ids) {
        m::update_host_command u{.host_id = id};
        u.rack = "r1";
        BOOST_TEST_REQUIRE(h.run(u).ok());
    }
    // Storage hosts take tier 1, a vm_host tier 3; six in one domain and
    // tier fill slot 0 with four and slot 1 with two.
    for (std::size_t i = 0; i < ids.size(); ++i) {
        const auto* host = h.sm.host(ids[i]);
        BOOST_TEST(host->power_on.tier == 1U);
        BOOST_TEST(h.sm.effective_power_domain(*host) == "pdu-1");
        BOOST_TEST((h.sm.power_on_slot(ids[i]) == std::optional<std::uint32_t>(i < 4 ? 0 : 1)));
    }
    BOOST_TEST(h.sm.host(vm)->power_on.tier == 3U);
    BOOST_TEST(h.sm.effective_power_domain(*h.sm.host(vm)).empty());
    BOOST_TEST((h.sm.power_on_slot(vm) == std::optional<std::uint32_t>(0)));
    // The policy: tier delay + slot × 5 s + 0-2 s jitter.
    const auto p5 = h.sm.power_on_policy_for(*h.sm.host(ids[4]));
    BOOST_TEST((p5.restore == m::power_restore::always_on));
    BOOST_TEST(p5.delay_s == 60 + 5 + m::power_on_jitter_s(ids[4]));
    BOOST_TEST(h.sm.power_on_policy_for(*h.sm.host(vm)).delay_s == 300 + m::power_on_jitter_s(vm));
    std::set<std::uint32_t> jitters;
    for (std::uint64_t id = 1; id < 64; ++id) {
        jitters.insert(m::power_on_jitter_s(id));
    }
    BOOST_TEST((jitters == std::set<std::uint32_t>{0, 1, 2}));

    // A budget of 2000 W with 900 W hosts: two to a slot.
    BOOST_TEST_REQUIRE(h.run(m::put_power_domain_command{.id = "pdu-1", .budget_w = 2000}).ok());
    for (const auto id : ids) {
        BOOST_TEST_REQUIRE(h.run(m::set_power_on_command{.host_id = id, .inrush_w = 900}).ok());
    }
    for (std::size_t i = 0; i < ids.size(); ++i) {
        BOOST_TEST((h.sm.power_on_slot(ids[i]) == std::optional<std::uint32_t>(i / 2)));
    }
    // A host drawing more than the budget alone is refused; so is a
    // budget below a host's own draw.
    auto r = h.run(m::set_power_on_command{.host_id = ids[0], .inrush_w = 2500});
    BOOST_TEST((r.status == m::registry_status::invalid_parameter));
    BOOST_TEST(r.detail.find("budget of 2000 W") != std::string::npos, r.detail);
    r = h.run(m::put_power_domain_command{.id = "pdu-1", .budget_w = 800});
    BOOST_TEST((r.status == m::registry_status::invalid_parameter));
    // Three hosts per slot under a 3000 W budget.
    BOOST_TEST_REQUIRE(
        h.run(m::put_power_domain_command{.id = "pdu-1", .budget_w = 3000, .hosts_per_slot = 3})
            .ok());
    for (std::size_t i = 0; i < ids.size(); ++i) {
        BOOST_TEST((h.sm.power_on_slot(ids[i]) == std::optional<std::uint32_t>(i / 3)));
    }
    // Moving one host to tier 0 takes it out of the tier-1 slots; a host
    // of its own domain counts there only.
    BOOST_TEST_REQUIRE(h.run(m::set_power_on_command{.host_id = ids[1], .tier = 0}).ok());
    BOOST_TEST((h.sm.power_on_slot(ids[1]) == std::optional<std::uint32_t>(0)));
    BOOST_TEST(h.sm.power_on_policy_for(*h.sm.host(ids[1])).delay_s ==
               m::power_on_jitter_s(ids[1]));
    BOOST_TEST((h.sm.power_on_slot(ids[3]) == std::optional<std::uint32_t>(0)));  // moved up
    BOOST_TEST_REQUIRE(
        h.run(m::set_power_on_command{.host_id = ids[2], .power_domain = "pdu-9"}).ok());
    BOOST_TEST(h.sm.effective_power_domain(*h.sm.host(ids[2])) == "pdu-9");
    BOOST_TEST((h.sm.power_on_slot(ids[2]) == std::optional<std::uint32_t>(0)));
    BOOST_TEST((h.sm.power_on_slot(ids[5]) == std::optional<std::uint32_t>(1)));
    BOOST_TEST((h.run(m::set_power_on_command{.host_id = ids[2], .tier = 4}).status ==
                m::registry_status::invalid_parameter));
    // The same setting again changes nothing.
    r = h.run(m::set_power_on_command{.host_id = ids[2], .power_domain = "pdu-9"});
    BOOST_TEST((r.ok() && r.existing));

    // A rack moved to a domain with a small budget brings hosts over it:
    // they get a slot each and are flagged, not refused.
    BOOST_TEST_REQUIRE(h.run(m::put_power_domain_command{.id = "pdu-2", .budget_w = 500}).ok());
    m::update_rack_command ur{.id = "r1"};
    ur.power_domain = "pdu-2";
    BOOST_TEST_REQUIRE(h.run(ur).ok());
    BOOST_TEST(h.sm.effective_power_domain(*h.sm.host(ids[0])) == "pdu-2");
    BOOST_TEST((h.sm.power_on_slot(ids[0]) == std::optional<std::uint32_t>(0)));
    BOOST_TEST((h.sm.power_on_slot(ids[3]) == std::optional<std::uint32_t>(1)));
    BOOST_TEST(h.sm.power_on_fault(*h.sm.host(ids[0])).has_value());

    // A retired host takes no slot and stays off; the next moves up.
    h.walk(ids[0], {discovered, booting, enrolling, checking, lost, retired});
    BOOST_TEST(!h.sm.power_on_slot(ids[0]).has_value());
    BOOST_TEST(
        (h.sm.power_on_policy_for(*h.sm.host(ids[0])).restore == m::power_restore::always_off));
    BOOST_TEST((h.sm.power_on_slot(ids[3]) == std::optional<std::uint32_t>(0)));

    // A replica restored from a snapshot holds the same slots.
    sm_type copy;
    copy.restore_from_snapshot(h.sm.get_state(), h.index);
    BOOST_TEST((copy.get_state() == h.sm.get_state()));
    for (const auto& [id, host] : h.sm.hosts()) {
        BOOST_TEST((copy.power_on_slot(id) == h.sm.power_on_slot(id)));
        BOOST_TEST((copy.power_on_policy_for(*copy.host(id)) == h.sm.power_on_policy_for(host)));
    }
    BOOST_TEST(copy.power_domain("pdu-1")->hosts_per_slot == 3U);
}

// Requirements 5.6-5.7: what a host's BMC holds after a push or re-check.
// A held policy and a fault are events; a re-check that found the same
// moves only the report's time, not the host's version.
BOOST_AUTO_TEST_CASE(power_policy_reports_and_the_settings_check) {
    harness h;
    const auto id = h.register_machine(1).id;
    const auto want = h.sm.power_on_policy_for(*h.sm.host(id));
    const auto held = m::power_policy_state{.restore = want.restore, .delay_s = want.delay_s};
    auto r = h.run(m::report_power_policy_command{.host_id = id, .policy = want, .state = held});
    BOOST_TEST_REQUIRE(r.ok(), r.detail);
    const auto v = h.sm.host(id)->version;
    BOOST_TEST(!h.sm.host(id)->power_policy->fault().has_value());
    BOOST_TEST(h.sm.host(id)->events.back().detail.find("policy held") != std::string::npos);
    r = h.run(m::report_power_policy_command{.host_id = id, .policy = want, .state = held});
    BOOST_TEST((r.ok() && r.existing));
    BOOST_TEST(h.sm.host(id)->version == v);
    BOOST_TEST(h.sm.host(id)->power_policy->at_ms == h.now);

    // Someone set the BMC by hand: the re-check reports it.
    r = h.run(m::report_power_policy_command{
        .host_id = id,
        .policy = want,
        .state = m::power_policy_state{.restore = m::power_restore::always_on, .delay_s = 0U}});
    BOOST_TEST_REQUIRE(r.ok());
    const auto f = h.sm.host(id)->power_policy->fault();
    BOOST_TEST_REQUIRE(f.has_value());
    BOOST_TEST(h.sm.host(id)->events.back().detail.find("not held") != std::string::npos);
    // A driver error, and a report with neither.
    BOOST_TEST_REQUIRE(
        h.run(m::report_power_policy_command{.host_id = id, .policy = want, .error = "BMC down"})
            .ok());
    BOOST_TEST(*h.sm.host(id)->power_policy->fault() == "BMC down");
    BOOST_TEST((h.run(m::report_power_policy_command{.host_id = id, .policy = want}).status ==
                m::registry_status::invalid_parameter));
    BOOST_TEST((h.run(m::report_power_policy_command{.host_id = 99, .policy = want}).status ==
                m::registry_status::not_found));
}

// az-cold-start task 12: recovery mode in the registry. Begin and end are
// idempotent; the end names the hosts still silent, gives each an event,
// lists the window hosts apart (task 10b), and it all survives a snapshot.
BOOST_AUTO_TEST_CASE(recovery_mode_is_held_in_the_registry) {
    harness h;
    const auto a = h.reach(in_service, 1);
    const auto b = h.reach(in_service, 2);
    BOOST_TEST(!h.sm.recovery().active);
    BOOST_TEST((h.run(m::begin_recovery_command{.max_duration_ms = 0}).status ==
                m::registry_status::invalid_parameter));
    BOOST_TEST(
        (h.run(m::begin_recovery_command{.max_duration_ms = m::max_recovery_ms + 1}).status ==
         m::registry_status::invalid_parameter));
    // Ending what is not active changes nothing.
    BOOST_TEST(h.run(m::end_recovery_command{}).existing);

    BOOST_TEST_REQUIRE(h.run(m::begin_recovery_command{}).ok());
    const auto began = h.now;
    auto rv = h.sm.recovery();
    BOOST_TEST(rv.active);
    BOOST_TEST((rv.entry == raft::recovery_entry::operator_drill));
    BOOST_TEST(rv.began_ms == began);
    BOOST_TEST(rv.ends_by_ms == began + m::default_recovery_ms);
    BOOST_TEST(h.run(m::begin_recovery_command{}).existing);
    BOOST_TEST(h.sm.recovery().began_ms == began);

    // A replica restored mid-recovery holds it too.
    sm_type copy;
    copy.restore_from_snapshot(h.sm.get_state(), h.index);
    BOOST_TEST((copy.recovery() == h.sm.recovery()));

    // The harness enrolls without a quote, so both are window hosts and
    // wait for the operator.
    BOOST_TEST((h.sm.host(b)->trust_level == m::trust::window));
    const auto events = h.sm.host(a)->events.size();
    BOOST_TEST_REQUIRE(h.run(m::end_recovery_command{.exit = raft::recovery_exit::timed_out,
                                                     .still_silent = {b, a, a, 999}})
                           .ok());
    rv = h.sm.recovery();
    BOOST_TEST(!rv.active);
    BOOST_TEST((rv.exit == raft::recovery_exit::timed_out));
    BOOST_TEST(rv.ended_ms == h.now);
    BOOST_TEST((rv.still_silent == std::vector<std::uint64_t>{a, b}));
    BOOST_TEST((rv.window_hosts == std::vector<std::uint64_t>{a, b}));
    BOOST_TEST(h.sm.host(a)->events.size() == events + 1);
    BOOST_TEST(h.sm.host(a)->events.back().detail.find("silent when recovery mode ended") !=
               std::string::npos);
    copy.restore_from_snapshot(h.sm.get_state(), h.index);
    BOOST_TEST((copy.recovery() == h.sm.recovery()));
    BOOST_TEST((copy.get_state() == h.sm.get_state()));
}
