// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

/// EC2's storage acceptance policy (antikythera cardless-host-option
/// Requirement 7, task 8): the server group refuses a new server whose
/// storage modes the policy refuses, cordons one already in service,
/// audits every change, and the profile's switches seed the policy within
/// what the build supports.

#define BOOST_TEST_MODULE ec2_storage_policy_test
#include <boost/test/unit_test.hpp>

#include <kythira/ec2/ec2_profile.hpp>
#include <kythira/ec2/ec2_server_group.hpp>

#include "proto/report.hpp"

#include <cstdint>
#include <optional>
#include <ostream>
#include <string>
#include <vector>

namespace kythira::ec2 {
// For Boost.Test's messages.
inline auto operator<<(std::ostream& o, server_group_status s) -> std::ostream& {
    return o << static_cast<int>(s);
}
}  // namespace kythira::ec2

namespace {

namespace ec2 = kythira::ec2;
namespace p = ak::proto;

constexpr std::uint64_t s7 = 7;
constexpr std::uint64_t boot1 = 11;

/// Whether the pinned antikythera-proto encodes the `direct_drive` block
/// interface; older pins refuse the bit, so those cases wait for the pin.
constexpr bool proto_has_direct_drive =
    (p::known_block_interfaces & ec2::k_direct_drive_interface_bit) != 0;

/// A replicated log over the server group: every check also rebuilds a
/// replica from a snapshot taken midway plus the tail, so the decisions
/// are the log's alone.
struct group_log {
    std::vector<std::vector<std::byte>> log;
    ec2::server_group_state_machine sm;
    std::vector<std::byte> snapshot;
    std::uint64_t snapshot_index = 0;

    auto run(const ec2::server_command& c) -> ec2::server_group_result {
        log.push_back(ec2::encode_command(c));
        return ec2::decode_server_result(sm.apply(log.back(), log.size()));
    }
    void take_snapshot() {
        snapshot = sm.get_state();
        snapshot_index = log.size();
    }
    /// A replica rebuilt from the snapshot and the tail matches.
    void check_replay() const {
        ec2::server_group_state_machine fresh;
        if (!snapshot.empty()) {
            fresh.restore_from_snapshot(snapshot, snapshot_index);
        }
        for (auto i = snapshot_index; i < log.size(); ++i) {
            (void)fresh.apply(log[i], i + 1);
        }
        BOOST_TEST((fresh.get_state() == sm.get_state()));
    }
    [[nodiscard]] auto server() const -> const ec2::server_record& {
        const auto* s = sm.server(s7);
        BOOST_REQUIRE(s != nullptr);
        return *s;
    }
};

auto identity(std::uint8_t modes) -> p::HardwareIdentity {
    p::HardwareIdentity h;
    h.ek_hash.fill(std::byte{0xAB});
    h.board_serial = p::identity_text("SN-7");
    h.memory_bytes = 1ULL << 36U;
    h.cpu_count = 32;
    h.profile = p::Profile::kvm;
    h.key_custody = p::KeyCustody::tpm;
    h.slots = {{.slot = 0, .kind = p::SlotKind::storage, .serial = p::identity_text("B0")}};
    h.drives = {{.slot = 0, .size_bytes = 1ULL << 40U, .serial = p::identity_text("D0")}};
    if ((modes & ec2::storage_mode_host_storage_vm) != 0) {
        h.storage_vms = 1;
    }
    if ((modes & ec2::storage_mode_direct_drives) != 0) {
        h.block_interfaces = ec2::k_direct_drive_interface_bit;
    }
    return h;
}

auto report(std::uint64_t seq, p::ReportBody body) -> std::vector<std::byte> {
    auto b = p::encode_report({.server_id = s7, .report_seq = seq, .body = std::move(body)});
    BOOST_REQUIRE(b.has_value());
    return *b;
}

auto inventory() -> p::ReportBody {
    p::Inventory inv;
    inv.boot_id = boot1;
    inv.cores_total = 64;
    inv.cores_free = 60;
    inv.pages_1g_total = 32;
    inv.pages_1g_free = 32;
    return inv;
}

auto submit(group_log& g, std::vector<std::vector<std::byte>> reports) -> ec2::server_group_result {
    return g.run(ec2::submit_reports_command{
        ._server_id = s7, ._boot_id = boot1, ._now_ms = 1000, ._reports = std::move(reports)});
}

auto policy(bool direct, bool host_vm, std::string origin = "spiffe://ops/alice",
            std::string reason = "test") -> ec2::set_storage_policy_command {
    return {._accept_direct_drives = direct,
            ._accept_host_storage_vm = host_vm,
            ._now_ms = 5000,
            ._origin = std::move(origin),
            ._reason = std::move(reason)};
}

auto link_up(group_log& g) -> ec2::server_group_status {
    return g.run(ec2::link_up_command{._server_id = s7, ._boot_id = boot1, ._now_ms = 1000})
        ._status;
}

auto reserve(group_log& g, const std::string& id) -> ec2::server_group_status {
    return g
        .run(ec2::reserve_command{
            ._server_id = s7, ._id = id, ._account = "123456789012", ._vm_id = 9, ._vcpus = 2})
        ._status;
}

/// A registered, connected server with an inventory, a policy set.
auto with_server(bool direct, bool host_vm) -> group_log {
    group_log g;
    g.run(ec2::register_server_command{._server_id = s7, ._domain = {1, 2, 3}});
    BOOST_TEST(g.run(policy(direct, host_vm))._status == ec2::server_group_status::ok);
    BOOST_TEST((link_up(g) == ec2::server_group_status::ok));
    BOOST_TEST((submit(g, {report(1, inventory())})._status == ec2::server_group_status::ok));
    return g;
}

auto modes_to_test() -> std::vector<std::uint8_t> {
    std::vector<std::uint8_t> out{0, ec2::storage_mode_host_storage_vm};
    if (proto_has_direct_drive) {
        out.push_back(ec2::storage_mode_direct_drives);
        out.push_back(ec2::storage_mode_direct_drives | ec2::storage_mode_host_storage_vm);
    }
    return out;
}

}  // namespace

BOOST_AUTO_TEST_CASE(a_host_shows_its_storage_modes_in_its_identity) {
    BOOST_TEST(ec2::storage_modes_of(identity(0)) == 0);
    BOOST_TEST(ec2::storage_modes_of(identity(ec2::storage_mode_host_storage_vm)) ==
               ec2::storage_mode_host_storage_vm);
    BOOST_TEST(ec2::storage_modes_of(identity(ec2::storage_mode_direct_drives)) ==
               ec2::storage_mode_direct_drives);
    auto nvme = identity(ec2::storage_mode_host_storage_vm);
    nvme.block_interfaces = p::block_interface_bit(p::GuestBlockInterface::nvme);
    BOOST_TEST(ec2::storage_modes_of(nvme) == ec2::storage_mode_host_storage_vm);
    BOOST_TEST(ec2::storage_mode_names(3) == "direct_drives, host_storage_vm");
    if (!proto_has_direct_drive) {
        BOOST_TEST_MESSAGE(
            "antikythera-proto pin has no direct_drive interface: those cases "
            "run once the pin moves");
    }
}

BOOST_AUTO_TEST_CASE(each_mode_meets_each_setting_on_a_new_server) {
    for (const auto modes : modes_to_test()) {
        for (int setting = 0; setting < 4; ++setting) {
            const bool direct = (setting & 1) != 0;
            const bool host_vm = (setting & 2) != 0;
            BOOST_TEST_CONTEXT("modes " << int{modes} << " direct " << direct << " host_vm "
                                        << host_vm) {
                auto g = with_server(direct, host_vm);
                g.take_snapshot();
                const auto r = submit(g, {report(2, identity(modes)), report(3, inventory())});
                const auto refused = static_cast<std::uint8_t>(
                    modes & ~ec2::storage_policy{._accept_direct_drives = direct,
                                                 ._accept_host_storage_vm = host_vm,
                                                 ._set = true}
                                 .accepted());
                const auto& s = g.server();
                if (refused == 0) {
                    BOOST_TEST((r._status == ec2::server_group_status::ok));
                    BOOST_TEST(ec2::admission_of(s) == "admitted");
                    BOOST_TEST(r._acked_seq == 3U);
                    BOOST_TEST((link_up(g) == ec2::server_group_status::ok));
                } else {
                    // Refused like an unknown server: the identity is kept
                    // so the status says why, nothing after it, and the
                    // link closes.
                    BOOST_TEST((r._status == ec2::server_group_status::refused));
                    BOOST_TEST(r._acked_seq == 2U);
                    BOOST_TEST(ec2::admission_of(s) ==
                               "refused: " + ec2::storage_mode_names(refused));
                    BOOST_TEST(!s._connected);
                    BOOST_TEST(ec2::capacity_of(s)._free_cores == 0U);
                    BOOST_TEST((link_up(g) == ec2::server_group_status::refused));
                    BOOST_TEST((reserve(g, "r-1") == ec2::server_group_status::insufficient));
                }
                g.check_replay();
            }
        }
    }
}

BOOST_AUTO_TEST_CASE(accepting_a_refused_mode_lets_the_server_in) {
    auto g = with_server(false, false);
    BOOST_TEST((submit(g, {report(2, identity(ec2::storage_mode_host_storage_vm))})._status ==
                ec2::server_group_status::refused));
    BOOST_TEST((link_up(g) == ec2::server_group_status::refused));
    g.take_snapshot();
    BOOST_TEST(g.run(policy(false, true))._status == ec2::server_group_status::ok);
    BOOST_TEST(ec2::admission_of(g.server()) == "admitted");
    BOOST_TEST((link_up(g) == ec2::server_group_status::ok));
    BOOST_TEST((submit(g, {report(3, inventory())})._status == ec2::server_group_status::ok));
    BOOST_TEST(ec2::capacity_of(g.server())._free_cores == 60U);
    g.check_replay();
}

BOOST_AUTO_TEST_CASE(a_server_in_service_is_cordoned_not_cut_off) {
    auto g = with_server(false, true);
    BOOST_TEST((submit(g, {report(2, identity(ec2::storage_mode_host_storage_vm))})._status ==
                ec2::server_group_status::ok));
    BOOST_TEST((reserve(g, "r-1") == ec2::server_group_status::ok));
    g.take_snapshot();

    // The operator stops accepting host storage VMs: no new placements,
    // but the link, reports and the instance already reserved stay.
    BOOST_TEST(g.run(policy(false, false, "spiffe://ops/bob", "audit finding 12"))._findings == 1U);
    const auto& s = g.server();
    BOOST_TEST(ec2::admission_of(s) == "cordoned: host_storage_vm");
    BOOST_TEST(s._reservations.contains("r-1"));
    BOOST_TEST(ec2::capacity_of(s)._free_cores == 0U);
    BOOST_TEST((reserve(g, "r-2") == ec2::server_group_status::insufficient));
    BOOST_TEST((link_up(g) == ec2::server_group_status::ok));
    BOOST_TEST((submit(g, {report(3, inventory())})._status == ec2::server_group_status::ok));
    BOOST_TEST((g.run(ec2::release_command{._server_id = s7, ._id = "r-1"})._status ==
                ec2::server_group_status::ok));

    // Accepting again lifts the cordon.
    BOOST_TEST(g.run(policy(false, true))._findings == 0U);
    BOOST_TEST(ec2::admission_of(g.server()) == "admitted");
    BOOST_TEST(ec2::capacity_of(g.server())._free_cores == 60U);
    g.check_replay();
}

BOOST_AUTO_TEST_CASE(a_new_image_showing_a_refused_mode_cordons_a_server_in_service) {
    auto g = with_server(false, false);
    BOOST_TEST((submit(g, {report(2, identity(0))})._status == ec2::server_group_status::ok));
    BOOST_TEST(ec2::admission_of(g.server()) == "admitted");
    // A reboot into an image with a storage VM.
    const auto r = g.run(ec2::submit_reports_command{
        ._server_id = s7,
        ._boot_id = boot1 + 1,
        ._now_ms = 2000,
        ._reports = {report(1, identity(ec2::storage_mode_host_storage_vm))}});
    BOOST_TEST((r._status == ec2::server_group_status::ok));
    BOOST_TEST(ec2::admission_of(g.server()) == "cordoned: host_storage_vm");
    g.check_replay();
}

BOOST_AUTO_TEST_CASE(a_reservation_counts_as_in_service) {
    auto g = with_server(false, false);
    BOOST_TEST((reserve(g, "r-1") == ec2::server_group_status::ok));
    BOOST_TEST((submit(g, {report(2, identity(ec2::storage_mode_host_storage_vm))})._status ==
                ec2::server_group_status::ok));
    BOOST_TEST(ec2::admission_of(g.server()) == "cordoned: host_storage_vm");
}

BOOST_AUTO_TEST_CASE(nothing_is_judged_until_a_policy_is_set) {
    // A log written before the policy existed replays as it did, and the
    // first policy cordons a server already in service.
    group_log g;
    g.run(ec2::register_server_command{._server_id = s7, ._domain = {1, 2, 3}});
    BOOST_TEST((link_up(g) == ec2::server_group_status::ok));
    BOOST_TEST(
        (submit(g, {report(1, inventory()), report(2, identity(ec2::storage_mode_host_storage_vm))})
             ._status == ec2::server_group_status::ok));
    BOOST_TEST(ec2::admission_of(g.server()) == "pending");
    BOOST_TEST(ec2::capacity_of(g.server())._free_cores == 60U);
    g.take_snapshot();
    BOOST_TEST(g.run(policy(false, false, "profile"))._findings == 1U);
    BOOST_TEST(ec2::admission_of(g.server()) == "cordoned: host_storage_vm");
    BOOST_TEST((link_up(g) == ec2::server_group_status::ok));
    g.check_replay();
}

BOOST_AUTO_TEST_CASE(every_change_is_audited_and_a_repeat_records_nothing) {
    group_log g;
    g.run(policy(false, false, "profile", "the EC2 profile's starting settings"));
    g.run(policy(false, false));  // already set: nothing
    g.run(policy(true, false, "spiffe://ops/alice", "rack 4 drives"));
    g.take_snapshot();
    g.run(policy(true, true, "spiffe://ops/bob", "bf2 pilot"));
    const auto& changes = g.sm.storage_policy_changes();
    BOOST_REQUIRE(changes.size() == 3U);
    BOOST_TEST(changes[0]._origin == "profile");
    BOOST_TEST(!changes[0]._from._set);
    BOOST_TEST(changes[0]._index == 1U);
    BOOST_TEST(changes[1]._index == 3U);
    BOOST_TEST(changes[1]._origin == "spiffe://ops/alice");
    BOOST_TEST(changes[1]._reason == "rack 4 drives");
    BOOST_TEST(!changes[1]._from._accept_direct_drives);
    BOOST_TEST(changes[1]._to._accept_direct_drives);
    BOOST_TEST(changes[2]._to._accept_host_storage_vm);
    BOOST_TEST(changes[2]._at_ms == 5000);
    BOOST_TEST(g.sm.storage_policy_now().accepted() == 3U);
    g.check_replay();

    for (int i = 0; i < 300; ++i) {
        g.run(policy((i % 2) == 0, false));
    }
    BOOST_TEST(g.sm.storage_policy_changes().size() == ec2::k_max_policy_changes);
}

BOOST_AUTO_TEST_CASE(the_policy_command_round_trips) {
    const auto c = policy(true, false, "spiffe://ops/alice", "why");
    const auto back = ec2::decode_server_command(ec2::encode_command(c));
    const auto* d = std::get_if<ec2::set_storage_policy_command>(&back);
    BOOST_REQUIRE(d != nullptr);
    BOOST_TEST(d->_accept_direct_drives);
    BOOST_TEST(!d->_accept_host_storage_vm);
    BOOST_TEST(d->_origin == "spiffe://ops/alice");
    BOOST_TEST(d->_reason == "why");
    BOOST_TEST(d->_now_ms == 5000);
}

BOOST_AUTO_TEST_CASE(the_profile_seeds_the_policy_within_the_build) {
    const ec2::storage_policy unset;
    // Not set yet: the profile's switches, as far as the build goes.
    auto c = ec2::storage_policy_to_settle(unset, true, true, true, false, 1);
    BOOST_REQUIRE(c.has_value());
    BOOST_TEST(c->_accept_direct_drives);
    BOOST_TEST(!c->_accept_host_storage_vm);
    BOOST_TEST(c->_origin == "profile");
    // Set and within the build: settled.
    const ec2::storage_policy set{._accept_direct_drives = true, ._set = true};
    BOOST_TEST(!ec2::storage_policy_to_settle(set, false, false, true, true, 1).has_value());
    // Set beyond what this build supports: turned off, origin build.
    c = ec2::storage_policy_to_settle(set, false, false, false, true, 1);
    BOOST_REQUIRE(c.has_value());
    BOOST_TEST(!c->_accept_direct_drives);
    BOOST_TEST(c->_origin == "build");
}

BOOST_AUTO_TEST_CASE(the_profile_switches_are_the_regions_and_pinned_by_the_build) {
    ec2::ec2_profiles profiles;
    BOOST_TEST(!profiles.cluster()._accept_direct_drives);
    BOOST_TEST(!profiles.cluster()._accept_host_storage_vm);
    BOOST_TEST(profiles.apply("accept-direct-drives = off"));
    BOOST_TEST(profiles.apply("ACCEPT-HOST-STORAGE-VM = aws"));
    BOOST_TEST(!profiles.apply("accept-direct-drives = maybe"));
    BOOST_TEST(!profiles.apply("account.123456789012.accept-direct-drives = off"));
    BOOST_TEST(!profiles.apply("account.123456789012.Accept-Host-Storage-VM = on"));
    BOOST_TEST(profiles.apply("accept-direct-drives = on") == ec2::k_built_direct_drives);
    BOOST_TEST(profiles.cluster()._accept_direct_drives == ec2::k_built_direct_drives);
    BOOST_TEST(profiles.apply("accept-host-storage-vm = on") == ec2::k_built_host_storage_vm);
    const auto why = ec2::ec2_profile::storage_switch_refusal("accept-direct-drives", "on");
    BOOST_TEST(why.has_value() == !ec2::k_built_direct_drives);
    if (why) {
        BOOST_TEST(why->find("CONFIG_ANTIKYTHERA_DIRECT_DRIVES") != std::string::npos);
    }
    const auto why_vm = ec2::ec2_profile::storage_switch_refusal("accept-host-storage-vm", "on");
    BOOST_TEST(why_vm.has_value() == !ec2::k_built_host_storage_vm);
    if (why_vm) {
        BOOST_TEST(why_vm->find("CONFIG_ANTIKYTHERA_HOST_STORAGE_VM") != std::string::npos);
    }
    BOOST_TEST(!ec2::ec2_profile::storage_switch_refusal("throttling", "sideways").has_value());
}
