// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file ec2_server_group.hpp
/// @brief The server group: what the controller knows about each antikythera
///        server, as a replicated state machine
///        (`.kiro/specs/ec2-compatible-api/` task 5, design "Partitioning",
///        Requirements 5.1-5.4, 5.6 and 5.7).
///
/// ### What a server record holds
///
/// - **Registration**: the operator (or metal, once a host is enrolled)
///   registers a server with its failure-domain path `(cell, spine, rack)`
///   (design "Placement spreads each account down the failure-domain
///   path", used by task 7) and the IP addresses its storage roles listen
///   on, which the storage CA puts in a hold role's certificate. Reports
///   from a server nobody registered are refused, so the link closes.
/// - **Reports** (Requirement 5.3): the newest inventory and every report
///   since, as the bytes helm sent, deduplicated by `(boot_id,
///   report_seq)`. A report helm sent twice (helm replays what it has not
///   seen acknowledged after every reconnect) changes nothing. The fleet
///   acknowledges a report only once `submit_reports` has committed it, so
///   a fleet node crash never loses a report helm has forgotten. At most
///   `k_max_reports` are kept; older ones are dropped and counted.
/// - **Reconciliation** (Requirement 5.4): each new inventory is compared
///   with what the controller expects the server to hold (the VMs, local
///   volumes and networks with their mapping versions that workflows record
///   with `set_expected`). The differences are kept as findings for the
///   workers to repair or raise as faults; nothing is assumed.
/// - **Link and silence** (Requirement 5.6): link up and down and the last
///   time a server was heard from, all stamped with the leader's clock in
///   the command, so every replica decides alike. Silence changes nothing
///   on the server and is not loss: a silent server's instances stay
///   `running` with status checks `insufficient-data`. Loss is the
///   operator's decision (`declare_lost`; a worker may propose it after a
///   cluster-set silence where a cluster opts in); it stays until the
///   operator reinstates the server.
/// - **Enrollment** (Requirement 5.7): each helm's secure-element transport
///   key from its `enrollment` report, the storage roles' pending
///   `cert_request`s, and the certificates the storage CA issued
///   (`record_certificate`), which the fleet sends back as
///   `role_certificate` records.
/// - **Reservations** (task 7, design "Placement reserves before it
///   commands"): placement commits a reservation (cores, 1 GiB pages, NIC
///   functions, by reservation ID, which is the launch's workflow ID)
///   before any `CREATE_VM`. `reserve` is idempotent by ID and refused with
///   `insufficient` when the server cannot take it; `release` frees it.
///   A reservation whose VM the newest inventory lists is consumed: the
///   inventory's free counts already include it. `capacity_of` gives
///   placement its view: the inventory's free counts minus unconsumed
///   reservations, and the NIC functions no reservation holds.
/// - **Outbox** (task 6, Requirements 5.5 and 6.3, design "Only the data
///   layer signs, and signs before it sends"): `record_command` commits a
///   command's full content with the server's next sequence number, the
///   larger of the last one recorded and the `last_command_seq` the newest
///   inventory reported, plus one, so a sequence number is never reused
///   and never skipped (a command with the origin of one already recorded
///   returns that one's number, so a workflow step retried after a lost
///   answer records nothing new). `store_envelope` then commits the signed envelope
///   for it (checked against what was recorded), and the fleet sends the
///   envelopes in order. Frames are full snapshots with their own
///   versions: `store_frame` keeps only the newest per key. A
///   `command_outcome` report moves the command out of the outbox into the
///   bounded outcome list workflows read; an inventory whose
///   `last_command_seq` passed a signed command whose outcome never came
///   (helm restarted) closes it as `k_outcome_unreported`. Every outcome
///   other than a signature, decode or server refusal shows that hull
///   accepted the key that signed it, which is what key retirement waits
///   for (`_accepted_keys`).
/// - **Host power** (metal-host-lifecycle task 16b, antikythera
///   server-provisioning Requirement 3): a `host_power` order is recorded
///   in the same outbox under `k_host_power_command` (the type helm's
///   `command_outcome` reports it with), its body `[action, force]`. It
///   takes the server's next sequence number like any command, because
///   helm runs mailbox envelopes and link records from one sequence space
///   (`CommandRouter::claim_sequence`), so ordering and replay protection
///   are the outbox's own. Its "envelope" is the signed `HostPower` frame
///   itself, checked against what was recorded, and the fleet sends it as
///   link record `host_power` rather than in an `Envelope`.
/// - **Helm's identity and service VMs** (task 16b, hull-host-agent
///   Requirement 11): the newest `hardware_identity` report, the newest
///   `service_vm_state` per service, and the last `k_max_sanitized`
///   `drive_sanitized` reports are kept apart from the report list (which
///   each inventory clears), so metal can read a host's key custody,
///   service VMs, socket split and sanitize results at any time. Recording
///   a new `SERVICE_VM` sanitize drops that service's kept results, so
///   every result kept after it answers it.
/// - **Reports kept elsewhere** (ec2-controller-scale task 10,
///   Requirement 7): a submit may name report sequences whose reports the
///   fleet kept out of the group (usage reports, once durable in the usage
///   stream; an inventory equal to the committed one). They advance the
///   acknowledged sequence in order with the recorded reports, so acks
///   stay cumulative and gap-free, while their bytes never enter the log.
///
/// - **Storage acceptance** (antikythera cardless-host-option Requirement
///   7): the group holds the region's storage policy, whether it accepts
///   hosts that give tenant VMs direct-attached drives and hosts that run
///   their storage oar in a host VM, both off until an operator sets
///   them (`set_storage_policy`, every change kept with its origin and
///   reason in a bounded audit list). A server's modes come from its
///   newest `hardware_identity`. A server not yet admitted whose modes the
///   policy refuses is refused like an unknown one: its link-up and
///   submits answer `refused`, so the fleet closes the link, and placement
///   sees nothing. A server already admitted (an accepted identity, or a
///   reservation) whose modes become refused, by a new image or a policy
///   change, is cordoned instead: placement sees nothing, its link and
///   running instances stay, and it leaves only by the normal drain. The
///   decision is made in the group, so every replica makes it alike.
///   Nothing is judged until the first `set_storage_policy` commits (the
///   leader's fleet pass commits the profile's settings at once), so a
///   log written before this existed replays as it did; that first
///   change counts every server already holding an identity, an
///   inventory or a reservation as admitted, so an upgrade cordons
///   rather than cuts off a server in service.
///
/// Built only under `KYTHIRA_EC2_FLEET`: reports are decoded with
/// antikythera's codecs.

#include <kythira/ec2/ec2_codec.hpp>
#include <kythira/ec2/ec2_placement.hpp>

#include "helm/mailbox.hpp"
#include "proto/envelope.hpp"
#include "proto/host_lifecycle.hpp"
#include "proto/link.hpp"
#include "proto/report.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <map>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <utility>
#include <variant>
#include <vector>

namespace kythira::ec2 {

/// The controller's own view of a server (not what it reported).
enum class server_status : std::uint8_t {
    registered,  ///< never connected yet
    up,          ///< connected (silence is judged at read time)
    lost,        ///< declared lost; stays until reinstated
};

/// What workflows record a server should hold (Requirement 5.4).
struct expected_state {
    std::set<std::uint64_t> _vms{};
    std::set<std::uint64_t> _local_volumes{};
    std::map<std::uint32_t, std::uint64_t> _networks;  ///< vni -> map_version
    friend auto operator==(const expected_state&, const expected_state&) -> bool = default;
};

/// One difference between an inventory and the expected state.
enum class finding_kind : std::uint8_t {
    vm_missing,          ///< expected, not reported: repair or fault
    vm_unexpected,       ///< reported, not expected: fault (never adopted)
    volume_missing,      ///< a local volume expected, not reported
    volume_unexpected,   ///< a local volume reported, not expected
    network_missing,     ///< a VNI expected on the server, not reported
    network_unexpected,  ///< a VNI reported, not expected
    map_behind,          ///< reported mapping version older than committed: resend
};
inline constexpr std::uint8_t k_max_finding_kind =
    static_cast<std::uint8_t>(finding_kind::map_behind);

struct finding {
    finding_kind _kind = finding_kind::vm_missing;
    std::uint64_t _id = 0;        ///< VM, volume or VNI
    std::uint64_t _reported = 0;  ///< map_behind: the reported version
    std::uint64_t _expected = 0;  ///< map_behind: the committed version
    friend auto operator==(const finding&, const finding&) -> bool = default;
};

/// Compares an inventory with what the controller expects (Requirement
/// 5.4). Ordered by kind, then ID, so every replica computes the same list.
[[nodiscard]] inline auto reconcile(const expected_state& want, const ak::proto::Inventory& inv)
    -> std::vector<finding> {
    std::vector<finding> out;
    std::set<std::uint64_t> vms;
    for (const auto& vm : inv.vms) {
        vms.insert(vm.vm_id);
    }
    std::set<std::uint64_t> volumes;
    for (const auto& v : inv.volumes) {
        volumes.insert(v.volume_id);
    }
    std::map<std::uint32_t, std::uint64_t> networks;
    for (const auto& n : inv.networks) {
        networks[n.vni] = n.map_version;
    }
    const auto diff = [&out](const auto& a, const auto& b, finding_kind k) {
        for (const auto id : a) {
            if (!b.contains(id)) {
                out.push_back({._kind = k, ._id = id});
            }
        }
    };
    diff(want._vms, vms, finding_kind::vm_missing);
    diff(vms, want._vms, finding_kind::vm_unexpected);
    diff(want._local_volumes, volumes, finding_kind::volume_missing);
    diff(volumes, want._local_volumes, finding_kind::volume_unexpected);
    for (const auto& [vni, version] : want._networks) {
        const auto it = networks.find(vni);
        if (it == networks.end()) {
            out.push_back({._kind = finding_kind::network_missing, ._id = vni});
        }
    }
    for (const auto& [vni, version] : networks) {
        if (!want._networks.contains(vni)) {
            out.push_back({._kind = finding_kind::network_unexpected, ._id = vni});
        }
    }
    for (const auto& [vni, version] : want._networks) {
        const auto it = networks.find(vni);
        if (it != networks.end() && it->second < version) {
            out.push_back({._kind = finding_kind::map_behind,
                           ._id = vni,
                           ._reported = it->second,
                           ._expected = version});
        }
    }
    std::stable_sort(out.begin(), out.end(), [](const finding& a, const finding& b) {
        return std::pair{a._kind, a._id} < std::pair{b._kind, b._id};
    });
    return out;
}

/// A storage role's pending certificate request.
struct cert_request_record {
    ak::proto::StorageRole _role = ak::proto::StorageRole::hold;
    std::vector<std::byte> _csr;  ///< DER PKCS#10
    std::uint64_t _boot_id = 0;
    std::uint64_t _report_seq = 0;
    friend auto operator==(const cert_request_record&, const cert_request_record&)
        -> bool = default;
};

/// A helm's secure-element transport key (enrollment report).
struct transport_key_record {
    std::uint16_t _kem = 0;
    std::array<std::byte, ak::proto::transport_key_size> _key{};
    friend auto operator==(const transport_key_record&, const transport_key_record&)
        -> bool = default;
};

inline constexpr std::size_t k_max_reports = 1024;
inline constexpr std::size_t k_max_outcomes = 1024;
/// The status of a command hull ran (the inventory says so) whose outcome
/// report never arrived.
inline constexpr std::uint16_t k_outcome_unreported = 0xFFFF;
/// `drive_sanitized` reports kept per server (task 16b); older ones are
/// dropped. A host has at most 64 drives (`max_identity_drives`).
inline constexpr std::size_t k_max_sanitized = 64;

/// The outbox type of a `host_power` order: the command number helm's
/// `command_outcome` names it by (antikythera `link_record_command`), so
/// it can never collide with a mailbox type (all below 0x8000).
inline constexpr std::uint16_t k_host_power_command =
    ak::proto::link_record_command(ak::proto::RecordType::host_power);
inline constexpr std::size_t k_host_power_body_size = 2;

/// A host power order's outbox body: `[action, force]`.
[[nodiscard]] inline auto host_power_body(ak::proto::HostPowerAction action, bool force)
    -> std::vector<std::byte> {
    return {static_cast<std::byte>(action), static_cast<std::byte>(force ? 1 : 0)};
}

/// The order an outbox body holds, or nullopt when it is not exactly an
/// action helm knows and a force flag of 0 or 1.
[[nodiscard]] inline auto decode_host_power_body(std::span<const std::byte> body)
    -> std::optional<std::pair<ak::proto::HostPowerAction, bool>> {
    if (body.size() != k_host_power_body_size) {
        return std::nullopt;
    }
    const auto a = std::to_integer<std::uint8_t>(body[0]);
    const auto f = std::to_integer<std::uint8_t>(body[1]);
    if (a < static_cast<std::uint8_t>(ak::proto::HostPowerAction::on) ||
        a > static_cast<std::uint8_t>(ak::proto::HostPowerAction::hold) || f > 1) {
        return std::nullopt;
    }
    return std::pair{static_cast<ak::proto::HostPowerAction>(a), f == 1};
}

/// Capacity held for one instance until it runs or its launch compensates.
struct reservation {
    std::string _account{};
    std::uint64_t _vm_id = 0;
    std::uint32_t _vcpus = 0;
    std::uint32_t _pages_1g = 0;
    std::vector<std::uint16_t> _nic_functions{};  ///< on the server's NIC slot
    /// Storage (blk_fn) functions on the server's block slot, one per
    /// volume the instance attaches (EC2 task 13).
    std::vector<std::uint16_t> _blk_functions{};
    /// Storage functions claimed later, one per network volume attached
    /// to the running instance (AttachVolume, a start's re-attach).
    std::map<std::uint64_t, std::uint16_t> _volume_functions{};
    friend auto operator==(const reservation&, const reservation&) -> bool = default;
};

/// A command recorded for a server, and once signed its envelope.
struct outbox_command {
    std::uint16_t _type = 0;         ///< helm::mailbox::Type, or k_host_power_command
    std::vector<std::byte> _body{};  ///< the slot body, at most mailbox::max_body
    std::string _origin{};           ///< who waits for it (a workflow step)
    std::uint16_t _key_id = 0;       ///< 0 until signed
    /// proto::Envelope payload (a HostPower frame for k_host_power_command);
    /// empty until signed.
    std::vector<std::byte> _envelope{};
    friend auto operator==(const outbox_command&, const outbox_command&) -> bool = default;
};

/// The newest signed frame under one key (a VPC's map, a policy).
struct outbox_frame {
    std::uint16_t _type = 0;  ///< proto::RecordType
    std::uint64_t _version = 0;
    std::uint16_t _key_id = 0;
    std::vector<std::byte> _payload{};
    friend auto operator==(const outbox_frame&, const outbox_frame&) -> bool = default;
};

/// What became of a command.
struct command_result {
    std::uint64_t _seq = 0;
    std::uint16_t _type = 0;
    std::uint16_t _status = 0;  ///< proto::CommandStatus, or k_outcome_unreported
    std::string _origin{};
    std::vector<std::byte> _payload{};
    friend auto operator==(const command_result&, const command_result&) -> bool = default;
};

struct server_record {
    std::uint64_t _server_id = 0;
    failure_domain _domain{};
    std::vector<std::string> _storage_addresses{};
    std::uint8_t _nic_slot = 0;        ///< backplane slot of the NIC VFs
    std::uint16_t _nic_functions = 0;  ///< VFs on it placement may hand out
    std::uint8_t _blk_slot = 0;        ///< backplane slot of the storage functions
    std::uint16_t _blk_functions = 0;  ///< blk_fn functions placement may hand out
    server_status _status = server_status::registered;
    // link
    bool _connected = false;
    std::uint64_t _boot_id = 0;
    std::uint64_t _last_report_seq = 0;  ///< within _boot_id
    std::int64_t _last_seen_ms = 0;
    std::int64_t _lost_at_ms = 0;
    // reports
    std::vector<std::byte> _inventory;  ///< the newest inventory report, as sent
    std::uint64_t _inventory_boot_id = 0;
    std::uint64_t _reported_command_seq = 0;
    std::deque<std::vector<std::byte>> _reports;  ///< every report since the inventory
    std::uint64_t _reports_dropped = 0;
    std::uint64_t _malformed_reports = 0;
    // reconciliation
    expected_state _expected{};
    std::vector<finding> _findings{};
    // enrollment
    std::optional<transport_key_record> _transport_key{};
    std::map<std::uint8_t, cert_request_record> _pending_certs{};
    std::map<std::uint8_t, std::vector<std::byte>> _certificates{};  ///< slot -> DER chain
    // outbox
    std::uint64_t _command_seq = 0;  ///< the last sequence number recorded
    std::map<std::uint64_t, outbox_command> _commands{};
    std::map<std::string, outbox_frame> _frames{};
    std::deque<command_result> _outcomes{};
    std::set<std::uint16_t> _accepted_keys{};  ///< controller keys hull has accepted
    // helm's identity and service VMs (task 16b), as sent
    std::vector<std::byte> _identity{};  ///< the newest hardware_identity report
    std::map<std::uint8_t, std::vector<std::byte>> _service_vms{};  ///< service -> newest state
    std::deque<std::vector<std::byte>> _sanitized{};  ///< newest k_max_sanitized drive_sanitized
    // placement
    std::map<std::string, reservation> _reservations{};
    // storage acceptance (cardless-host-option Requirement 7)
    bool _admitted = false;      ///< in service: an accepted identity or a reservation
    std::uint8_t _refused = 0;   ///< storage_mode bits refusing a server not admitted
    std::uint8_t _cordoned = 0;  ///< storage_mode bits cordoning an admitted server

    friend auto operator==(const server_record&, const server_record&) -> bool = default;
};

// ---- storage acceptance ------------------------------------------------

/// A host's storage modes (cardless-host-option Requirement 7.2), as bits.
enum storage_mode : std::uint8_t {
    storage_mode_direct_drives = 0x01,    ///< whole NVMe drives handed to tenant VMs
    storage_mode_host_storage_vm = 0x02,  ///< the storage oar runs in a host VM
};

/// `block_interfaces`' bit for antikythera's `GuestBlockInterface::
/// direct_drive` (5, so bit 5-1). Spelled out because the pinned
/// antikythera-proto predates the value; its codec refuses the bit until
/// the pin moves, so an identity showing it does not decode yet and such
/// a host has no identity here (not admitted, offered nothing).
inline constexpr std::uint8_t k_direct_drive_interface_bit = 0x10;

/// The storage modes a hardware identity shows: direct drives by the
/// `direct_drive` block interface, a host storage VM by `storage_vms`
/// above zero. Both mirror the host's signed, measured hull.conf.
[[nodiscard]] inline auto storage_modes_of(const ak::proto::HardwareIdentity& h) -> std::uint8_t {
    std::uint8_t out = 0;
    if ((h.block_interfaces & k_direct_drive_interface_bit) != 0) {
        out |= storage_mode_direct_drives;
    }
    if (h.storage_vms != 0) {
        out |= storage_mode_host_storage_vm;
    }
    return out;
}

/// The names of `modes`, as the server's status shows them.
[[nodiscard]] inline auto storage_mode_names(std::uint8_t modes) -> std::string {
    std::string out;
    if ((modes & storage_mode_direct_drives) != 0) {
        out = "direct_drives";
    }
    if ((modes & storage_mode_host_storage_vm) != 0) {
        out += out.empty() ? "host_storage_vm" : ", host_storage_vm";
    }
    return out;
}

/// The region's storage acceptance settings; both false until set.
struct storage_policy {
    bool _accept_direct_drives = false;
    bool _accept_host_storage_vm = false;
    bool _set = false;  ///< an operator (or the profile) has set it

    [[nodiscard]] auto accepted() const -> std::uint8_t {
        return static_cast<std::uint8_t>(
            (_accept_direct_drives ? storage_mode_direct_drives : 0) |
            (_accept_host_storage_vm ? storage_mode_host_storage_vm : 0));
    }
    friend auto operator==(const storage_policy&, const storage_policy&) -> bool = default;
};

/// One audited change of the storage policy.
struct storage_policy_change {
    std::uint64_t _index = 0;  ///< the log index that applied it
    std::int64_t _at_ms = 0;   ///< the proposer's clock
    storage_policy _from{};
    storage_policy _to{};
    std::string _origin{};  ///< who: an admin client identity, `profile`, `build`
    std::string _reason{};
    friend auto operator==(const storage_policy_change&, const storage_policy_change&)
        -> bool = default;
};
inline constexpr std::size_t k_max_policy_changes = 256;

/// A server's admission, as the admin API and metal show it: `refused:
/// <modes>`, `cordoned: <modes>`, `admitted`, or `pending` (no accepted
/// identity or reservation yet).
[[nodiscard]] inline auto admission_of(const server_record& s) -> std::string {
    if (s._refused != 0) {
        return "refused: " + storage_mode_names(s._refused);
    }
    if (s._cordoned != 0) {
        return "cordoned: " + storage_mode_names(s._cordoned);
    }
    return s._admitted ? "admitted" : "pending";
}

// ---- commands ----------------------------------------------------------

struct register_server_command {
    std::uint64_t _server_id = 0;
    failure_domain _domain{};
    std::vector<std::string> _storage_addresses{};
    std::uint8_t _nic_slot = 0;
    std::uint16_t _nic_functions = 0;
    /// The storage functions volumes attach through (EC2 task 13). Encoded
    /// last and only when there are some, so a register without them
    /// encodes as before.
    std::uint8_t _blk_slot = 0;
    std::uint16_t _blk_functions = 0;
};
struct link_up_command {
    std::uint64_t _server_id = 0;
    std::uint64_t _boot_id = 0;
    std::int64_t _now_ms = 0;
};
struct link_down_command {
    std::uint64_t _server_id = 0;
    std::uint64_t _boot_id = 0;  ///< the connection's; a stale down is ignored
    std::int64_t _now_ms = 0;
};
struct submit_reports_command {
    std::uint64_t _server_id = 0;
    std::uint64_t _boot_id = 0;
    std::int64_t _now_ms = 0;
    std::vector<std::vector<std::byte>> _reports;  ///< report payloads, in arrival order
    /// Report sequences the fleet kept out of the group (ec2-controller-scale
    /// task 10): usage reports durable in the usage stream, and inventories
    /// equal to the committed one. Each advances the acknowledged sequence
    /// as a recorded report would, in order with `_reports`, without its
    /// bytes being committed. Ascending.
    std::vector<std::uint64_t> _kept_elsewhere{};
};
struct declare_lost_command {
    std::uint64_t _server_id = 0;
    std::int64_t _now_ms = 0;
};
struct reinstate_command {
    std::uint64_t _server_id = 0;
};
struct record_certificate_command {
    std::uint64_t _server_id = 0;
    std::uint8_t _slot = 0;
    std::uint64_t _report_seq = 0;  ///< of the request it answers
    std::vector<std::byte> _chain;  ///< DER, leaf first; empty: the request was refused
};
struct set_expected_command {
    std::uint64_t _server_id = 0;
    expected_state _expected{};
};
/// Records a command; the result's `_seq` is its sequence number.
struct record_command_command {
    std::uint64_t _server_id = 0;
    std::uint16_t _type = 0;
    std::vector<std::byte> _body{};
    std::string _origin{};
};
/// The signed envelope of a recorded command.
struct store_envelope_command {
    std::uint64_t _server_id = 0;
    std::uint64_t _seq = 0;
    std::uint16_t _key_id = 0;
    std::vector<std::byte> _envelope{};
};
/// A signed frame; replaces an older version under the same key.
struct store_frame_command {
    std::uint64_t _server_id = 0;
    std::string _key{};
    std::uint16_t _type = 0;
    std::uint64_t _version = 0;
    std::uint16_t _key_id = 0;
    std::vector<std::byte> _payload{};
};
/// Removes the frames whose keys start with `_prefix` (a VPC's frames once
/// the server left it, task 10), so a frame of a network the server no
/// longer holds is never sent again. Removing nothing is success.
struct drop_frames_command {
    std::uint64_t _server_id = 0;
    std::string _prefix{};
};

/// Holds capacity for one instance (idempotent by `_id`).
struct reserve_command {
    std::uint64_t _server_id = 0;
    std::string _id{};
    std::string _account{};
    std::uint64_t _vm_id = 0;
    std::uint32_t _vcpus = 0;
    std::uint32_t _pages_1g = 0;
    std::uint16_t _nics = 0;
    std::uint16_t _blks = 0;  ///< storage functions; encoded last, only when non-zero
};
struct release_command {
    std::uint64_t _server_id = 0;
    std::string _id{};
};
/// Claims one free storage function in reservation `_id` for volume
/// `_volume` (EC2 task 13, a network volume's attachment); a claim already
/// held answers ok. `insufficient` when none is free.
struct claim_blk_command {
    std::uint64_t _server_id = 0;
    std::string _id{};
    std::uint64_t _volume = 0;
};
/// Gives back the function `_volume` holds in reservation `_id`; one not
/// held answers ok.
struct free_blk_command {
    std::uint64_t _server_id = 0;
    std::string _id{};
    std::uint64_t _volume = 0;
};
/// Sets the storage policy (both settings at once) and audits the change.
/// Setting what is already set changes nothing and records nothing.
struct set_storage_policy_command {
    bool _accept_direct_drives = false;
    bool _accept_host_storage_vm = false;
    std::int64_t _now_ms = 0;
    std::string _origin{};
    std::string _reason{};
};

using server_command =
    std::variant<register_server_command, link_up_command, link_down_command,
                 submit_reports_command, declare_lost_command, reinstate_command,
                 record_certificate_command, set_expected_command, record_command_command,
                 store_envelope_command, store_frame_command, reserve_command, release_command,
                 drop_frames_command, set_storage_policy_command, claim_blk_command,
                 free_blk_command>;

enum class server_group_status : std::uint8_t {
    ok,
    invalid,         ///< the command does not decode
    unknown_server,  ///< nobody registered this server
    wrong_server,    ///< a report names another server
    lost,            ///< the server was declared lost; reinstate it first
    stale,           ///< an answer to a request that is no longer pending, an
                     ///< envelope for a command already signed or closed, an
                     ///< older frame
    mismatch,        ///< an envelope that is not the recorded command
    insufficient,    ///< the server cannot take the reservation
    refused,         ///< the storage policy refuses the server's storage modes
};
inline constexpr std::uint8_t k_max_server_group_status =
    static_cast<std::uint8_t>(server_group_status::refused);

struct server_group_result {
    server_group_status _status = server_group_status::ok;
    /// submit_reports: every report up to this sequence (in the command's
    /// boot) is committed, so the fleet may acknowledge it.
    std::uint64_t _acked_seq = 0;
    std::uint32_t _accepted = 0;    ///< reports newly recorded
    std::uint32_t _duplicates = 0;  ///< reports already recorded
    std::uint32_t _findings = 0;    ///< after an inventory: differences found
    std::uint64_t _seq = 0;         ///< record_command: the command's sequence number
    friend auto operator==(const server_group_result&, const server_group_result&)
        -> bool = default;
};

/// The `set_storage_policy` the leader commits to settle the policy, or
/// nullopt when it is settled: while none is set, the starting settings
/// (`want_*`, the profile's switches) as far as the build supports them,
/// origin `profile`; once set, a setting the build cannot accept turned
/// off, origin `build`.
[[nodiscard]] inline auto storage_policy_to_settle(const storage_policy& now, bool want_direct,
                                                   bool want_host_vm, bool built_direct,
                                                   bool built_host_vm, std::int64_t now_ms)
    -> std::optional<set_storage_policy_command> {
    if (!now._set) {
        return set_storage_policy_command{._accept_direct_drives = want_direct && built_direct,
                                          ._accept_host_storage_vm = want_host_vm && built_host_vm,
                                          ._now_ms = now_ms,
                                          ._origin = "profile",
                                          ._reason = "the EC2 profile's starting settings"};
    }
    if ((now._accept_direct_drives && !built_direct) ||
        (now._accept_host_storage_vm && !built_host_vm)) {
        return set_storage_policy_command{
            ._accept_direct_drives = now._accept_direct_drives && built_direct,
            ._accept_host_storage_vm = now._accept_host_storage_vm && built_host_vm,
            ._now_ms = now_ms,
            ._origin = "build",
            ._reason = "this kythira build cannot accept a mode the policy accepted"};
    }
    return std::nullopt;
}

inline constexpr std::uint8_t k_server_command_version = 1;
inline constexpr std::uint8_t k_server_snapshot_version = 7;
/// The oldest snapshot `restore_from_snapshot` still reads: version 3 has
/// no identity or service VM reports (task 16b), which restore empty;
/// version 4 has no storage acceptance, which restores as no policy set
/// (nothing judged yet, as before).
inline constexpr std::uint8_t k_server_snapshot_oldest = 3;

namespace detail {

inline auto write_domain(codec::writer& w, const failure_domain& d) -> void {
    w.u32(d._cell).u32(d._spine).u32(d._rack);
}
inline auto read_domain(codec::reader& r) -> failure_domain {
    failure_domain d;
    d._cell = r.u32();
    d._spine = r.u32();
    d._rack = r.u32();
    return d;
}
inline auto write_strings(codec::writer& w, const std::vector<std::string>& v) -> void {
    w.u32(static_cast<std::uint32_t>(v.size()));
    for (const auto& s : v) {
        w.str(s);
    }
}
inline auto read_strings(codec::reader& r) -> std::vector<std::string> {
    std::vector<std::string> v(r.count(4));
    for (auto& s : v) {
        s = r.str();
    }
    return v;
}
inline auto write_expected(codec::writer& w, const expected_state& e) -> void {
    w.u32(static_cast<std::uint32_t>(e._vms.size()));
    for (const auto v : e._vms) {
        w.u64(v);
    }
    w.u32(static_cast<std::uint32_t>(e._local_volumes.size()));
    for (const auto v : e._local_volumes) {
        w.u64(v);
    }
    w.u32(static_cast<std::uint32_t>(e._networks.size()));
    for (const auto& [vni, version] : e._networks) {
        w.u32(vni).u64(version);
    }
}
inline auto read_expected(codec::reader& r) -> expected_state {
    expected_state e;
    for (auto n = r.count(8); n > 0; --n) {
        e._vms.insert(r.u64());
    }
    for (auto n = r.count(8); n > 0; --n) {
        e._local_volumes.insert(r.u64());
    }
    for (auto n = r.count(12); n > 0; --n) {
        const auto vni = r.u32();
        e._networks[vni] = r.u64();
    }
    return e;
}
inline auto read_bytes(codec::reader& r) -> std::vector<std::byte> {
    return r.bytes();
}
inline auto write_policy(codec::writer& w, const storage_policy& p) -> void {
    w.boolean(p._accept_direct_drives).boolean(p._accept_host_storage_vm).boolean(p._set);
}
inline auto read_policy(codec::reader& r) -> storage_policy {
    storage_policy p;
    p._accept_direct_drives = r.boolean();
    p._accept_host_storage_vm = r.boolean();
    p._set = r.boolean();
    return p;
}

}  // namespace detail

[[nodiscard]] inline auto encode_command(const server_command& c) -> std::vector<std::byte> {
    codec::writer w;
    w.u8(k_server_command_version).u8(static_cast<std::uint8_t>(c.index()));
    std::visit(
        [&w](const auto& v) {
            using T = std::decay_t<decltype(v)>;
            if constexpr (std::is_same_v<T, register_server_command>) {
                w.u64(v._server_id);
                detail::write_domain(w, v._domain);
                detail::write_strings(w, v._storage_addresses);
                w.u8(v._nic_slot).u16(v._nic_functions);
                if (v._blk_functions != 0) {
                    w.u8(v._blk_slot).u16(v._blk_functions);
                }
            } else if constexpr (std::is_same_v<T, link_up_command>) {
                w.u64(v._server_id).u64(v._boot_id).i64(v._now_ms);
            } else if constexpr (std::is_same_v<T, link_down_command>) {
                w.u64(v._server_id).u64(v._boot_id).i64(v._now_ms);
            } else if constexpr (std::is_same_v<T, submit_reports_command>) {
                w.u64(v._server_id).u64(v._boot_id).i64(v._now_ms);
                w.u32(static_cast<std::uint32_t>(v._reports.size()));
                for (const auto& r : v._reports) {
                    w.bytes(r);
                }
                // Last, so a command without it encodes as before.
                if (!v._kept_elsewhere.empty()) {
                    w.u32(static_cast<std::uint32_t>(v._kept_elsewhere.size()));
                    for (const auto seq : v._kept_elsewhere) {
                        w.u64(seq);
                    }
                }
            } else if constexpr (std::is_same_v<T, declare_lost_command>) {
                w.u64(v._server_id).i64(v._now_ms);
            } else if constexpr (std::is_same_v<T, reinstate_command>) {
                w.u64(v._server_id);
            } else if constexpr (std::is_same_v<T, record_certificate_command>) {
                w.u64(v._server_id).u8(v._slot).u64(v._report_seq).bytes(v._chain);
            } else if constexpr (std::is_same_v<T, set_expected_command>) {
                w.u64(v._server_id);
                detail::write_expected(w, v._expected);
            } else if constexpr (std::is_same_v<T, record_command_command>) {
                w.u64(v._server_id).u16(v._type).bytes(v._body).str(v._origin);
            } else if constexpr (std::is_same_v<T, store_envelope_command>) {
                w.u64(v._server_id).u64(v._seq).u16(v._key_id).bytes(v._envelope);
            } else if constexpr (std::is_same_v<T, store_frame_command>) {
                w.u64(v._server_id).str(v._key).u16(v._type).u64(v._version).u16(v._key_id);
                w.bytes(v._payload);
            } else if constexpr (std::is_same_v<T, reserve_command>) {
                w.u64(v._server_id).str(v._id).str(v._account).u64(v._vm_id).u32(v._vcpus);
                w.u32(v._pages_1g).u16(v._nics);
                if (v._blks != 0) {
                    w.u16(v._blks);
                }
            } else if constexpr (std::is_same_v<T, release_command>) {
                w.u64(v._server_id).str(v._id);
            } else if constexpr (std::is_same_v<T, claim_blk_command> ||
                                 std::is_same_v<T, free_blk_command>) {
                w.u64(v._server_id).str(v._id).u64(v._volume);
            } else if constexpr (std::is_same_v<T, drop_frames_command>) {
                w.u64(v._server_id).str(v._prefix);
            } else if constexpr (std::is_same_v<T, set_storage_policy_command>) {
                w.boolean(v._accept_direct_drives).boolean(v._accept_host_storage_vm);
                w.i64(v._now_ms).str(v._origin).str(v._reason);
            }
        },
        c);
    return w.take();
}

[[nodiscard]] inline auto decode_server_command(std::span<const std::byte> bytes)
    -> server_command {
    codec::reader r(bytes);
    if (r.u8() != k_server_command_version) {
        throw ec2_codec_error("ec2 codec: unknown server command version");
    }
    const auto kind = r.u8();
    server_command out;
    switch (kind) {
        case 0: {
            register_server_command c;
            c._server_id = r.u64();
            c._domain = detail::read_domain(r);
            c._storage_addresses = detail::read_strings(r);
            c._nic_slot = r.u8();
            c._nic_functions = r.u16();
            if (r.remaining() != 0) {
                c._blk_slot = r.u8();
                c._blk_functions = r.u16();
            }
            out = std::move(c);
            break;
        }
        case 1: {
            link_up_command c;
            c._server_id = r.u64();
            c._boot_id = r.u64();
            c._now_ms = r.i64();
            out = c;
            break;
        }
        case 2: {
            link_down_command c;
            c._server_id = r.u64();
            c._boot_id = r.u64();
            c._now_ms = r.i64();
            out = c;
            break;
        }
        case 3: {
            submit_reports_command c;
            c._server_id = r.u64();
            c._boot_id = r.u64();
            c._now_ms = r.i64();
            for (auto n = r.count(4); n > 0; --n) {
                c._reports.push_back(r.bytes());
            }
            if (r.remaining() > 0) {
                for (auto n = r.count(8); n > 0; --n) {
                    c._kept_elsewhere.push_back(r.u64());
                }
            }
            out = std::move(c);
            break;
        }
        case 4: {
            declare_lost_command c;
            c._server_id = r.u64();
            c._now_ms = r.i64();
            out = c;
            break;
        }
        case 5: {
            reinstate_command c;
            c._server_id = r.u64();
            out = c;
            break;
        }
        case 6: {
            record_certificate_command c;
            c._server_id = r.u64();
            c._slot = r.u8();
            c._report_seq = r.u64();
            c._chain = r.bytes();
            out = std::move(c);
            break;
        }
        case 7: {
            set_expected_command c;
            c._server_id = r.u64();
            c._expected = detail::read_expected(r);
            out = std::move(c);
            break;
        }
        case 8: {
            record_command_command c;
            c._server_id = r.u64();
            c._type = r.u16();
            c._body = r.bytes();
            c._origin = r.str();
            out = std::move(c);
            break;
        }
        case 9: {
            store_envelope_command c;
            c._server_id = r.u64();
            c._seq = r.u64();
            c._key_id = r.u16();
            c._envelope = r.bytes();
            out = std::move(c);
            break;
        }
        case 10: {
            store_frame_command c;
            c._server_id = r.u64();
            c._key = r.str();
            c._type = r.u16();
            c._version = r.u64();
            c._key_id = r.u16();
            c._payload = r.bytes();
            out = std::move(c);
            break;
        }
        case 11: {
            reserve_command c;
            c._server_id = r.u64();
            c._id = r.str();
            c._account = r.str();
            c._vm_id = r.u64();
            c._vcpus = r.u32();
            c._pages_1g = r.u32();
            c._nics = r.u16();
            if (r.remaining() != 0) {
                c._blks = r.u16();
            }
            out = std::move(c);
            break;
        }
        case 12: {
            release_command c;
            c._server_id = r.u64();
            c._id = r.str();
            out = std::move(c);
            break;
        }
        case 13: {
            drop_frames_command c;
            c._server_id = r.u64();
            c._prefix = r.str();
            out = std::move(c);
            break;
        }
        case 14: {
            set_storage_policy_command c;
            c._accept_direct_drives = r.boolean();
            c._accept_host_storage_vm = r.boolean();
            c._now_ms = r.i64();
            c._origin = r.str();
            c._reason = r.str();
            out = std::move(c);
            break;
        }
        case 15:
        case 16: {
            const auto server = r.u64();
            auto id = r.str();
            const auto volume = r.u64();
            if (kind == 15) {
                out = claim_blk_command{server, std::move(id), volume};
            } else {
                out = free_blk_command{server, std::move(id), volume};
            }
            break;
        }
        default:
            throw ec2_codec_error("ec2 codec: unknown server command");
    }
    r.expect_end("server command");
    return out;
}

[[nodiscard]] inline auto encode_result(const server_group_result& r) -> std::vector<std::byte> {
    codec::writer w;
    w.u8(static_cast<std::uint8_t>(r._status))
        .u64(r._acked_seq)
        .u32(r._accepted)
        .u32(r._duplicates)
        .u32(r._findings)
        .u64(r._seq);
    return w.take();
}

[[nodiscard]] inline auto decode_server_result(std::span<const std::byte> bytes)
    -> server_group_result {
    codec::reader r(bytes);
    server_group_result out;
    out._status = r.enumeration<server_group_status>(k_max_server_group_status);
    out._acked_seq = r.u64();
    out._accepted = r.u32();
    out._duplicates = r.u32();
    out._findings = r.u32();
    out._seq = r.u64();
    r.expect_end("server group result");
    return out;
}

/// The decoded newest hardware identity a server's helm reported, if any.
[[nodiscard]] inline auto hardware_identity_of(const server_record& s)
    -> std::optional<ak::proto::HardwareIdentity> {
    if (s._identity.empty()) {
        return std::nullopt;
    }
    auto rep = ak::proto::decode_report(s._identity);
    if (!rep) {
        return std::nullopt;
    }
    return std::get<ak::proto::HardwareIdentity>(rep->body);
}

/// The newest state of each of a server's service VMs, by service.
[[nodiscard]] inline auto service_vm_states_of(const server_record& s)
    -> std::vector<ak::proto::ServiceVmStateReport> {
    std::vector<ak::proto::ServiceVmStateReport> out;
    for (const auto& [service, bytes] : s._service_vms) {
        if (auto rep = ak::proto::decode_report(bytes)) {
            out.push_back(std::get<ak::proto::ServiceVmStateReport>(rep->body));
        }
    }
    return out;
}

/// A server's kept drive_sanitized reports, oldest first.
[[nodiscard]] inline auto sanitized_drives_of(const server_record& s)
    -> std::vector<ak::proto::DriveSanitizedReport> {
    std::vector<ak::proto::DriveSanitizedReport> out;
    for (const auto& bytes : s._sanitized) {
        if (auto rep = ak::proto::decode_report(bytes)) {
            out.push_back(std::get<ak::proto::DriveSanitizedReport>(rep->body));
        }
    }
    return out;
}

/// Placement's view of a server (design "Placement reserves before it
/// commands"): what the newest inventory says is free, minus every
/// reservation whose VM it does not list yet, and the NIC functions no
/// reservation holds. A server with no inventory, or not up, offers
/// nothing.
[[nodiscard]] inline auto capacity_of(const server_record& s) -> placement_candidate {
    placement_candidate c{._server = s._server_id, ._domain = s._domain};
    // A server the storage policy refuses or cordons takes nothing new.
    if (s._status != server_status::up || s._inventory.empty() || s._refused != 0 ||
        s._cordoned != 0) {
        return c;
    }
    const auto rep = ak::proto::decode_report(s._inventory);
    if (!rep) {
        return c;
    }
    const auto& inv = std::get<ak::proto::Inventory>(rep->body);
    std::set<std::uint64_t> running;
    for (const auto& vm : inv.vms) {
        running.insert(vm.vm_id);
    }
    std::int64_t cores = inv.cores_free;
    std::int64_t pages = inv.pages_1g_free;
    std::size_t nics = 0;
    std::size_t blks = 0;
    for (const auto& [id, r] : s._reservations) {
        nics += r._nic_functions.size();
        blks += r._blk_functions.size() + r._volume_functions.size();
        if (!running.contains(r._vm_id)) {
            cores -= r._vcpus;
            pages -= r._pages_1g;
        }
    }
    c._free_cores = static_cast<std::uint32_t>(std::max<std::int64_t>(cores, 0));
    c._free_pages_1g = static_cast<std::uint32_t>(std::max<std::int64_t>(pages, 0));
    c._free_nics =
        nics >= s._nic_functions ? 0U : static_cast<std::uint32_t>(s._nic_functions - nics);
    c._free_blks =
        blks >= s._blk_functions ? 0U : static_cast<std::uint32_t>(s._blk_functions - blks);
    return c;
}

/// The server group's state machine (kythira::state_machine shape: apply,
/// get_state, restore_from_snapshot).
class server_group_state_machine {
public:
    // ---- kythira::state_machine -------------------------------------------

    auto apply(const std::vector<std::byte>& command, std::uint64_t index)
        -> std::vector<std::byte> {
        _last_applied = index;
        server_command c;
        try {
            c = decode_server_command(command);
        } catch (const ec2_codec_error&) {
            return encode_result({._status = server_group_status::invalid});
        }
        return encode_result(std::visit([this](auto& v) { return apply_one(v); }, c));
    }

    [[nodiscard]] auto get_state() const -> std::vector<std::byte> {
        codec::writer w;
        w.u8(k_server_snapshot_version).u32(static_cast<std::uint32_t>(_servers.size()));
        for (const auto& [id, s] : _servers) {
            w.u64(id);
            detail::write_domain(w, s._domain);
            detail::write_strings(w, s._storage_addresses);
            w.u8(s._nic_slot).u16(s._nic_functions);
            w.u8(static_cast<std::uint8_t>(s._status)).boolean(s._connected);
            w.u64(s._boot_id).u64(s._last_report_seq).i64(s._last_seen_ms).i64(s._lost_at_ms);
            w.bytes(s._inventory).u64(s._inventory_boot_id).u64(s._reported_command_seq);
            w.u32(static_cast<std::uint32_t>(s._reports.size()));
            for (const auto& r : s._reports) {
                w.bytes(r);
            }
            w.u64(s._reports_dropped).u64(s._malformed_reports);
            detail::write_expected(w, s._expected);
            w.u32(static_cast<std::uint32_t>(s._findings.size()));
            for (const auto& f : s._findings) {
                w.u8(static_cast<std::uint8_t>(f._kind))
                    .u64(f._id)
                    .u64(f._reported)
                    .u64(f._expected);
            }
            w.boolean(s._transport_key.has_value());
            if (s._transport_key) {
                w.u16(s._transport_key->_kem).raw(s._transport_key->_key);
            }
            w.u32(static_cast<std::uint32_t>(s._pending_certs.size()));
            for (const auto& [slot, req] : s._pending_certs) {
                w.u8(slot).u8(static_cast<std::uint8_t>(req._role)).bytes(req._csr);
                w.u64(req._boot_id).u64(req._report_seq);
            }
            w.u32(static_cast<std::uint32_t>(s._certificates.size()));
            for (const auto& [slot, chain] : s._certificates) {
                w.u8(slot).bytes(chain);
            }
            w.u64(s._command_seq).u32(static_cast<std::uint32_t>(s._commands.size()));
            for (const auto& [seq, c] : s._commands) {
                w.u64(seq).u16(c._type).bytes(c._body).str(c._origin).u16(c._key_id);
                w.bytes(c._envelope);
            }
            w.u32(static_cast<std::uint32_t>(s._frames.size()));
            for (const auto& [key, f] : s._frames) {
                w.str(key).u16(f._type).u64(f._version).u16(f._key_id).bytes(f._payload);
            }
            w.u32(static_cast<std::uint32_t>(s._outcomes.size()));
            for (const auto& o : s._outcomes) {
                w.u64(o._seq).u16(o._type).u16(o._status).str(o._origin).bytes(o._payload);
            }
            w.u32(static_cast<std::uint32_t>(s._accepted_keys.size()));
            for (const auto k : s._accepted_keys) {
                w.u16(k);
            }
            w.u32(static_cast<std::uint32_t>(s._reservations.size()));
            for (const auto& [rid, res] : s._reservations) {
                w.str(rid).str(res._account).u64(res._vm_id).u32(res._vcpus).u32(res._pages_1g);
                w.u32(static_cast<std::uint32_t>(res._nic_functions.size()));
                for (const auto f : res._nic_functions) {
                    w.u16(f);
                }
            }
            w.bytes(s._identity).u32(static_cast<std::uint32_t>(s._service_vms.size()));
            for (const auto& [service, rep] : s._service_vms) {
                w.u8(service).bytes(rep);
            }
            w.u32(static_cast<std::uint32_t>(s._sanitized.size()));
            for (const auto& rep : s._sanitized) {
                w.bytes(rep);
            }
            w.boolean(s._admitted).u8(s._refused).u8(s._cordoned);
            // Version 6: the storage functions, then each reservation's, in
            // the order the reservations were written.
            w.u8(s._blk_slot).u16(s._blk_functions);
            for (const auto& [rid, res] : s._reservations) {
                w.u32(static_cast<std::uint32_t>(res._blk_functions.size()));
                for (const auto f : res._blk_functions) {
                    w.u16(f);
                }
            }
            // Version 7: each reservation's claimed volume functions.
            for (const auto& [rid, res] : s._reservations) {
                w.u32(static_cast<std::uint32_t>(res._volume_functions.size()));
                for (const auto& [volume, f] : res._volume_functions) {
                    w.u64(volume).u16(f);
                }
            }
        }
        detail::write_policy(w, _policy);
        w.u32(static_cast<std::uint32_t>(_policy_changes.size()));
        for (const auto& c : _policy_changes) {
            w.u64(c._index).i64(c._at_ms);
            detail::write_policy(w, c._from);
            detail::write_policy(w, c._to);
            w.str(c._origin).str(c._reason);
        }
        return w.take();
    }

    auto restore_from_snapshot(const std::vector<std::byte>& data, std::uint64_t index) -> void {
        codec::reader r(data);
        const auto version = r.u8();
        if (version < k_server_snapshot_oldest || version > k_server_snapshot_version) {
            throw ec2_codec_error("ec2 codec: unknown server group snapshot version");
        }
        std::map<std::uint64_t, server_record> servers;
        for (auto n = r.count(8); n > 0; --n) {
            server_record s;
            s._server_id = r.u64();
            s._domain = detail::read_domain(r);
            s._storage_addresses = detail::read_strings(r);
            s._nic_slot = r.u8();
            s._nic_functions = r.u16();
            s._status =
                r.enumeration<server_status>(static_cast<std::uint8_t>(server_status::lost));
            s._connected = r.boolean();
            s._boot_id = r.u64();
            s._last_report_seq = r.u64();
            s._last_seen_ms = r.i64();
            s._lost_at_ms = r.i64();
            s._inventory = r.bytes();
            s._inventory_boot_id = r.u64();
            s._reported_command_seq = r.u64();
            for (auto m = r.count(4); m > 0; --m) {
                s._reports.push_back(r.bytes());
            }
            s._reports_dropped = r.u64();
            s._malformed_reports = r.u64();
            s._expected = detail::read_expected(r);
            for (auto m = r.count(25); m > 0; --m) {
                finding f;
                f._kind = r.enumeration<finding_kind>(k_max_finding_kind);
                f._id = r.u64();
                f._reported = r.u64();
                f._expected = r.u64();
                s._findings.push_back(f);
            }
            if (r.boolean()) {
                transport_key_record k;
                k._kem = r.u16();
                const auto key = r.take(k._key.size());
                std::ranges::copy(key, k._key.begin());
                s._transport_key = k;
            }
            for (auto m = r.count(22); m > 0; --m) {
                const auto slot = r.u8();
                cert_request_record req;
                req._role = static_cast<ak::proto::StorageRole>(r.u8());
                req._csr = r.bytes();
                req._boot_id = r.u64();
                req._report_seq = r.u64();
                s._pending_certs[slot] = std::move(req);
            }
            for (auto m = r.count(5); m > 0; --m) {
                const auto slot = r.u8();
                s._certificates[slot] = r.bytes();
            }
            s._command_seq = r.u64();
            for (auto m = r.count(24); m > 0; --m) {
                const auto seq = r.u64();
                outbox_command c;
                c._type = r.u16();
                c._body = r.bytes();
                c._origin = r.str();
                c._key_id = r.u16();
                c._envelope = r.bytes();
                s._commands[seq] = std::move(c);
            }
            for (auto m = r.count(24); m > 0; --m) {
                auto key = r.str();
                outbox_frame f;
                f._type = r.u16();
                f._version = r.u64();
                f._key_id = r.u16();
                f._payload = r.bytes();
                s._frames[std::move(key)] = std::move(f);
            }
            for (auto m = r.count(20); m > 0; --m) {
                command_result o;
                o._seq = r.u64();
                o._type = r.u16();
                o._status = r.u16();
                o._origin = r.str();
                o._payload = r.bytes();
                s._outcomes.push_back(std::move(o));
            }
            for (auto m = r.count(2); m > 0; --m) {
                s._accepted_keys.insert(r.u16());
            }
            for (auto m = r.count(32); m > 0; --m) {
                auto id = r.str();
                reservation res;
                res._account = r.str();
                res._vm_id = r.u64();
                res._vcpus = r.u32();
                res._pages_1g = r.u32();
                for (auto f = r.count(2); f > 0; --f) {
                    res._nic_functions.push_back(r.u16());
                }
                s._reservations[std::move(id)] = std::move(res);
            }
            if (version >= 4) {
                s._identity = r.bytes();
                for (auto m = r.count(5); m > 0; --m) {
                    const auto service = r.u8();
                    s._service_vms[service] = r.bytes();
                }
                for (auto m = r.count(4); m > 0; --m) {
                    s._sanitized.push_back(r.bytes());
                }
            }
            if (version >= 5) {
                s._admitted = r.boolean();
                s._refused = r.u8();
                s._cordoned = r.u8();
                if (((s._refused | s._cordoned) &
                     ~(storage_mode_direct_drives | storage_mode_host_storage_vm)) != 0) {
                    throw ec2_codec_error("ec2 codec: unknown storage mode in a server record");
                }
            }
            if (version >= 6) {
                s._blk_slot = r.u8();
                s._blk_functions = r.u16();
                for (auto& [rid, res] : s._reservations) {
                    for (auto f = r.count(2); f > 0; --f) {
                        res._blk_functions.push_back(r.u16());
                    }
                }
            }
            if (version >= 7) {
                for (auto& [rid, res] : s._reservations) {
                    for (auto f = r.count(10); f > 0; --f) {
                        const auto volume = r.u64();
                        res._volume_functions[volume] = r.u16();
                    }
                }
            }
            const auto id = s._server_id;
            servers.emplace(id, std::move(s));
        }
        storage_policy policy;
        std::deque<storage_policy_change> changes;
        if (version >= 5) {
            policy = detail::read_policy(r);
            for (auto m = r.count(34); m > 0; --m) {
                storage_policy_change c;
                c._index = r.u64();
                c._at_ms = r.i64();
                c._from = detail::read_policy(r);
                c._to = detail::read_policy(r);
                c._origin = r.str();
                c._reason = r.str();
                changes.push_back(std::move(c));
            }
        }
        r.expect_end("server group snapshot");
        _servers = std::move(servers);
        _policy = policy;
        _policy_changes = std::move(changes);
        _last_applied = index;
    }

    [[nodiscard]] auto last_applied_index() const noexcept -> std::uint64_t {
        return _last_applied;
    }

    // ---- reads ---------------------------------------------------------------

    [[nodiscard]] auto server(std::uint64_t id) const -> const server_record* {
        const auto it = _servers.find(id);
        return it == _servers.end() ? nullptr : &it->second;
    }
    [[nodiscard]] auto servers() const -> const std::map<std::uint64_t, server_record>& {
        return _servers;
    }

    /// Whether a server is heard from now: connected and not silent for
    /// longer than `silence_ms` (Requirement 5.6). A server that is not is
    /// still `up` in its record; only its status checks change.
    [[nodiscard]] auto reachable(std::uint64_t id, std::int64_t now_ms,
                                 std::int64_t silence_ms) const -> bool {
        const auto* s = server(id);
        return s != nullptr && s->_status == server_status::up && s->_connected &&
               now_ms - s->_last_seen_ms <= silence_ms;
    }

    /// The decoded newest inventory, if any.
    [[nodiscard]] auto inventory(std::uint64_t id) const -> std::optional<ak::proto::Inventory> {
        const auto* s = server(id);
        if (s == nullptr || s->_inventory.empty()) {
            return std::nullopt;
        }
        auto rep = ak::proto::decode_report(s->_inventory);
        if (!rep) {
            return std::nullopt;
        }
        return std::get<ak::proto::Inventory>(rep->body);
    }

    /// The region's storage acceptance settings and their audited changes,
    /// oldest first (at most `k_max_policy_changes`).
    [[nodiscard]] auto storage_policy_now() const -> const storage_policy& { return _policy; }
    [[nodiscard]] auto storage_policy_changes() const -> const std::deque<storage_policy_change>& {
        return _policy_changes;
    }

    /// The decoded newest hardware identity helm reported, if any.
    [[nodiscard]] auto hardware_identity(std::uint64_t id) const
        -> std::optional<ak::proto::HardwareIdentity> {
        const auto* s = server(id);
        return s == nullptr ? std::nullopt : hardware_identity_of(*s);
    }

private:
    auto apply_one(const register_server_command& c) -> server_group_result {
        if (c._server_id == 0) {
            return {._status = server_group_status::invalid};
        }
        auto& s = _servers[c._server_id];
        s._server_id = c._server_id;
        s._domain = c._domain;
        s._storage_addresses = c._storage_addresses;
        s._nic_slot = c._nic_slot;
        s._nic_functions = c._nic_functions;
        s._blk_slot = c._blk_slot;
        s._blk_functions = c._blk_functions;
        return {};
    }

    auto apply_one(const link_up_command& c) -> server_group_result {
        auto* s = find(c._server_id);
        if (s == nullptr) {
            return {._status = server_group_status::unknown_server};
        }
        if (s->_status == server_status::lost) {
            return {._status = server_group_status::lost};
        }
        if (s->_refused != 0) {
            // Refused like an unknown server: the fleet closes the link.
            return {._status = server_group_status::refused};
        }
        s->_status = server_status::up;
        s->_connected = true;
        s->_last_seen_ms = std::max(s->_last_seen_ms, c._now_ms);
        if (c._boot_id != s->_boot_id) {
            // A new helm boot: its report sequence restarts.
            s->_boot_id = c._boot_id;
            s->_last_report_seq = 0;
        }
        return {._acked_seq = s->_last_report_seq};
    }

    auto apply_one(const link_down_command& c) -> server_group_result {
        auto* s = find(c._server_id);
        if (s == nullptr) {
            return {._status = server_group_status::unknown_server};
        }
        // A down from an older connection must not mark a newer one down.
        if (c._boot_id == s->_boot_id) {
            s->_connected = false;
        }
        return {};
    }

    auto apply_one(const submit_reports_command& c) -> server_group_result {
        auto* s = find(c._server_id);
        if (s == nullptr) {
            return {._status = server_group_status::unknown_server};
        }
        if (s->_status == server_status::lost) {
            return {._status = server_group_status::lost};
        }
        if (s->_refused != 0) {
            return {._status = server_group_status::refused, ._acked_seq = s->_last_report_seq};
        }
        if (c._boot_id != s->_boot_id) {
            s->_boot_id = c._boot_id;
            s->_last_report_seq = 0;
        }
        s->_last_seen_ms = std::max(s->_last_seen_ms, c._now_ms);
        server_group_result out;
        // Sequences kept elsewhere take their place in the order, contiguous
        // like recorded ones.
        std::size_t kept = 0;
        const auto absorb = [&] {
            while (kept < c._kept_elsewhere.size()) {
                const auto seq = c._kept_elsewhere[kept];
                if (seq <= s->_last_report_seq) {
                    ++out._duplicates;
                } else if (seq == s->_last_report_seq + 1) {
                    s->_last_report_seq = seq;
                    ++out._accepted;
                } else {
                    return;
                }
                ++kept;
            }
        };
        absorb();
        for (const auto& bytes : c._reports) {
            absorb();
            auto rep = ak::proto::decode_report(bytes);
            if (!rep) {
                // The fleet decoded it before submitting, so only a codec
                // disagreement gets here; count it and keep going.
                ++s->_malformed_reports;
                continue;
            }
            if (rep->server_id != c._server_id) {
                return {._status = server_group_status::wrong_server,
                        ._acked_seq = s->_last_report_seq};
            }
            if (rep->report_seq <= s->_last_report_seq) {
                ++out._duplicates;
                continue;
            }
            if (rep->report_seq != s->_last_report_seq + 1) {
                // A gap: an earlier report never committed (a proposal that
                // timed out, a batch lost with its connection). Acks are
                // cumulative, so accepting this one would let helm forget
                // the missing ones. Stop here; the fleet closes the link and
                // helm replays everything unacknowledged in order.
                break;
            }
            s->_last_report_seq = rep->report_seq;
            ++out._accepted;
            record(*s, *rep, bytes, out);
            if (s->_refused != 0) {
                // The identity just recorded shows a refused mode: keep it
                // (the status names why) and close the link.
                s->_connected = false;
                return {._status = server_group_status::refused,
                        ._acked_seq = s->_last_report_seq,
                        ._accepted = out._accepted,
                        ._duplicates = out._duplicates};
            }
        }
        absorb();
        out._acked_seq = s->_last_report_seq;
        return out;
    }

    auto record(server_record& s, const ak::proto::Report& rep, const std::vector<std::byte>& bytes,
                server_group_result& out) -> void {
        namespace p = ak::proto;
        if (const auto* inv = std::get_if<p::Inventory>(&rep.body)) {
            s._inventory = bytes;
            s._inventory_boot_id = inv->boot_id;
            s._reported_command_seq = inv->last_command_seq;
            s._reports.clear();
            s._findings = reconcile(s._expected, *inv);
            out._findings = static_cast<std::uint32_t>(s._findings.size());
            // hull ran every signed command up to last_command_seq; one
            // whose outcome never came (helm restarted) is closed here.
            while (!s._commands.empty() && s._commands.begin()->first <= inv->last_command_seq &&
                   !s._commands.begin()->second._envelope.empty()) {
                auto node = s._commands.extract(s._commands.begin());
                close_command(s, node.key(), node.mapped(), k_outcome_unreported, {});
            }
            return;
        }
        if (const auto* o = std::get_if<p::CommandOutcome>(&rep.body)) {
            if (const auto it = s._commands.find(o->in_reply_to);
                it != s._commands.end() && !it->second._envelope.empty()) {
                const auto st = o->status;
                if (st != p::CommandStatus::bad_signature && st != p::CommandStatus::malformed &&
                    st != p::CommandStatus::wrong_server) {
                    s._accepted_keys.insert(it->second._key_id);
                }
                auto node = s._commands.extract(it);
                close_command(s, node.key(), node.mapped(), static_cast<std::uint16_t>(st),
                              o->payload);
            }
        }
        if (std::holds_alternative<p::HardwareIdentity>(rep.body)) {
            s._identity = bytes;
            admit(s);
        } else if (const auto* vm = std::get_if<p::ServiceVmStateReport>(&rep.body)) {
            s._service_vms[static_cast<std::uint8_t>(vm->service)] = bytes;
        } else if (std::holds_alternative<p::DriveSanitizedReport>(rep.body)) {
            s._sanitized.push_back(bytes);
            while (s._sanitized.size() > k_max_sanitized) {
                s._sanitized.pop_front();
            }
        }
        if (const auto* e = std::get_if<p::Enrollment>(&rep.body)) {
            s._transport_key = transport_key_record{._kem = e->kem, ._key = e->transport_key};
        } else if (const auto* cr = std::get_if<p::CertRequest>(&rep.body)) {
            s._pending_certs[cr->slot] = cert_request_record{._role = cr->role,
                                                             ._csr = cr->csr,
                                                             ._boot_id = s._boot_id,
                                                             ._report_seq = rep.report_seq};
        }
        s._reports.push_back(bytes);
        while (s._reports.size() > k_max_reports) {
            s._reports.pop_front();
            ++s._reports_dropped;
        }
    }

    /// Judges a server against the storage policy (once one is set).
    auto admit(server_record& s) const -> void {
        if (!_policy._set) {
            return;
        }
        const auto id = hardware_identity_of(s);
        const auto modes = id ? storage_modes_of(*id) : std::uint8_t{0};
        const auto refused = static_cast<std::uint8_t>(modes & ~_policy.accepted());
        if (s._admitted) {
            s._refused = 0;
            s._cordoned = refused;
            return;
        }
        s._refused = refused;
        s._cordoned = 0;
        if (refused == 0 && id) {
            s._admitted = true;
        }
    }

    auto apply_one(const set_storage_policy_command& c) -> server_group_result {
        const storage_policy to{._accept_direct_drives = c._accept_direct_drives,
                                ._accept_host_storage_vm = c._accept_host_storage_vm,
                                ._set = true};
        if (to == _policy) {
            return {};
        }
        if (!_policy._set) {
            // The first policy: every server already in service is
            // admitted, so it is cordoned, not cut off.
            for (auto& [id, s] : _servers) {
                s._admitted = s._admitted || !s._identity.empty() || !s._inventory.empty() ||
                              !s._reservations.empty();
            }
        }
        _policy_changes.push_back({._index = _last_applied,
                                   ._at_ms = c._now_ms,
                                   ._from = _policy,
                                   ._to = to,
                                   ._origin = c._origin,
                                   ._reason = c._reason});
        while (_policy_changes.size() > k_max_policy_changes) {
            _policy_changes.pop_front();
        }
        _policy = to;
        server_group_result out;
        for (auto& [id, s] : _servers) {
            admit(s);
            out._findings += (s._refused | s._cordoned) != 0 ? 1U : 0U;
        }
        return out;
    }

    auto apply_one(const declare_lost_command& c) -> server_group_result {
        auto* s = find(c._server_id);
        if (s == nullptr) {
            return {._status = server_group_status::unknown_server};
        }
        if (s->_status != server_status::lost) {
            s->_status = server_status::lost;
            s->_connected = false;
            s->_lost_at_ms = c._now_ms;
        }
        return {};
    }

    auto apply_one(const reinstate_command& c) -> server_group_result {
        auto* s = find(c._server_id);
        if (s == nullptr) {
            return {._status = server_group_status::unknown_server};
        }
        if (s->_status == server_status::lost) {
            s->_status = server_status::registered;
            s->_lost_at_ms = 0;
        }
        return {};
    }

    auto apply_one(const record_certificate_command& c) -> server_group_result {
        auto* s = find(c._server_id);
        if (s == nullptr) {
            return {._status = server_group_status::unknown_server};
        }
        const auto it = s->_pending_certs.find(c._slot);
        if (it == s->_pending_certs.end() || it->second._report_seq != c._report_seq) {
            // A newer request replaced the one this answers, or another
            // leader already answered it.
            return {._status = server_group_status::stale};
        }
        s->_pending_certs.erase(it);
        if (!c._chain.empty()) {
            s->_certificates[c._slot] = c._chain;
        }
        return {};
    }

    auto apply_one(const set_expected_command& c) -> server_group_result {
        auto* s = find(c._server_id);
        if (s == nullptr) {
            return {._status = server_group_status::unknown_server};
        }
        s->_expected = c._expected;
        // Judge the newest inventory against the new expectation, so a
        // finding never outlives the change that resolved it.
        if (!s->_inventory.empty()) {
            if (auto rep = ak::proto::decode_report(s->_inventory)) {
                s->_findings = reconcile(s->_expected, std::get<ak::proto::Inventory>(rep->body));
            }
        }
        return {._findings = static_cast<std::uint32_t>(s->_findings.size())};
    }

    static auto close_command(server_record& s, std::uint64_t seq, const outbox_command& c,
                              std::uint16_t status, const std::vector<std::byte>& payload) -> void {
        s._outcomes.push_back(command_result{._seq = seq,
                                             ._type = c._type,
                                             ._status = status,
                                             ._origin = c._origin,
                                             ._payload = payload});
        while (s._outcomes.size() > k_max_outcomes) {
            s._outcomes.pop_front();
        }
    }

    auto apply_one(const record_command_command& c) -> server_group_result {
        auto* s = find(c._server_id);
        if (s == nullptr) {
            return {._status = server_group_status::unknown_server};
        }
        if (s->_status == server_status::lost) {
            return {._status = server_group_status::lost};
        }
        if (c._type == 0 || c._body.size() > ak::helm::mailbox::max_body) {
            return {._status = server_group_status::invalid};
        }
        if (c._type == k_host_power_command && !decode_host_power_body(c._body)) {
            return {._status = server_group_status::invalid};
        }
        if (!c._origin.empty()) {
            for (const auto& [seq, cmd] : s->_commands) {
                if (cmd._origin == c._origin) {
                    return {._seq = seq};
                }
            }
            for (const auto& o : s->_outcomes) {
                if (o._origin == c._origin) {
                    return {._seq = o._seq};
                }
            }
        }
        // A new sanitize of a service VM starts its results afresh, so a
        // reader never takes an earlier sanitize's result for this one:
        // hull runs commands in order and reports each drive after.
        if (c._type == static_cast<std::uint16_t>(ak::helm::mailbox::Type::service_vm) &&
            c._body.size() == ak::helm::mailbox::service_vm_body_len &&
            c._body[0] == static_cast<std::byte>(ak::helm::mailbox::ServiceVmOp::sanitize)) {
            const auto service = static_cast<ak::proto::ServiceKind>(c._body[1]);
            std::erase_if(s->_sanitized, [service](const std::vector<std::byte>& bytes) {
                const auto rep = ak::proto::decode_report(bytes);
                return !rep ||
                       std::get<ak::proto::DriveSanitizedReport>(rep->body).service == service;
            });
        }
        // Requirement 5.5: never below what hull already ran.
        const auto seq = std::max(s->_command_seq, s->_reported_command_seq) + 1;
        s->_command_seq = seq;
        s->_commands[seq] =
            outbox_command{._type = c._type, ._body = c._body, ._origin = c._origin};
        return {._seq = seq};
    }

    auto apply_one(const store_envelope_command& c) -> server_group_result {
        namespace mb = ak::helm::mailbox;
        auto* s = find(c._server_id);
        if (s == nullptr) {
            return {._status = server_group_status::unknown_server};
        }
        const auto it = s->_commands.find(c._seq);
        if (it == s->_commands.end()) {
            return {._status = server_group_status::stale};  // closed, or never recorded
        }
        if (!it->second._envelope.empty()) {
            // Signed already (another leader got there first). Ed25519 is
            // deterministic, so the same key gives the same bytes.
            return {._status = it->second._envelope == c._envelope ? server_group_status::ok
                                                                   : server_group_status::stale,
                    ._seq = c._seq};
        }
        if (it->second._type == k_host_power_command) {
            // A HostPower frame: this server, sequence number, key, action
            // and force. Like an envelope, its signature is the signer's
            // check (checked_sign) and helm's.
            const auto p = ak::proto::decode_host_power(c._envelope);
            const auto want = decode_host_power_body(it->second._body);
            if (!p || !want || p->server_id != c._server_id || p->seq != c._seq ||
                p->key_id != c._key_id || p->action != want->first || p->force != want->second) {
                return {._status = server_group_status::mismatch};
            }
            it->second._key_id = c._key_id;
            it->second._envelope = c._envelope;
            return {._seq = c._seq};
        }
        // The envelope must be exactly the recorded command: this server,
        // this sequence number, type, key and body.
        const auto env = ak::proto::decode_envelope(c._envelope);
        if (!env || env->server_id != c._server_id || env->key_id != c._key_id) {
            return {._status = server_group_status::mismatch};
        }
        const auto msg = mb::decode(env->slot);
        if (!msg || msg->header.seq != c._seq || msg->header.server_id != c._server_id ||
            msg->header.key_id != c._key_id ||
            static_cast<std::uint16_t>(msg->header.type) != it->second._type ||
            !std::ranges::equal(msg->body_bytes(), it->second._body)) {
            return {._status = server_group_status::mismatch};
        }
        it->second._key_id = c._key_id;
        it->second._envelope = c._envelope;
        return {._seq = c._seq};
    }

    auto apply_one(const store_frame_command& c) -> server_group_result {
        auto* s = find(c._server_id);
        if (s == nullptr) {
            return {._status = server_group_status::unknown_server};
        }
        if (c._key.empty() || c._payload.empty() || c._version == 0) {
            return {._status = server_group_status::invalid};
        }
        auto& f = s->_frames[c._key];
        if (f._version >= c._version) {
            return {._status = f._version == c._version && f._payload == c._payload
                                   ? server_group_status::ok
                                   : server_group_status::stale};
        }
        f = outbox_frame{
            ._type = c._type, ._version = c._version, ._key_id = c._key_id, ._payload = c._payload};
        return {};
    }

    auto apply_one(const reserve_command& c) -> server_group_result {
        auto* s = find(c._server_id);
        if (s == nullptr) {
            return {._status = server_group_status::unknown_server};
        }
        if (c._id.empty() || c._vm_id == 0) {
            return {._status = server_group_status::invalid};
        }
        if (s->_reservations.contains(c._id)) {
            return {};  // a retried step
        }
        if (s->_status == server_status::lost) {
            return {._status = server_group_status::lost};
        }
        const auto cap = capacity_of(*s);
        if (cap._free_cores < c._vcpus || cap._free_pages_1g < c._pages_1g ||
            cap._free_nics < c._nics || cap._free_blks < c._blks) {
            return {._status = server_group_status::insufficient};
        }
        std::set<std::uint16_t> held;
        std::set<std::uint16_t> held_blk;
        for (const auto& [id, r] : s->_reservations) {
            held.insert(r._nic_functions.begin(), r._nic_functions.end());
            held_blk.insert(r._blk_functions.begin(), r._blk_functions.end());
            for (const auto& [v, f] : r._volume_functions) {
                held_blk.insert(f);
            }
        }
        reservation r{._account = c._account,
                      ._vm_id = c._vm_id,
                      ._vcpus = c._vcpus,
                      ._pages_1g = c._pages_1g};
        for (std::uint16_t f = 0; f < s->_nic_functions && r._nic_functions.size() < c._nics; ++f) {
            if (!held.contains(f)) {
                r._nic_functions.push_back(f);
            }
        }
        for (std::uint16_t f = 0; f < s->_blk_functions && r._blk_functions.size() < c._blks; ++f) {
            if (!held_blk.contains(f)) {
                r._blk_functions.push_back(f);
            }
        }
        s->_reservations[c._id] = std::move(r);
        // Something was placed here: the server is in service, so a mode
        // it shows later cordons it rather than cutting it off.
        s->_admitted = true;
        return {};
    }

    auto apply_one(const drop_frames_command& c) -> server_group_result {
        auto* s = find(c._server_id);
        if (s == nullptr) {
            return {._status = server_group_status::unknown_server};
        }
        if (c._prefix.empty()) {
            return {._status = server_group_status::invalid};
        }
        std::erase_if(s->_frames, [&](const auto& kv) { return kv.first.starts_with(c._prefix); });
        return {};
    }

    auto apply_one(const claim_blk_command& c) -> server_group_result {
        auto* s = find(c._server_id);
        if (s == nullptr) {
            return {._status = server_group_status::unknown_server};
        }
        const auto it = s->_reservations.find(c._id);
        if (it == s->_reservations.end() || c._volume == 0) {
            return {._status = server_group_status::invalid};
        }
        if (it->second._volume_functions.contains(c._volume)) {
            return {};  // a retried step
        }
        if (s->_status == server_status::lost) {
            return {._status = server_group_status::lost};
        }
        std::set<std::uint16_t> held;
        for (const auto& [id, r] : s->_reservations) {
            held.insert(r._blk_functions.begin(), r._blk_functions.end());
            for (const auto& [v, f] : r._volume_functions) {
                held.insert(f);
            }
        }
        for (std::uint16_t f = 0; f < s->_blk_functions; ++f) {
            if (!held.contains(f)) {
                it->second._volume_functions[c._volume] = f;
                return {};
            }
        }
        return {._status = server_group_status::insufficient};
    }

    auto apply_one(const free_blk_command& c) -> server_group_result {
        auto* s = find(c._server_id);
        if (s == nullptr) {
            return {._status = server_group_status::unknown_server};
        }
        if (const auto it = s->_reservations.find(c._id); it != s->_reservations.end()) {
            it->second._volume_functions.erase(c._volume);
        }
        return {};
    }

    auto apply_one(const release_command& c) -> server_group_result {
        auto* s = find(c._server_id);
        if (s == nullptr) {
            return {._status = server_group_status::unknown_server};
        }
        s->_reservations.erase(c._id);
        return {};
    }

    auto find(std::uint64_t id) -> server_record* {
        const auto it = _servers.find(id);
        return it == _servers.end() ? nullptr : &it->second;
    }

    std::map<std::uint64_t, server_record> _servers{};
    storage_policy _policy{};
    std::deque<storage_policy_change> _policy_changes{};
    std::uint64_t _last_applied = 0;
};

}  // namespace kythira::ec2
