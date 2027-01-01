// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file registry.hpp
/// @brief The host registry: host, image, boot-node, rack and unclaimed
///        records, the lifecycle state machine, the never-reused `host_id`
///        allocator, event history and tombstones
///        (.kiro/specs/metal-host-lifecycle/ tasks 2 and 2b, Requirements
///        1.1-1.7).
///
/// One `registry_state_machine` is the data layer's replicated state. It
/// satisfies `kythira::state_machine`: the registry is small (a few KB per
/// host, a few thousand hosts per AZ), so it moves as one byte buffer on
/// every snapshot. Design "State and layout" names four prefixes; they are
/// the snapshot's four sections here, and all of them live in the one
/// registry group until one group stops sufficing (see design.md).
///
/// ### What `apply` enforces
///
/// - **States and transitions** (Requirement 1.2-1.3): `allowed_transition`
///   is the whole table. A transition command names the state it expects
///   the host to be in, so a command that raced another, or a step resumed
///   by a new leader after its transition already committed, is refused
///   with `wrong_state` rather than moving the host twice.
/// - **`host_id`** (Requirement 1.4): from a counter that only grows, kept
///   in the snapshot; a retired host keeps its id as a tombstone and the
///   same machine registered again gets a new one (Requirement 1.6). For an
///   antikythera host the id is also its `server_id`.
/// - **Identity**: no two hosts that are not retired share an EK hash, a
///   MAC address or a serial number.
/// - **History** (Requirement 1.1): every change appends an event naming
///   the actor, the states and a reason. Power credentials are opaque KMS
///   ciphertext here (Requirement 2.5); an event says only that they were
///   replaced, never what they are.
/// - **Client tokens** (Requirement 2.3): a mutating command may carry a
///   token; a retry with the same token and the same command answers the
///   first result without applying again, and the same token on a
///   different command is refused. Tokens last 24 hours.
///
/// Commits before side effects (Requirement 1.5) is the workflow engine's
/// rule (task 4): it proposes a transition, waits for it to commit, and
/// only then acts. This state machine makes that safe to resume: the
/// command a resumed step re-proposes either applies once or answers what
/// it answered the first time.
///
/// `apply` reads no clock: the leader stamps `now_ms` into every command,
/// and the registry's clock is the largest stamp it has applied, so events
/// stay in order across a leader whose clock is behind. Decoding failures
/// answer `invalid` and change nothing.

#include <kythira/metal/enrollment.hpp>
#include <kythira/metal/host_checks.hpp>
#include <kythira/metal/wipe_report.hpp>
#include <kythira/metal/registry_codec.hpp>
#include <kythira/metal/service_layout.hpp>
#include <kythira/metal/tpm2_crypto.hpp>

#include <raft/recovery_mode.hpp>
#include <raft/types.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

namespace kythira::metal {

// ---- states and transitions -------------------------------------------------

/// Requirement 1.2. The provisioning path is in declaration order.
enum class host_state : std::uint8_t {
    registered = 1,
    discovered,
    booting,
    enrolling,
    checking,
    ready,
    in_service,
    cordoned,
    draining,
    drained,
    wiping,
    retired,
    failed,
    lost,
};
inline constexpr std::uint8_t first_host_state = 1;
inline constexpr std::uint8_t last_host_state = static_cast<std::uint8_t>(host_state::lost);

[[nodiscard]] constexpr auto to_string(host_state s) noexcept -> std::string_view {
    switch (s) {
        case host_state::registered:
            return "registered";
        case host_state::discovered:
            return "discovered";
        case host_state::booting:
            return "booting";
        case host_state::enrolling:
            return "enrolling";
        case host_state::checking:
            return "checking";
        case host_state::ready:
            return "ready";
        case host_state::in_service:
            return "in_service";
        case host_state::cordoned:
            return "cordoned";
        case host_state::draining:
            return "draining";
        case host_state::drained:
            return "drained";
        case host_state::wiping:
            return "wiping";
        case host_state::retired:
            return "retired";
        case host_state::failed:
            return "failed";
        case host_state::lost:
            return "lost";
    }
    return "unknown";
}

/// Every state, in declaration order.
[[nodiscard]] constexpr auto all_host_states() noexcept -> std::array<host_state, last_host_state> {
    std::array<host_state, last_host_state> out{};
    for (std::uint8_t i = 0; i < last_host_state; ++i) {
        out[i] = static_cast<host_state>(first_host_state + i);
    }
    return out;
}

/// The states "after `enrolling`" that an operator may declare `lost`
/// from (Requirement 1.3): the host has held a certificate.
[[nodiscard]] constexpr auto may_be_lost_from(host_state s) noexcept -> bool {
    switch (s) {
        case host_state::checking:
        case host_state::ready:
        case host_state::in_service:
        case host_state::cordoned:
        case host_state::draining:
        case host_state::drained:
        case host_state::wiping:
            return true;
        default:
            return false;
    }
}

/// The states that hold the certificate an enrollment issued, in which a
/// host renews and may enroll again without leaving its state
/// (az-cold-start Requirement 9.2): after a power loss it boots, quotes
/// and is issued a new certificate while staying, say, `in_service`.
[[nodiscard]] constexpr auto holds_certificate(host_state s) noexcept -> bool {
    switch (s) {
        case host_state::checking:
        case host_state::ready:
        case host_state::in_service:
        case host_state::cordoned:
        case host_state::draining:
        case host_state::drained:
            return true;
        default:
            return false;
    }
}

/// Requirement 1.3, the whole table. `failed_from` is the state a `failed`
/// host failed from; it is ignored for any other `from`.
///
/// - the provisioning path `registered → discovered → booting → enrolling →
///   checking → ready → in_service`;
/// - `in_service ⇄ cordoned`; `cordoned → draining → drained`;
/// - `drained → booting` (reprovision) and `drained → wiping → retired`;
///   `wiping → booting` for a role change (task 13), which wipes the data
///   drives before the host boots its new role;
/// - any state but `retired` and `failed` to `failed`, and `failed` back to
///   `failed_from` on retry;
/// - a state after `enrolling` to `lost` (also a `failed` host that failed
///   from one), and `lost → retired`.
[[nodiscard]] constexpr auto allowed_transition(
    host_state from, host_state to, host_state failed_from = host_state::failed) noexcept -> bool {
    using enum host_state;
    if (to == failed) {
        return from != retired && from != failed;
    }
    if (from == failed) {
        return failed_from != failed &&
               (to == failed_from || (to == lost && may_be_lost_from(failed_from)));
    }
    if (to == lost) {
        return may_be_lost_from(from);
    }
    switch (from) {
        case registered:
            return to == discovered;
        case discovered:
            return to == booting;
        case booting:
            return to == enrolling;
        case enrolling:
            return to == checking;
        case checking:
            return to == ready;
        case ready:
            return to == in_service;
        case in_service:
            return to == cordoned;
        case cordoned:
            return to == in_service || to == draining;
        case draining:
            return to == drained;
        case drained:
            return to == booting || to == wiping;
        case wiping:
            return to == retired || to == booting;
        case lost:
            return to == retired;
        case retired:
        case failed:
            return false;
    }
    return false;
}

// ---- hardware, roles and drivers --------------------------------------------

/// A fact about the hardware (requirements glossary).
enum class host_class : std::uint8_t {
    storage = 1,  ///< has local data drives
    diskless,
};

/// What the host does in service.
enum class host_role : std::uint8_t {
    khold = 1,
    s3_storage,
    vm_host,
};

/// What a role asks of a host before `ready` (Requirement 7.2). A `khold`
/// host needs a 25 GbE storage link (the test hardware's); an `s3_storage`
/// host the 1 GbE floor; a `vm_host` the IOMMU and Secure Boot on, and
/// two CPUs and 4 GiB kept for helm and the host's boards before any
/// service VM is placed.
[[nodiscard]] constexpr auto role_minimums(host_role r) noexcept -> check_minimums {
    switch (r) {
        case host_role::khold:
            return {.storage_link_mbps = service_link_minimum(service_kind::khold)};
        case host_role::s3_storage:
            return {.storage_link_mbps = service_link_minimum(service_kind::s3_storage)};
        case host_role::vm_host:
            return {.iommu = true,
                    .secure_boot = true,
                    .reserved_cpus = 2,
                    .reserved_memory_mib = 4096};
    }
    return {};
}

enum class power_driver : std::uint8_t {
    helm = 1,
    redfish,
    ipmi,
    manual,
    simulated,
};

[[nodiscard]] constexpr auto to_string(host_class c) noexcept -> std::string_view {
    return c == host_class::storage ? "storage" : "diskless";
}
[[nodiscard]] constexpr auto to_string(host_role r) noexcept -> std::string_view {
    switch (r) {
        case host_role::khold:
            return "khold";
        case host_role::s3_storage:
            return "s3_storage";
        case host_role::vm_host:
            return "vm_host";
    }
    return "unknown";
}
[[nodiscard]] constexpr auto to_string(host_kind k) noexcept -> std::string_view {
    return k == host_kind::antikythera ? "antikythera" : "linux";
}

// ---- power-on policy (az-cold-start) ------------------------------------------

/// What a host does by itself when mains power returns after a loss
/// (.kiro/specs/az-cold-start/ Requirement 5.3): the BMC's power-restore
/// setting, Redfish `PowerRestorePolicy` and IPMI `chassis policy`.
enum class power_restore : std::uint8_t {
    always_on = 1,
    always_off,
    last_state,
};

[[nodiscard]] constexpr auto to_string(power_restore r) noexcept -> std::string_view {
    switch (r) {
        case power_restore::always_on:
            return "always_on";
        case power_restore::always_off:
            return "always_off";
        case power_restore::last_state:
            return "last_state";
    }
    return "unknown";
}

/// A host's power-on policy as its BMC is to hold it (az-cold-start
/// Requirements 5.2-5.3): what it does when power returns, and how long it
/// waits first. The wait is whole seconds (`tier_delay[tier] + slot ×
/// slot_interval + jitter`, worked out by the registry, task 2), since
/// that is what BMCs keep.
struct power_on_policy {
    power_restore restore = power_restore::always_on;
    std::uint32_t delay_s = 0;

    friend auto operator==(const power_on_policy&, const power_on_policy&) -> bool = default;
};

/// What a BMC holds, as read back from it: nothing for a setting the BMC
/// does not expose. A `delay_s` of nothing means the BMC has no delayed
/// power-on at all, so a host that should wait powers on at once.
struct power_policy_state {
    std::optional<power_restore> restore;
    std::optional<std::uint32_t> delay_s;

    friend auto operator==(const power_policy_state&, const power_policy_state&) -> bool = default;
};

/// Why what the BMC holds does not carry out `want`, or nothing
/// (az-cold-start Requirement 5.7, the settings check): a power-restore
/// setting other than the one asked for, or a host that should wait and
/// whose BMC restores power at once or after another delay. A BMC with no
/// delay is no fault when the policy asks for none.
[[nodiscard]] inline auto power_policy_fault(const power_on_policy& want,
                                             const power_policy_state& got)
    -> std::optional<std::string> {
    if (!got.restore) {
        return "the BMC exposes no power-restore setting";
    }
    if (*got.restore != want.restore) {
        return "the BMC restores power " + std::string(to_string(*got.restore)) + ", not " +
               std::string(to_string(want.restore));
    }
    if (want.restore == power_restore::always_off) {
        return std::nullopt;  // nothing powers on by itself, so no delay matters
    }
    const auto delay = got.delay_s.value_or(0);
    if (delay != want.delay_s) {
        if (!got.delay_s) {
            return "the BMC has no delayed power-on: the host powers on at once, not after " +
                   std::to_string(want.delay_s) + " s";
        }
        return "the BMC waits " + std::to_string(delay) + " s before powering on, not " +
               std::to_string(want.delay_s) + " s";
    }
    return std::nullopt;
}

/// A host's place in the zone's power-on order (az-cold-start task 2,
/// Requirements 5.1, 5.2 and 5.5). The tier is the cold-start graph's
/// (0 bootstrap, 1 storage, 2 the rest of the control plane, 3
/// customers); the power domain is the host's own when set, else its
/// rack's; the inrush is the operator's measured or rated figure, in
/// watts, 0 for none known. The slot is not kept: the registry works it
/// out from these (`registry_state_machine::power_on_slot`).
struct host_power_on {
    std::uint8_t tier = 3;
    std::string power_domain;
    std::uint32_t inrush_w = 0;

    friend auto operator==(const host_power_on&, const host_power_on&) -> bool = default;
};

inline constexpr std::uint8_t max_power_on_tier = 3;
/// The largest inrush the registry takes for one host.
inline constexpr std::uint32_t max_inrush_w = 1'000'000;
/// The most hosts a power domain may start in one slot.
inline constexpr std::uint32_t max_hosts_per_slot = 1024;

/// Requirement 5.2's defaults: tier delays 0, 60, 180 and 300 s, a slot
/// every 5 s, jitter 0-2 s, and at most 4 hosts per slot (5.1). The
/// jitter is whole seconds, as the delay a BMC keeps is, and drawn from
/// the host id, so every replica works out the same delay and it never
/// changes under a host; it stays below the slot interval, so slots never
/// overlap.
struct power_on_timing {
    std::array<std::uint32_t, max_power_on_tier + 1> tier_delay_s{0, 60, 180, 300};
    std::uint32_t slot_interval_s = 5;
    std::uint32_t jitter_max_s = 2;
    std::uint32_t hosts_per_slot = 4;
};
inline constexpr power_on_timing default_power_on_timing{};

/// A new host's tier from its role: storage hosts are tier 1, `vm_host`
/// tier 3. The operator moves a host to tier 0 (pinned instances, the
/// bootstrap khold nodes) or 2.
[[nodiscard]] constexpr auto default_power_on_tier(host_role r) noexcept -> std::uint8_t {
    return r == host_role::vm_host ? 3 : 1;
}

/// The host's jitter, whole seconds from 0 to `jitter_max_s`.
[[nodiscard]] constexpr auto power_on_jitter_s(std::uint64_t host_id,
                                               const power_on_timing& t = default_power_on_timing)
    -> std::uint32_t {
    // splitmix64's finaliser, so neighbouring ids spread.
    std::uint64_t z = host_id + 0x9e3779b97f4a7c15ULL;
    z = (z ^ (z >> 30U)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27U)) * 0x94d049bb133111ebULL;
    z ^= z >> 31U;
    return static_cast<std::uint32_t>(z % (static_cast<std::uint64_t>(t.jitter_max_s) + 1));
}

/// Requirement 5.5: a power domain's budget, and how many hosts it starts
/// per slot. A domain hosts name without a record has no budget and the
/// default slot size.
struct power_domain_record {
    std::string id;
    /// Watts that may start at once (one slot); 0 for no budget.
    std::uint32_t budget_w = 0;
    /// Hosts per slot; 0 for the default (4).
    std::uint32_t hosts_per_slot = 0;
    std::uint64_t version = 0;
    std::int64_t created_ms = 0;

    friend auto operator==(const power_domain_record&, const power_domain_record&)
        -> bool = default;
};

/// What a host's BMC was last set to and read back (Requirements 5.6 and
/// 5.7), or the driver's error.
struct power_policy_report {
    power_on_policy policy;
    std::optional<power_policy_state> state;
    std::string error;
    /// The registry clock of the newest report, a re-check included.
    std::int64_t at_ms = 0;

    /// Why the BMC does not carry out `policy`, or nothing.
    [[nodiscard]] auto fault() const -> std::optional<std::string> {
        if (!error.empty()) {
            return error;
        }
        if (!state) {
            return "the BMC was not read";
        }
        return power_policy_fault(policy, *state);
    }
    [[nodiscard]] auto same_facts(const power_policy_report& o) const -> bool {
        return policy == o.policy && state == o.state && error == o.error;
    }

    friend auto operator==(const power_policy_report&, const power_policy_report&)
        -> bool = default;
};

/// Where an antikythera host's helm keeps its keys (task 21, Requirement
/// 6.7), from the host's hardware identity: `none` for a card or
/// backplane (helm off the host), else what helm in KVM guests on the
/// host itself (profile `kvm`) uses: the host's TPM through hull's proxy,
/// or software. The values are antikythera's `KeyCustody` plus 0.
enum class key_custody : std::uint8_t {
    none = 0,
    tpm = 1,
    software = 2,
};

[[nodiscard]] constexpr auto to_string(key_custody k) noexcept -> std::string_view {
    switch (k) {
        case key_custody::none:
            return "none";
        case key_custody::tpm:
            return "tpm";
        case key_custody::software:
            return "software";
    }
    return "unknown";
}

[[nodiscard]] inline auto parse_key_custody(std::string_view s) -> std::optional<key_custody> {
    for (const auto k : {key_custody::none, key_custody::tpm, key_custody::software}) {
        if (s == to_string(k)) {
            return k;
        }
    }
    return std::nullopt;
}

[[nodiscard]] constexpr auto to_string(trust t) noexcept -> std::string_view {
    switch (t) {
        case trust::none:
            return "none";
        case trust::tpm:
            return "tpm";
        case trust::window:
            return "window";
        case trust::hosted_tpm:
            return "hosted_tpm";
        case trust::hosted_software:
            return "hosted_software";
    }
    return "unknown";
}

/// The trust an enrollment earns (Requirements 6.2, 6.7): by a TPM quote
/// (`by_tpm`) or through a window, as the host's custody qualifies it.
[[nodiscard]] constexpr auto enrolled_trust(key_custody custody, bool by_tpm) noexcept -> trust {
    if (by_tpm) {
        return custody == key_custody::tpm ? trust::hosted_tpm : trust::tpm;
    }
    return custody == key_custody::software ? trust::hosted_software : trust::window;
}
[[nodiscard]] constexpr auto to_string(power_driver d) noexcept -> std::string_view {
    switch (d) {
        case power_driver::helm:
            return "helm";
        case power_driver::redfish:
            return "redfish";
        case power_driver::ipmi:
            return "ipmi";
        case power_driver::manual:
            return "manual";
        case power_driver::simulated:
            return "simulated";
    }
    return "unknown";
}

/// Why a class, role and kind cannot go together, or nothing. A diskless
/// host can only be a `vm_host`; a `vm_host` is always `antikythera`.
[[nodiscard]] inline auto placement_fault(host_class c, host_role r, host_kind k)
    -> std::optional<std::string> {
    if (c == host_class::diskless && r != host_role::vm_host) {
        return "a diskless host can only be a vm_host";
    }
    if (r == host_role::vm_host && k != host_kind::antikythera) {
        return "a vm_host is always antikythera";
    }
    return std::nullopt;
}

/// `s` as a canonical MAC address (`aa:bb:cc:dd:ee:ff`, lower case), from
/// six hex pairs separated by `:` or `-`; nothing when it is not one.
[[nodiscard]] inline auto canonical_mac(std::string_view s) -> std::optional<std::string> {
    if (s.size() != 17) {
        return std::nullopt;
    }
    std::string out;
    out.reserve(17);
    for (std::size_t i = 0; i < 17; ++i) {
        const char c = s[i];
        if (i % 3 == 2) {
            if (c != ':' && c != '-') {
                return std::nullopt;
            }
            out.push_back(':');
        } else if ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
            out.push_back(c);
        } else if (c >= 'A' && c <= 'F') {
            out.push_back(static_cast<char>(c - 'A' + 'a'));
        } else {
            return std::nullopt;
        }
    }
    return out;
}

// ---- records ----------------------------------------------------------------

/// The power driver and its settings. `credentials` is KMS ciphertext
/// that only the boot node driving the host decrypts (Requirement 2.5).
struct power_settings {
    power_driver driver = power_driver::manual;
    /// The BMC's URL or address (`redfish`, `ipmi`); empty otherwise.
    std::string address;
    bytes credentials;
    /// SHA-256 of the BMC's certificate, pinned at registration
    /// (`redfish`, design "Power drivers run on the boot node").
    bytes certificate_pin;

    friend auto operator==(const power_settings&, const power_settings&) -> bool = default;
};

/// Why `p` is not usable for a host of kind `k`, or nothing.
[[nodiscard]] inline auto power_fault(const power_settings& p, host_kind k)
    -> std::optional<std::string> {
    switch (p.driver) {
        case power_driver::helm:
            if (k != host_kind::antikythera) {
                return "the helm driver needs an antikythera host";
            }
            break;
        case power_driver::redfish:
            if (p.address.empty() || p.certificate_pin.size() != 32) {
                return "redfish needs an address and the BMC certificate's SHA-256";
            }
            break;
        case power_driver::ipmi:
            if (p.address.empty() || p.credentials.empty()) {
                return "ipmi needs an address and credentials";
            }
            break;
        case power_driver::manual:
        case power_driver::simulated:
            break;
    }
    if (!p.certificate_pin.empty() && p.certificate_pin.size() != 32) {
        return "a certificate pin is a SHA-256";
    }
    return std::nullopt;
}

/// What the machine is expected to present (Requirement 1.1).
struct host_identity {
    /// `ek_hash` of the TPM's EK; empty for a host without a TPM, which
    /// enrolls only through a window (Requirement 6.3).
    bytes ek_hash;
    /// Canonical MAC addresses; at least one, since discovery reports by
    /// the booting interface's MAC.
    std::vector<std::string> macs;
    std::string serial;

    friend auto operator==(const host_identity&, const host_identity&) -> bool = default;
};

[[nodiscard]] inline auto identity_fault(const host_identity& id) -> std::optional<std::string> {
    if (!id.ek_hash.empty() && id.ek_hash.size() != 32) {
        return "an EK hash is a SHA-256";
    }
    if (id.macs.empty()) {
        return "at least one MAC address is required";
    }
    std::set<std::string_view> seen;
    for (const auto& m : id.macs) {
        if (canonical_mac(m) != m) {
            return "MAC address " + m + " is not canonical";
        }
        if (!seen.insert(m).second) {
            return "MAC address " + m + " is listed twice";
        }
    }
    return std::nullopt;
}

enum class event_kind : std::uint8_t {
    registered = 1,
    updated,
    transition,
    certificate,
    goal,
    enrollment_window,
    step,
};

/// Recovery mode (az-cold-start task 12, Requirement 7), held in the
/// registry rather than in the leader's memory: a cold start is when
/// leaders change most, and a new leader must not forget that the fleet is
/// still coming back. While `active` the workflow engine withholds what
/// silence would otherwise trigger (workflow.hpp `plan`); `exit`,
/// `ended_ms` and `still_silent` describe the last exit. Times are the
/// registry clock.
struct recovery_record {
    bool active = false;
    raft::recovery_entry entry = raft::recovery_entry::mass_silence_at_start;
    std::int64_t began_ms = 0;
    /// When it ends by itself (Requirement 7.4, default 30 minutes on).
    std::int64_t ends_by_ms = 0;
    std::optional<raft::recovery_exit> exit;
    std::int64_t ended_ms = 0;
    /// In-service hosts that had not reported when it last ended, which
    /// are left to the ordinary rules (Requirement 7.4), id order.
    std::vector<std::uint64_t> still_silent;
    /// Of those, the hosts that enrolled through a window: with no TPM to
    /// enroll again by, they wait for the operator to open one
    /// (Requirement 9.3, task 10b).
    std::vector<std::uint64_t> window_hosts;
    std::uint64_t version = 0;

    friend auto operator==(const recovery_record&, const recovery_record&) -> bool = default;
};

/// How stale a boot node's `last_seen_ms` may be before its next fetch or
/// pass refreshes it. Recovery mode reads it as the link to metal of the
/// boot node's hosts (az-cold-start task 12).
inline constexpr std::int64_t boot_seen_interval_ms = 60'000;

inline constexpr std::int64_t default_recovery_ms = 30LL * 60 * 1000;
inline constexpr std::int64_t max_recovery_ms = 24LL * 60 * 60 * 1000;

/// Where the operator asked a host to go (task 3); the workflow engine
/// (task 4) drives it there. A goal ends when the host arrives: `ready ->
/// in_service` for `in_service`, `reprovision` and `relayout`, `-> drained` for
/// `drained`, `-> retired` for any.
enum class host_goal : std::uint8_t {
    none = 0,
    in_service,   ///< ProvisionHost
    reprovision,  ///< ReprovisionHost: drain, boot again, back to service
    drained,      ///< DrainHost
    retired,      ///< DeprovisionHost: drain, wipe, retire
    /// UpdateHostLayout on a host in service (task 19, Requirement 17.7):
    /// drain the service VMs the change takes from, check the others can
    /// be absent, sanitize released drives, boot into the new layout and
    /// return to service. Set only by the layout change itself.
    relayout,
};

[[nodiscard]] constexpr auto to_string(host_goal g) noexcept -> std::string_view {
    switch (g) {
        case host_goal::none:
            return "none";
        case host_goal::in_service:
            return "in_service";
        case host_goal::reprovision:
            return "reprovision";
        case host_goal::drained:
            return "drained";
        case host_goal::retired:
            return "retired";
        case host_goal::relayout:
            return "relayout";
    }
    return "unknown";
}

/// Whether a host in `state` (for `failed`, the state it failed from) may
/// be given `goal`.
[[nodiscard]] constexpr auto goal_allowed(host_goal goal, host_state state) noexcept -> bool {
    using enum host_state;
    switch (goal) {
        case host_goal::none:
            return state != retired;
        case host_goal::in_service:
            return state == registered || state == discovered || state == booting ||
                   state == enrolling || state == checking || state == ready;
        case host_goal::reprovision:
            // `wiping` for the retry of a role change's wipe (task 13).
            return state == in_service || state == cordoned || state == draining ||
                   state == drained || state == wiping;
        case host_goal::drained:
            return state == in_service || state == cordoned || state == draining;
        case host_goal::retired:
            // A lost host retires by RetireHost, a plain transition.
            return state != retired && state != lost;
        case host_goal::relayout:
            return false;  // UpdateHostLayout sets it, never SetGoal
    }
    return false;
}

/// The longest enrollment window (Requirement 6.3).
inline constexpr std::int64_t max_enrollment_window_ms = 60LL * 60 * 1000;
/// The EC2 scheduled events' deadline when a drain names none (Requirement
/// 10.2), and the longest one it may name.
inline constexpr std::int64_t default_drain_window_ms = 24LL * 3600 * 1000;
inline constexpr std::int64_t max_drain_window_ms = 30LL * 24 * 3600 * 1000;

/// One entry of a host's append-only history.
struct host_event {
    std::uint64_t seq = 0;  ///< 1, 2, ... per host
    std::int64_t time_ms = 0;
    event_kind kind = event_kind::registered;
    host_state from = host_state::registered;
    host_state to = host_state::registered;
    std::string actor;
    std::string detail;

    friend auto operator==(const host_event&, const host_event&) -> bool = default;
};

/// What the workflow engine (task 4, workflow.hpp) is waiting on in the
/// host's current state.
enum class step_kind : std::uint8_t {
    netboot = 1,  ///< the boot node sets network boot once and powers on
    enroll,       ///< the host enrolls (task 8); no actor, a deadline
    checks,       ///< checks before service (task 9)
    join,         ///< the owning service admits the host (task 11)
    drain,        ///< the owning service drains it (task 11)
    wipe,         ///< the boot node netboots the wipe image, which reports
    /// hull sanitizes the drives a layout change released (task 19,
    /// hull-host-agent Requirement 11.6); the layout agent reports.
    sanitize,
};
inline constexpr std::uint8_t last_step_kind = static_cast<std::uint8_t>(step_kind::sanitize);

[[nodiscard]] constexpr auto to_string(step_kind k) noexcept -> std::string_view {
    switch (k) {
        case step_kind::netboot:
            return "netboot";
        case step_kind::enroll:
            return "enroll";
        case step_kind::checks:
            return "checks";
        case step_kind::join:
            return "join";
        case step_kind::drain:
            return "drain";
        case step_kind::wipe:
            return "wipe";
        case step_kind::sanitize:
            return "sanitize";
    }
    return "unknown";
}

/// The steps the boot node acts on with the power driver.
[[nodiscard]] constexpr auto needs_power(step_kind k) noexcept -> bool {
    return k == step_kind::netboot || k == step_kind::wipe;
}

enum class step_status : std::uint8_t {
    pending = 1,
    /// The boot node committed that it is about to act: a boot node that
    /// resumes the step reads the power state instead of acting again
    /// (Requirement 5.7).
    running,
    done,
    failed,
};

/// The host's current workflow step (Requirement 1.5): committed before
/// any side effect, current only while the host stays in the state entry
/// it was begun in.
struct host_step {
    std::uint64_t seq = 0;  ///< 0 before the first step; never reused
    step_kind kind = step_kind::netboot;
    host_state state = host_state::registered;
    /// `host_record::state_entered` when begun.
    std::uint64_t state_entered = 0;
    std::int64_t begun_ms = 0;
    /// The registry time by which the host must have left `state`; 0 for
    /// none (a manual driver without a configured deadline, Requirement
    /// 5.5).
    std::int64_t deadline_ms = 0;
    step_status status = step_status::pending;
    /// For a step that needs power: the boot node's power action is done.
    bool powered = false;
    /// Why it failed (a driver's error, a check's report).
    std::string detail;

    friend auto operator==(const host_step&, const host_step&) -> bool = default;
};

/// A role change ReprovisionHost stages (task 13, Requirement 12): the
/// role and kind the host boots with after its drain and the wipe of its
/// data drives, the image for that role, and the layout a `vm_host` runs
/// (empty for none and for any other role). The class is the hardware's
/// and never changes here.
struct role_change {
    host_role role = host_role::khold;
    host_kind kind = host_kind::linux_host;
    std::uint64_t image_id = 0;
    service_layout layout;

    friend auto operator==(const role_change&, const role_change&) -> bool = default;
};

/// Requirement 1.1. A `retired` record is a tombstone: kept with its
/// history, its identity free for a new registration.
/// An enrollment or renewal the data layer began and the host has not
/// finished yet (Requirements 6.1, 6.4): what `begin_tpm_enrollment` or
/// `begin_renewal` returns for the session, committed so whichever data
/// member answers the finish checks it. It holds SHA-256 of the
/// credential, never the credential, so nothing in the log answers the
/// challenge. One per host: a new begin replaces it.
struct enrollment_session_record {
    bytes ek_public;          ///< `TPM2B_PUBLIC`; empty for a renewal.
    bytes ak_public;          ///< `TPM2B_PUBLIC`.
    bytes credential_digest;  ///< empty for a renewal.
    bytes nonce;
    std::vector<std::uint32_t> pcrs;
    /// Registry clock; a finish at or after it is refused.
    std::int64_t expires_ms = 0;
    bool renewal = false;

    friend auto operator==(const enrollment_session_record&, const enrollment_session_record&)
        -> bool = default;
};

/// A service VM's credentials on its host (task 7c, Requirement 17.5):
/// A service VM's state as hull reports it through helm (antikythera
/// `ServiceVmState`, the same numbers).
enum class helm_vm_state : std::uint8_t {
    running = 1,
    restarting,
    stopped,
    sanitizing,
};

[[nodiscard]] constexpr auto to_string(helm_vm_state s) noexcept -> std::string_view {
    switch (s) {
        case helm_vm_state::running:
            return "running";
        case helm_vm_state::restarting:
            return "restarting";
        case helm_vm_state::stopped:
            return "stopped";
        case helm_vm_state::sanitizing:
            return "sanitizing";
    }
    return "unknown";
}

struct helm_service_vm {
    service_kind service = service_kind::khold;
    helm_vm_state state = helm_vm_state::running;
    std::uint16_t restarts = 0;

    friend auto operator==(const helm_service_vm&, const helm_service_vm&) -> bool = default;
};

/// The socket split byte (antikythera proto/service_vm.hpp): 0 not mixed,
/// 1 held, `0x80 | check` refused by hull's check 1-6.
inline constexpr std::uint8_t helm_split_held = 1;
inline constexpr std::uint8_t helm_split_refused = 0x80;
inline constexpr std::uint8_t helm_max_split_check = 6;

/// What a host's helm last reported of it through the EC2 module (task
/// 16c-2): its hardware identity's profile, key custody, service VM count
/// and socket split, and each service VM's newest state.
struct helm_report {
    std::string profile;                      ///< harbor, backplane, bluefield2, bluefield3 or kvm
    key_custody custody = key_custody::none;  ///< none: helm reports none (a card)
    std::uint8_t service_vms = 0;
    std::uint8_t split = 0;
    std::vector<helm_service_vm> vms;  ///< strictly increasing service
    /// The registry clock when it last changed.
    std::int64_t changed_ms = 0;

    /// The same facts, whenever they were recorded.
    [[nodiscard]] auto same_facts(const helm_report& o) const -> bool {
        return profile == o.profile && custody == o.custody && service_vms == o.service_vms &&
               split == o.split && vms == o.vms;
    }

    friend auto operator==(const helm_report&, const helm_report&) -> bool = default;
};

/// Why a helm report cannot be recorded, or nothing.
[[nodiscard]] inline auto helm_report_fault(const helm_report& r) -> std::optional<std::string> {
    static constexpr std::array<std::string_view, 5> profiles{"harbor", "backplane", "bluefield2",
                                                              "bluefield3", "kvm"};
    if (std::ranges::find(profiles, r.profile) == profiles.end()) {
        return "a helm profile is harbor, backplane, bluefield2, bluefield3 or kvm";
    }
    if ((r.custody != key_custody::none) != (r.profile == "kvm")) {
        return "helm reports key custody exactly on a kvm host";
    }
    const bool split_ok =
        r.split == 0 || r.split == helm_split_held ||
        (r.split > helm_split_refused && r.split <= (helm_split_refused | helm_max_split_check));
    if (r.service_vms > 2 || (r.service_vms != 0 && r.profile != "kvm") || !split_ok ||
        (r.split != 0 && r.service_vms == 0)) {
        return "a helm report's service VM count or socket split does not fit its profile";
    }
    if (r.vms.size() > 2) {
        return "a host runs at most one service VM per service";
    }
    for (std::size_t i = 1; i < r.vms.size(); ++i) {
        if (r.vms[i - 1].service >= r.vms[i].service) {
            return "a helm report's service VMs are in increasing service order";
        }
    }
    return std::nullopt;
}

/// what an S3 service VM enrolled with in the host's current boot, kept
/// apart from the host's own so neither renews as the other. Cleared when
/// the host boots again, revoked with the host's.
struct service_credential {
    /// The current certificate's serial (hex).
    std::string certificate_serial;
    /// The VM's attestation key (`TPM2B_PUBLIC`), which signs its renewals.
    bytes ak_public;
    /// SHA-256 of the issuing CA's public key.
    bytes certificate_issuer;
    /// The enrollment or renewal begun and not finished.
    std::optional<enrollment_session_record> enrollment;

    friend auto operator==(const service_credential&, const service_credential&) -> bool = default;
};

struct host_record {
    std::uint64_t host_id = 0;
    /// Bumped by every change, for an update that names what it read.
    std::uint64_t version = 0;
    host_class cls = host_class::storage;
    host_role role = host_role::khold;
    host_kind kind = host_kind::linux_host;
    host_identity identity;
    power_settings power;
    host_state state = host_state::registered;
    /// For `failed`: the state it failed from, and why.
    host_state failed_from = host_state::failed;
    std::string failure_reason;
    /// The image it should boot; 0 for none yet.
    std::uint64_t image_id = 0;
    /// The boot node that drives it; empty for none yet.
    std::string boot_node;
    /// The current certificate's serial (hex); empty before enrollment.
    std::string certificate_serial;
    /// Firmware PCRs (0, 2, 7) pinned at the first attested boot.
    std::map<std::uint32_t, bytes> pinned_pcrs;
    host_goal goal = host_goal::none;
    /// An open enrollment window's end (registry clock); 0 for none.
    std::int64_t window_expires_ms = 0;
    /// The open window waits for the operator to confirm the key
    /// fingerprint the host shows on its console (Requirement 6.2,
    /// `confirm_fingerprint`; task 21b), and the fingerprint confirmed
    /// (`ConfirmEnrollmentWindow`), empty until then.
    bool window_confirm = false;
    std::string window_fingerprint;
    /// The event that moved the host into its current state (the
    /// registration for `registered`), so a state visited twice (booting
    /// on a reprovision) is two entries with their own steps.
    std::uint64_t state_entered = 0;
    /// A goal was set again on a failed host: the engine retries it.
    bool retry_pending = false;
    host_step step;
    std::int64_t created_ms = 0;
    std::vector<host_event> events;
    /// The rack it stands in (Requirement 1.7); empty for none named. Set
    /// by the operator, never inferred.
    std::string rack;
    /// A storage `vm_host`'s service VMs (Requirement 17); empty for none.
    service_layout layout;
    /// How the current goal drains the host (task 11, Requirement 10):
    /// forced past the owning services' refusals (10.5), and the EC2
    /// scheduled events' deadline after the drain begins (10.2; 0 for the
    /// default). Set with a goal that leaves service.
    bool drain_force = false;
    std::int64_t drain_window_ms = 0;
    /// A layout change made after enrollment (task 19, Requirement 17.7):
    /// staged here, applied when the host next enters `booting`, so the
    /// provisioning file of that boot carries it.
    std::optional<service_layout> pending_layout;
    /// The host's last reported topology (Requirement 17.11), and the
    /// state entry it was reported in: a mixed host's checks need one from
    /// the current boot.
    std::optional<host_topology> topology;
    std::uint64_t topology_entered = 0;
    /// The host's last self-check report (task 9, Requirement 7.1), kept
    /// so an operator sees what a failed check saw.
    std::optional<self_check_report> checks;
    /// The operator's storage link minimum for this host's checks, in
    /// place of its role's and its service VMs' (Requirement 7.2: a
    /// `khold` host's 25 GbE, down to the 1 GbE floor); 0 for none.
    std::uint32_t storage_link_mbps = 0;
    /// Every certificate serial revoked for this host (task 12,
    /// Requirements 11.1 and 13.1), oldest first: kept on the tombstone,
    /// so the CA's revocation list is the union over every host.
    std::vector<std::string> revoked_serials;
    /// The one-use token the wipe image presents instead of the revoked
    /// certificate (Requirement 11.4): set on entering `wiping`, carried
    /// in that boot's provisioning file, and cleared once a report uses it
    /// or the host leaves `wiping`.
    bytes wipe_token;
    /// The wipe image's last report (Requirement 11.2), kept on the
    /// tombstone: the drives that need physical destruction (11.5).
    std::optional<wipe_report> wipe;
    /// The attestation key (`TPM2B_PUBLIC`) the host enrolled with, which
    /// signs its renewals' quotes (Requirement 6.4); empty before an
    /// enrollment the data layer served, and cleared with the certificate.
    bytes ak_public;
    /// SHA-256 of the public key of the CA that issued the current
    /// certificate (task 14a-2, Requirement 14.3): what a region's cut-over
    /// check compares with the region's own CA. Empty when not known.
    bytes certificate_issuer;
    /// The enrollment or renewal begun and not finished; cleared by every
    /// transition and by a renewal's new certificate.
    std::optional<enrollment_session_record> enrollment;
    /// A role change under way (task 13, Requirement 12.2): set with the
    /// `reprovision` goal, kept through the drain and the wipe, and applied
    /// when the host enters `booting` from `wiping`.
    std::optional<role_change> pending_role;
    /// Its service VMs' credentials (task 7c), by service: only an S3
    /// service VM enrolls here. Empty until one enrolls in this boot.
    std::map<service_kind, service_credential> service_credentials;
    /// Where helm keeps its keys (task 21): from the hardware identity,
    /// `none` on a card or backplane and for every `linux` host.
    key_custody custody = key_custody::none;
    /// What the current certificate's enrollment proved (Requirements
    /// 6.2, 6.7): `none` without one, set on enrolling to checking.
    trust trust_level = trust::none;
    /// The operator lets `hosted_software` work run here (Requirement 6.9).
    bool allow_hosted_software = false;
    /// Where it comes in the power-on order (az-cold-start task 2), and
    /// what its BMC last held (none yet, or a host with no BMC driver).
    host_power_on power_on;
    std::optional<power_policy_report> power_policy;
    /// PCR 15 as the host quoted it at its latest attested enrollment or
    /// renewal in its current boot (task 16): on an antikythera host whose
    /// helm quotes with the host's TPM, the AKPV frame hull-init measured,
    /// which metal cannot predict. Its service VMs are held to it. Empty
    /// otherwise, and cleared whenever the host boots again.
    bytes provisioning_pcr;
    /// What its helm last reported (task 16c-2); antikythera hosts only.
    std::optional<helm_report> helm;

    /// The layout the host runs from its next boot on: a role change's,
    /// else a staged one, else its own.
    [[nodiscard]] auto next_layout() const -> const service_layout& {
        if (pending_role) {
            return pending_role->layout;
        }
        return pending_layout ? *pending_layout : layout;
    }

    friend auto operator==(const host_record&, const host_record&) -> bool = default;
};

/// Whether host `h` itself reached metal at or after `since_ms`: an event
/// its own requests recorded (an enrollment, a renewal, a self-check
/// report, a discovery report), relayed by a boot node or not. This is
/// recovery mode's "reported" (Requirement 7.4): a host that came back
/// enrolls, in place when it was in service (task 10a).
[[nodiscard]] inline auto host_reported_since(const host_record& h, std::int64_t since_ms) -> bool {
    const auto self = "host/" + std::to_string(h.host_id);
    for (auto it = h.events.rbegin(); it != h.events.rend() && it->time_ms >= since_ms; ++it) {
        if (it->actor.starts_with(self) &&
            (it->actor.size() == self.size() || it->actor[self.size()] == ' ')) {
            return true;
        }
    }
    return false;
}

/// What `h`'s checks are judged against: its role's minimums, with the
/// operator's storage link override in place of the role's and its
/// service VMs' link minimums (Requirement 7.2).
[[nodiscard]] inline auto host_minimums(const host_record& h) -> check_minimums {
    auto m = role_minimums(h.role);
    if (h.storage_link_mbps != 0) {
        m.link_override_mbps = h.storage_link_mbps;
        if (m.storage_link_mbps != 0) {
            m.storage_link_mbps = h.storage_link_mbps;
        }
    }
    return m;
}

/// Where what a host's helm reports disagrees with its record (task
/// 16c-2), in words for an operator: the key custody, the service VMs its
/// running layout has (once the host is past booting), a socket split
/// hull refused on a mixed layout, and a service VM that is not running.
[[nodiscard]] inline auto helm_faults(const host_record& h) -> std::vector<std::string> {
    std::vector<std::string> out;
    if (!h.helm) {
        return out;
    }
    const auto& r = *h.helm;
    if (r.custody != h.custody) {
        out.push_back("helm reports key custody " + std::string(to_string(r.custody)) +
                      ", the record says " + std::string(to_string(h.custody)));
    }
    const bool booted = h.state == host_state::checking || h.state == host_state::ready ||
                        h.state == host_state::in_service || h.state == host_state::cordoned ||
                        h.state == host_state::draining || h.state == host_state::drained;
    if (!booted) {
        return out;
    }
    if (r.service_vms != h.layout.vms.size()) {
        out.push_back("helm reports " + std::to_string(r.service_vms) +
                      " service VMs, the layout has " + std::to_string(h.layout.vms.size()));
    }
    if (h.layout.mixed && (r.split & helm_split_refused) != 0) {
        out.push_back("hull refused the socket split (check " +
                      std::to_string(r.split & ~helm_split_refused) + "): the host runs dedicated");
    }
    for (const auto& vm : h.layout.vms) {
        const auto it = std::ranges::find(r.vms, vm.service, &helm_service_vm::service);
        if (it == r.vms.end()) {
            out.push_back("hull reports no " + std::string(to_string(vm.service)) + " service VM");
        } else if (it->state != helm_vm_state::running) {
            out.push_back("the " + std::string(to_string(vm.service)) + " service VM is " +
                          std::string(to_string(it->state)) + " (" + std::to_string(it->restarts) +
                          " restarts)");
        }
    }
    return out;
}

/// Requirement 1.7: a rack and the failure domains above the host it
/// stands for. Every field but the id is optional and operator-set.
struct rack_record {
    std::string id;
    /// The network spine its top-of-rack switches uplink to.
    std::string spine;
    /// The power feed the rack hangs off (Requirement 17.6 names it among
    /// the levels khold and S3 take from metal).
    std::string power_domain;
    std::uint64_t version = 0;
    std::int64_t created_ms = 0;

    friend auto operator==(const rack_record&, const rack_record&) -> bool = default;
};

/// antikythera's `HostImage` descriptor (proto/host_image.hpp): 0x80
/// bytes, 'AKHI', version 1, a non-zero image key, the kind at 0x18
/// (hull = 1) and the image's SHA-256 at 0x20. Metal checks only what
/// it relies on; the EC2 module decodes it strictly, and helm checks the
/// image key's signature.
inline constexpr std::size_t host_image_descriptor_size = 0x80;
inline constexpr std::uint8_t host_image_kind_hull = 1;
inline constexpr std::uint8_t host_image_kind_storage_vm = 7;

/// Why `descriptor` is not a hull descriptor of the image `digest`
/// names, or nothing (also for an empty descriptor).
[[nodiscard]] inline auto hull_descriptor_fault(const bytes& descriptor, const bytes& digest)
    -> std::optional<std::string> {
    if (descriptor.empty()) {
        return std::nullopt;
    }
    if (descriptor.size() != host_image_descriptor_size || descriptor[0] != 'A' ||
        descriptor[1] != 'K' || descriptor[2] != 'H' || descriptor[3] != 'I' ||
        descriptor[4] != 1 || descriptor[5] != 0 || (descriptor[6] == 0 && descriptor[7] == 0)) {
        return "a descriptor is antikythera's 128-byte signed HostImage";
    }
    if (descriptor[0x18] != host_image_kind_hull) {
        return "the descriptor is not a hull image's";
    }
    if (digest.size() != 32 ||
        !std::equal(digest.begin(), digest.end(), descriptor.begin() + 0x20)) {
        return "the descriptor names another image than the record's digest";
    }
    return std::nullopt;
}

/// Why `descriptor` is not antikythera's descriptor of a storage VM image
/// (storage-vm-nvme task 6: kind storage_vm, shipped beside the hull in
/// the helm disk's boot slot), or nothing (also for an empty one). Its
/// digest is the storage VM image's own, not the record's.
[[nodiscard]] inline auto storage_vm_descriptor_fault(const bytes& descriptor)
    -> std::optional<std::string> {
    if (descriptor.empty()) {
        return std::nullopt;
    }
    if (descriptor.size() != host_image_descriptor_size || descriptor[0] != 'A' ||
        descriptor[1] != 'K' || descriptor[2] != 'H' || descriptor[3] != 'I' ||
        descriptor[4] != 1 || descriptor[5] != 0 || (descriptor[6] == 0 && descriptor[7] == 0)) {
        return "a storage VM descriptor is antikythera's 128-byte signed HostImage";
    }
    if (descriptor[0x18] != host_image_kind_storage_vm) {
        return "the storage VM descriptor is not a storage VM image's";
    }
    return std::nullopt;
}

struct image_record {
    std::uint64_t image_id = 0;
    std::string name;
    host_role role = host_role::khold;
    host_kind kind = host_kind::linux_host;
    std::string s3_bucket;
    std::string s3_key;
    bytes digest;  ///< SHA-256 of the signed image
    bytes pcr11;   ///< expected PCR 11 (`systemd-measure`)
    /// A `vm_host` image only (task 7c): the PCR 13 systemd-stub leaves
    /// once it has measured the slot's extra files (the helm guest, storage
    /// VM and service VM images), which an S3 service VM's quote covers.
    /// Empty for none.
    bytes pcr13;
    /// A `vm_host` image only (task 16c-3): antikythera's signed `HostImage`
    /// descriptor of the hull image (0x80 bytes, kind hull, its digest this
    /// record's), which the EC2 module puts in the host's `boot_image`
    /// record for helm. Empty for none: metal then assigns helm nothing.
    bytes descriptor;
    /// With a descriptor only: the SHA-256 of the model profile hosts
    /// booting this image boot with (antikythera host-model-profiles), one
    /// image record per release and model. Empty for a hull with a baked
    /// config (a version 1 `boot_image`).
    bytes profile_sha256;
    /// With a descriptor only (antikythera storage-vm-nvme task 6d): the
    /// signed `HostImage` descriptor (0x80 bytes, kind storage_vm) of the
    /// storage VM image the release ships with this hull, which the EC2
    /// module puts in the host's `boot_image` record of that kind. Empty
    /// for none: helm keeps whatever storage VM image it has.
    bytes storage_vm_descriptor;
    std::int64_t created_ms = 0;

    friend auto operator==(const image_record&, const image_record&) -> bool = default;
};

struct boot_node_record {
    std::string id;
    /// SHA-256 of the boot node's certificate public key.
    bytes certificate_fingerprint;
    std::string address;
    std::uint64_t version = 0;
    std::int64_t registered_ms = 0;
    std::int64_t last_seen_ms = 0;

    friend auto operator==(const boot_node_record&, const boot_node_record&) -> bool = default;
};

/// A discovery report from a MAC no host claims, kept for the operator to
/// register from; it expires 7 days after the last report.
struct unclaimed_report {
    std::string mac;  ///< the booting interface
    std::vector<std::string> macs;
    std::string serial;
    bytes ek_hash;
    std::string boot_node;
    std::int64_t first_ms = 0;
    std::int64_t last_ms = 0;
    std::uint64_t reports = 0;

    friend auto operator==(const unclaimed_report&, const unclaimed_report&) -> bool = default;
};

inline constexpr std::int64_t unclaimed_lifetime_ms = 7LL * 24 * 3600 * 1000;
inline constexpr std::int64_t client_token_lifetime_ms = 24LL * 3600 * 1000;
/// At most this many unclaimed reports: the boot layer faces the LAN, so a
/// flood of invented MACs is refused rather than kept.
inline constexpr std::size_t max_unclaimed_reports = 4096;

// ---- commands ---------------------------------------------------------------

/// Field bounds, checked when a command decodes.
namespace registry_limits {
/// Hosts named in one end of recovery mode.
inline constexpr std::size_t recovery_hosts = std::size_t{1} << 20U;
/// A `TPM2B_PUBLIC`, a nonce or a digest in an enrollment session.
inline constexpr std::size_t tpm_object = 1024;
inline constexpr std::size_t actor = 256;
inline constexpr std::size_t client_token = 64;
inline constexpr std::size_t reason = 1024;
inline constexpr std::size_t name = 128;
inline constexpr std::size_t text = 1024;
inline constexpr std::size_t serial = 128;
inline constexpr std::size_t macs = 16;
inline constexpr std::size_t hash = 32;
inline constexpr std::size_t credentials = 8192;
inline constexpr std::size_t certificate_serial = 64;
inline constexpr std::size_t pcrs = 24;
inline constexpr std::size_t pcr_value = 64;
}  // namespace registry_limits

struct register_host_command {
    host_class cls = host_class::storage;
    host_role role = host_role::khold;
    host_kind kind = host_kind::linux_host;
    host_identity identity;
    power_settings power;
    std::uint64_t image_id = 0;
    std::string boot_node;
    /// Appended after the fields above (task 2b); absent in entries written
    /// before it, which decode as none.
    std::string rack;
    /// Appended after the rack (task 18), the same way.
    service_layout layout;
    /// Appended after the layout (task 21), the same way.
    key_custody custody = key_custody::none;

    friend auto operator==(const register_host_command&, const register_host_command&)
        -> bool = default;
};

/// What `UpdateHost` may change; an absent field is left as it is.
struct host_placement {
    host_class cls = host_class::storage;
    host_role role = host_role::khold;
    host_kind kind = host_kind::linux_host;

    friend auto operator==(const host_placement&, const host_placement&) -> bool = default;
};

struct update_host_command {
    std::uint64_t host_id = 0;
    /// The version the caller read; 0 for any.
    std::uint64_t expected_version = 0;
    /// Before enrollment only: after it a role change is the reprovision
    /// goal's (task 13).
    std::optional<host_placement> placement;
    /// Before enrollment only: what a machine presents changes only by
    /// swapping the machine.
    std::optional<host_identity> identity;
    std::optional<power_settings> power;
    std::optional<std::uint64_t> image_id;
    std::optional<std::string> boot_node;
    /// Empty clears it. Appended (task 2b), like `register_host_command`'s.
    std::optional<std::string> rack;
    /// UpdateHostLayout (task 18); an empty layout removes it. Appended
    /// after the rack.
    std::optional<service_layout> layout;
    /// The storage link minimum override (task 9b-2); 0 removes it.
    /// Appended after the layout.
    std::optional<std::uint32_t> storage_link_mbps;
    /// Task 21, appended after the link minimum: the custody, before
    /// enrollment only (it is part of what the machine presents), and the
    /// operator's flag for `hosted_software` work, at any time.
    std::optional<key_custody> custody;
    std::optional<bool> allow_hosted_software;

    friend auto operator==(const update_host_command&, const update_host_command&)
        -> bool = default;
};

struct transition_command {
    std::uint64_t host_id = 0;
    host_state from = host_state::registered;
    host_state to = host_state::registered;
    std::uint64_t expected_version = 0;
    /// Required for `failed`; recorded in the event otherwise.
    std::string reason;
    /// `enrolling → checking` only: the issued certificate's serial and,
    /// at the first attested boot, the firmware PCRs to pin.
    std::string certificate_serial;
    std::map<std::uint32_t, bytes> pinned_pcrs;
    /// Into `wiping` only, and required there: the one-use token for the
    /// wipe image (task 12, Requirement 11.4), 32 random bytes the
    /// proposer drew, since applying draws nothing. Appended after the
    /// PCRs.
    bytes wipe_token;
    /// `enrolling → checking` only: the attestation key the enrollment
    /// proved (task 8b), recorded for renewals. Appended after the token;
    /// a host enrolled without one (the simulated hosts) cannot renew.
    bytes ak_public;
    /// `enrolling → checking` only: SHA-256 of the issuing CA's public key
    /// (task 14a-2), appended after the key (which is then written even
    /// when empty).
    bytes certificate_issuer;
    /// `enrolling → checking` only: PCR 15 as the quote attested it
    /// (task 16), appended after the issuer (which is then written even
    /// when empty).
    bytes provisioning_pcr;

    friend auto operator==(const transition_command&, const transition_command&) -> bool = default;
};

/// A renewal's new certificate (Requirement 6.4), or a re-enrollment's
/// (az-cold-start task 10, Requirement 9.2): an enrolled host that booted
/// again enrolled with a fresh quote and keeps its state.
struct set_certificate_command {
    std::uint64_t host_id = 0;
    std::string certificate_serial;
    /// SHA-256 of the issuing CA's public key (task 14a-2); appended, and
    /// empty from a caller that does not know it.
    bytes certificate_issuer;
    /// PCR 15 as the renewal's quote attested it (task 16); appended after
    /// the issuer, empty when the policy does not take it.
    bytes provisioning_pcr;
    /// A TPM re-enrollment: the new boot's attestation key, which must be
    /// the key of the open enrollment session. Appended after PCR 15
    /// (the issuer and PCR 15 then written even when empty), with
    /// `by_window`.
    bytes ak_public;
    /// A re-enrollment through an enrollment window (Requirement 9.3):
    /// uses the window up.
    bool by_window = false;

    friend auto operator==(const set_certificate_command&, const set_certificate_command&)
        -> bool = default;
};

/// ProvisionHost, ReprovisionHost, DrainHost, DeprovisionHost.
struct set_goal_command {
    std::uint64_t host_id = 0;
    host_goal goal = host_goal::none;
    std::uint64_t expected_version = 0;
    /// Appended (task 11), decoded only when bytes remain: a goal that
    /// leaves service drains forced, and with this EC2 deadline (0 for the
    /// default of 24 hours).
    bool force = false;
    std::int64_t drain_window_ms = 0;
    /// Appended after the drain options (task 13): with goal `reprovision`
    /// only, the role the host comes back with. Nothing keeps the role and
    /// upgrades only the image.
    std::optional<role_change> role;

    friend auto operator==(const set_goal_command&, const set_goal_command&) -> bool = default;
};

/// OpenEnrollmentWindow (Requirement 6.3): a host without a TPM may
/// enroll until the registry clock passes `now + duration_ms`.
struct open_window_command {
    std::uint64_t host_id = 0;
    std::int64_t duration_ms = 0;
    /// Enroll only a key whose fingerprint the operator confirmed
    /// (Requirement 6.2, task 21b). On by default; appended, and a
    /// command written before it decodes as off, as it was applied.
    bool confirm_fingerprint = true;

    friend auto operator==(const open_window_command&, const open_window_command&)
        -> bool = default;
};

/// ConfirmEnrollmentWindow (Requirement 6.2, task 21b): the operator read
/// `fingerprint` (SHA-256 of the key's SubjectPublicKeyInfo, 64 lower-case
/// hex digits, `key_fingerprint`) on the host's console, and the open
/// window now enrolls that key and no other.
struct confirm_window_command {
    std::uint64_t host_id = 0;
    std::string fingerprint;

    friend auto operator==(const confirm_window_command&, const confirm_window_command&)
        -> bool = default;
};

/// What an antikythera host's helm reported through the EC2 module (task
/// 16c-2), recorded by the leader's helm report agent when it changed.
struct report_helm_command {
    std::uint64_t host_id = 0;
    helm_report report;

    friend auto operator==(const report_helm_command&, const report_helm_command&)
        -> bool = default;
};

/// SetHostPowerOn (az-cold-start task 2): a host's tier, own power domain
/// (empty: its rack's) and inrush; an absent field is left as it is.
/// Refused when the inrush is more than the host's power domain's budget
/// (Requirement 5.5), since no slot could take it.
struct set_power_on_command {
    std::uint64_t host_id = 0;
    std::uint64_t expected_version = 0;
    std::optional<std::uint8_t> tier;
    std::optional<std::string> power_domain;
    std::optional<std::uint32_t> inrush_w;

    friend auto operator==(const set_power_on_command&, const set_power_on_command&)
        -> bool = default;
};

/// PutPowerDomain (task 2): creates a power domain record or changes its
/// budget and slot size. Refused when a host in the domain draws more
/// than the budget on its own.
struct put_power_domain_command {
    std::string id;
    /// 0 for any; else the record must be at it (a new record is at 0).
    std::uint64_t expected_version = 0;
    std::uint32_t budget_w = 0;
    std::uint32_t hosts_per_slot = 0;

    friend auto operator==(const put_power_domain_command&, const put_power_domain_command&)
        -> bool = default;
};

/// What a host's BMC holds after the boot node set or re-read its
/// power-on policy (task 2, Requirements 5.6-5.7); `error` is the
/// driver's when it could not.
/// Recovery mode begins (Requirement 7.1): the workflow engine found the
/// fleet silent when its leader started, or the operator began a drill
/// (BeginRecovery). Nothing while one is active.
struct begin_recovery_command {
    raft::recovery_entry entry = raft::recovery_entry::operator_drill;
    std::int64_t max_duration_ms = default_recovery_ms;

    friend auto operator==(const begin_recovery_command&, const begin_recovery_command&)
        -> bool = default;
};

/// Recovery mode ends (Requirement 7.4): enough hosts reported, its time
/// ran out, or the operator ended it (EndRecovery). `still_silent` are the
/// in-service hosts that had not reported, each given an event (7.5).
/// Nothing while none is active.
struct end_recovery_command {
    raft::recovery_exit exit = raft::recovery_exit::operator_ended;
    std::vector<std::uint64_t> still_silent;

    friend auto operator==(const end_recovery_command&, const end_recovery_command&)
        -> bool = default;
};

struct report_power_policy_command {
    std::uint64_t host_id = 0;
    power_on_policy policy;
    std::optional<power_policy_state> state;
    std::string error;

    friend auto operator==(const report_power_policy_command&, const report_power_policy_command&)
        -> bool = default;
};

/// The engine begins `kind` for the host's current state entry. Applying
/// it again (a replay, a new leader) answers `existing`.
struct begin_step_command {
    std::uint64_t host_id = 0;
    host_state state = host_state::registered;
    std::uint64_t state_entered = 0;
    step_kind kind = step_kind::netboot;
    std::int64_t deadline_ms = 0;

    friend auto operator==(const begin_step_command&, const begin_step_command&) -> bool = default;
};

enum class power_phase : std::uint8_t {
    started = 1,  ///< about to act; the state was read first
    done,
    failed,
};

/// The boot node's progress on a step that needs power.
struct step_power_command {
    std::uint64_t host_id = 0;
    std::uint64_t seq = 0;
    power_phase phase = power_phase::started;
    std::string detail;

    friend auto operator==(const step_power_command&, const step_power_command&) -> bool = default;
};

/// The outcome of a step something other than the power driver finishes
/// (checks, join, drain, wipe).
struct report_step_command {
    std::uint64_t host_id = 0;
    std::uint64_t seq = 0;
    bool ok = true;
    std::string detail;

    friend auto operator==(const report_step_command&, const report_step_command&)
        -> bool = default;
};

struct put_image_command {
    std::string name;
    host_role role = host_role::khold;
    host_kind kind = host_kind::linux_host;
    std::string s3_bucket;
    std::string s3_key;
    bytes digest;
    bytes pcr11;
    /// As `image_record::pcr13`; appended after PCR 11 and written only
    /// when set (or when a descriptor follows it).
    bytes pcr13;
    /// As `image_record::descriptor` and `profile_sha256`; appended after
    /// PCR 13 and written only when either is set (task 16c-3).
    bytes descriptor;
    bytes profile_sha256;
    /// As `image_record::storage_vm_descriptor`; appended after the
    /// profile and written only when set.
    bytes storage_vm_descriptor;

    friend auto operator==(const put_image_command&, const put_image_command&) -> bool = default;
};

struct delete_image_command {
    std::uint64_t image_id = 0;

    friend auto operator==(const delete_image_command&, const delete_image_command&)
        -> bool = default;
};

struct put_boot_node_command {
    std::string id;
    bytes certificate_fingerprint;
    std::string address;

    friend auto operator==(const put_boot_node_command&, const put_boot_node_command&)
        -> bool = default;
};

struct boot_node_seen_command {
    std::string id;

    friend auto operator==(const boot_node_seen_command&, const boot_node_seen_command&)
        -> bool = default;
};

struct remove_boot_node_command {
    std::string id;

    friend auto operator==(const remove_boot_node_command&, const remove_boot_node_command&)
        -> bool = default;
};

struct report_unclaimed_command {
    std::string mac;
    std::vector<std::string> macs;
    std::string serial;
    bytes ek_hash;
    std::string boot_node;

    friend auto operator==(const report_unclaimed_command&, const report_unclaimed_command&)
        -> bool = default;
};

struct discard_unclaimed_command {
    std::string mac;

    friend auto operator==(const discard_unclaimed_command&, const discard_unclaimed_command&)
        -> bool = default;
};

/// RegisterRack. Applying the same rack again answers `existing`; a rack
/// of that id with other fields answers `exists`.
struct register_rack_command {
    std::string id;
    std::string spine;
    std::string power_domain;

    friend auto operator==(const register_rack_command&, const register_rack_command&)
        -> bool = default;
};

/// UpdateRack: an absent field is left as it is, an empty one cleared.
struct update_rack_command {
    std::string id;
    std::uint64_t expected_version = 0;
    std::optional<std::string> spine;
    std::optional<std::string> power_domain;

    friend auto operator==(const update_rack_command&, const update_rack_command&)
        -> bool = default;
};

/// The topology a host reports with its checks (task 19, Requirement
/// 17.11). Reported during a checks step, a mixed host's topology that
/// fails the socket split fails that step.
struct report_topology_command {
    std::uint64_t host_id = 0;
    host_topology topology;

    friend auto operator==(const report_topology_command&, const report_topology_command&)
        -> bool = default;
};

/// The wipe image's report (task 12, Requirement 11.2), which finishes the
/// wipe step: done once the TPM is cleared, with any drive that would not
/// sanitize listed for physical destruction (11.5); failed when the TPM
/// was not cleared (11.3). It must carry the host's wipe token (11.4).
struct report_wipe_command {
    std::uint64_t host_id = 0;
    std::uint64_t seq = 0;
    bytes token;
    wipe_report report;

    friend auto operator==(const report_wipe_command&, const report_wipe_command&)
        -> bool = default;
};

/// A host's self-check report (task 9, Requirement 7.1), which finishes
/// its checks step: done when it meets its role's and its layout's
/// minimums, failed with every check it misses otherwise (7.2).
struct report_checks_command {
    std::uint64_t host_id = 0;
    std::uint64_t seq = 0;
    self_check_report report;

    friend auto operator==(const report_checks_command&, const report_checks_command&)
        -> bool = default;
};

/// The data layer began an enrollment (an `enrolling` host) or a renewal
/// (an enrolled host with a recorded attestation key) for `host_id`
/// (task 8b): the session replaces any earlier one. The proposer drew the
/// credential and nonce, since applying draws nothing.
struct begin_enrollment_command {
    std::uint64_t host_id = 0;
    enrollment_session_record session;

    friend auto operator==(const begin_enrollment_command&, const begin_enrollment_command&)
        -> bool = default;
};

/// The data layer began an S3 service VM's enrollment or renewal on
/// `host_id` (task 7c): as `begin_enrollment_command`, for the service's
/// own credentials.
struct begin_service_enrollment_command {
    std::uint64_t host_id = 0;
    service_kind service = service_kind::s3_storage;
    enrollment_session_record session;

    friend auto operator==(const begin_service_enrollment_command&,
                           const begin_service_enrollment_command&) -> bool = default;
};

/// An S3 service VM's certificate (task 7c), from its enrollment (which
/// records `ak_public`) or a renewal (which must name the recorded one).
struct set_service_certificate_command {
    std::uint64_t host_id = 0;
    service_kind service = service_kind::s3_storage;
    std::string certificate_serial;
    bytes ak_public;
    bytes certificate_issuer;

    friend auto operator==(const set_service_certificate_command&,
                           const set_service_certificate_command&) -> bool = default;
};

using registry_operation = std::variant<
    register_host_command, update_host_command, transition_command, set_certificate_command,
    put_image_command, delete_image_command, put_boot_node_command, boot_node_seen_command,
    remove_boot_node_command, report_unclaimed_command, discard_unclaimed_command, set_goal_command,
    open_window_command, begin_step_command, step_power_command, report_step_command,
    register_rack_command, update_rack_command, report_topology_command, report_checks_command,
    report_wipe_command, begin_enrollment_command, begin_service_enrollment_command,
    set_service_certificate_command, confirm_window_command, report_helm_command,
    set_power_on_command, put_power_domain_command, report_power_policy_command,
    begin_recovery_command, end_recovery_command>;

struct registry_command {
    /// The leader's clock when it proposed.
    std::int64_t now_ms = 0;
    /// Empty for no deduplication.
    std::string client_token;
    /// Who asked: an IAM principal, `workflow`, or a boot node's id.
    std::string actor;
    registry_operation op;

    friend auto operator==(const registry_command&, const registry_command&) -> bool = default;
};

namespace detail {

/// Whether `held` is a token and `presented` is the same one, in time
/// that does not depend on where they differ.
[[nodiscard]] inline auto same_token(const bytes& held, const bytes& presented) noexcept -> bool {
    if (held.empty() || held.size() != presented.size()) {
        return false;
    }
    std::uint8_t diff = 0;
    for (std::size_t i = 0; i < held.size(); ++i) {
        diff = static_cast<std::uint8_t>(diff | (held[i] ^ presented[i]));
    }
    return diff == 0;
}

namespace rc = registry_codec;

inline auto put(rc::writer& w, const host_identity& id) -> void {
    w.octets(id.ek_hash).u32(static_cast<std::uint32_t>(id.macs.size()));
    for (const auto& m : id.macs) {
        w.str(m);
    }
    w.str(id.serial);
}
inline auto get_identity(rc::reader& r) -> host_identity {
    host_identity id;
    id.ek_hash = r.octets(registry_limits::hash);
    const auto n = r.count(4, registry_limits::macs);
    for (std::uint32_t i = 0; i < n; ++i) {
        id.macs.push_back(r.str(17));
    }
    id.serial = r.str(registry_limits::serial);
    return id;
}
inline auto put(rc::writer& w, const power_settings& p) -> void {
    w.u8(static_cast<std::uint8_t>(p.driver))
        .str(p.address)
        .octets(p.credentials)
        .octets(p.certificate_pin);
}
inline auto get_power(rc::reader& r) -> power_settings {
    power_settings p;
    p.driver = r.enumeration<power_driver>(1, static_cast<std::uint8_t>(power_driver::simulated));
    p.address = r.str(registry_limits::text);
    p.credentials = r.octets(registry_limits::credentials);
    p.certificate_pin = r.octets(registry_limits::hash);
    return p;
}
inline auto put(rc::writer& w, const std::map<std::uint32_t, bytes>& pcrs) -> void {
    w.u32(static_cast<std::uint32_t>(pcrs.size()));
    for (const auto& [i, v] : pcrs) {
        w.u32(i).octets(v);
    }
}
inline auto get_pcrs(rc::reader& r) -> std::map<std::uint32_t, bytes> {
    std::map<std::uint32_t, bytes> out;
    const auto n = r.count(8, registry_limits::pcrs);
    for (std::uint32_t k = 0; k < n; ++k) {
        const auto i = r.u32();
        auto v = r.octets(registry_limits::pcr_value);
        if (i >= 24 || !out.emplace(i, std::move(v)).second) {
            throw registry_codec_error("metal registry codec: bad PCR index");
        }
    }
    return out;
}
inline auto put(rc::writer& w, const enrollment_session_record& e) -> void {
    w.octets(e.ek_public).octets(e.ak_public).octets(e.credential_digest).octets(e.nonce);
    w.u32(static_cast<std::uint32_t>(e.pcrs.size()));
    for (const auto p : e.pcrs) {
        w.u32(p);
    }
    w.i64(e.expires_ms).boolean(e.renewal);
}
inline auto get_session(rc::reader& r) -> enrollment_session_record {
    enrollment_session_record e;
    e.ek_public = r.octets(registry_limits::tpm_object);
    e.ak_public = r.octets(registry_limits::tpm_object);
    e.credential_digest = r.octets(registry_limits::hash);
    e.nonce = r.octets(registry_limits::hash);
    const auto n = r.count(4, registry_limits::pcrs);
    for (std::uint32_t k = 0; k < n; ++k) {
        const auto p = r.u32();
        if (p >= 24 || (!e.pcrs.empty() && p <= e.pcrs.back())) {
            throw registry_codec_error("metal registry codec: bad session PCR selection");
        }
        e.pcrs.push_back(p);
    }
    e.expires_ms = r.i64();
    e.renewal = r.boolean();
    return e;
}
inline auto get_service(rc::reader& r) -> service_kind {
    return r.enumeration<service_kind>(1, static_cast<std::uint8_t>(service_kind::s3_storage));
}
inline auto get_class(rc::reader& r) -> host_class {
    return r.enumeration<host_class>(1, static_cast<std::uint8_t>(host_class::diskless));
}
inline auto get_role(rc::reader& r) -> host_role {
    return r.enumeration<host_role>(1, static_cast<std::uint8_t>(host_role::vm_host));
}
inline auto get_kind(rc::reader& r) -> host_kind {
    return r.enumeration<host_kind>(1, static_cast<std::uint8_t>(host_kind::antikythera));
}
inline auto get_custody(rc::reader& r) -> key_custody {
    return r.enumeration<key_custody>(0, static_cast<std::uint8_t>(key_custody::software));
}
inline auto put(rc::writer& w, const helm_report& h) -> void {
    w.str(h.profile).u8(static_cast<std::uint8_t>(h.custody)).u8(h.service_vms).u8(h.split);
    w.u32(static_cast<std::uint32_t>(h.vms.size()));
    for (const auto& vm : h.vms) {
        w.u8(static_cast<std::uint8_t>(vm.service)).u8(static_cast<std::uint8_t>(vm.state));
        w.u32(vm.restarts);
    }
    w.i64(h.changed_ms);
}
inline auto put(rc::writer& w, const power_on_policy& p) -> void {
    w.u8(static_cast<std::uint8_t>(p.restore)).u32(p.delay_s);
}
inline auto get_recovery_entry(rc::reader& r) -> raft::recovery_entry {
    return r.enumeration<raft::recovery_entry>(
        0, static_cast<std::uint8_t>(raft::recovery_entry::operator_drill));
}
inline auto get_recovery_exit(rc::reader& r) -> raft::recovery_exit {
    return r.enumeration<raft::recovery_exit>(
        0, static_cast<std::uint8_t>(raft::recovery_exit::operator_ended));
}
inline auto put(rc::writer& w, const std::vector<std::uint64_t>& ids) -> void {
    w.u32(static_cast<std::uint32_t>(ids.size()));
    for (const auto id : ids) {
        w.u64(id);
    }
}
inline auto get_ids(rc::reader& r) -> std::vector<std::uint64_t> {
    const auto n = r.count(8, registry_limits::recovery_hosts);
    std::vector<std::uint64_t> out;
    out.reserve(n);
    for (std::uint32_t k = 0; k < n; ++k) {
        out.push_back(r.u64());
    }
    return out;
}
inline auto get_power_on_policy(rc::reader& r) -> power_on_policy {
    power_on_policy p;
    p.restore =
        r.enumeration<power_restore>(1, static_cast<std::uint8_t>(power_restore::last_state));
    p.delay_s = r.u32();
    return p;
}
inline auto put(rc::writer& w, const std::optional<power_policy_state>& s) -> void {
    w.boolean(s.has_value());
    if (!s) {
        return;
    }
    w.boolean(s->restore.has_value());
    if (s->restore) {
        w.u8(static_cast<std::uint8_t>(*s->restore));
    }
    w.boolean(s->delay_s.has_value());
    if (s->delay_s) {
        w.u32(*s->delay_s);
    }
}
inline auto get_power_policy_state(rc::reader& r) -> std::optional<power_policy_state> {
    if (!r.boolean()) {
        return std::nullopt;
    }
    power_policy_state s;
    if (r.boolean()) {
        s.restore =
            r.enumeration<power_restore>(1, static_cast<std::uint8_t>(power_restore::last_state));
    }
    if (r.boolean()) {
        s.delay_s = r.u32();
    }
    return s;
}
inline auto get_helm_report(rc::reader& r) -> helm_report {
    helm_report h;
    h.profile = r.str(registry_limits::name);
    h.custody = get_custody(r);
    h.service_vms = r.u8();
    h.split = r.u8();
    for (auto n = r.count(6, 2); n > 0; --n) {
        helm_service_vm vm;
        vm.service = get_service(r);
        vm.state =
            r.enumeration<helm_vm_state>(1, static_cast<std::uint8_t>(helm_vm_state::sanitizing));
        const auto restarts = r.u32();
        if (restarts > 0xFFFF) {
            throw registry_codec_error("metal registry codec: restarts past 65535");
        }
        vm.restarts = static_cast<std::uint16_t>(restarts);
        h.vms.push_back(vm);
    }
    h.changed_ms = r.i64();
    return h;
}
inline auto get_state(rc::reader& r) -> host_state {
    return r.enumeration<host_state>(first_host_state, last_host_state);
}
inline auto put_state(rc::writer& w, host_state s) -> void {
    w.u8(static_cast<std::uint8_t>(s));
}
inline auto get_step_kind(rc::reader& r) -> step_kind {
    return r.enumeration<step_kind>(1, last_step_kind);
}
inline auto get_goal(rc::reader& r) -> host_goal {
    return r.enumeration<host_goal>(0, static_cast<std::uint8_t>(host_goal::relayout));
}

/// The operation's kind byte and fields: the part a client token's digest
/// covers, with the actor.
inline auto put(rc::writer& w, const registry_operation& op) -> void {
    w.u8(static_cast<std::uint8_t>(op.index() + 1));
    std::visit(
        [&](const auto& c) {
            using T = std::decay_t<decltype(c)>;
            if constexpr (std::is_same_v<T, register_host_command>) {
                w.u8(static_cast<std::uint8_t>(c.cls))
                    .u8(static_cast<std::uint8_t>(c.role))
                    .u8(static_cast<std::uint8_t>(c.kind));
                put(w, c.identity);
                put(w, c.power);
                w.u64(c.image_id).str(c.boot_node).str(c.rack);
                put(w, c.layout);
                if (c.custody != key_custody::none) {
                    w.u8(static_cast<std::uint8_t>(c.custody));
                }
            } else if constexpr (std::is_same_v<T, update_host_command>) {
                w.u64(c.host_id).u64(c.expected_version);
                w.boolean(c.placement.has_value());
                if (c.placement) {
                    w.u8(static_cast<std::uint8_t>(c.placement->cls))
                        .u8(static_cast<std::uint8_t>(c.placement->role))
                        .u8(static_cast<std::uint8_t>(c.placement->kind));
                }
                w.boolean(c.identity.has_value());
                if (c.identity) {
                    put(w, *c.identity);
                }
                w.boolean(c.power.has_value());
                if (c.power) {
                    put(w, *c.power);
                }
                w.boolean(c.image_id.has_value());
                if (c.image_id) {
                    w.u64(*c.image_id);
                }
                w.boolean(c.boot_node.has_value());
                if (c.boot_node) {
                    w.str(*c.boot_node);
                }
                w.boolean(c.rack.has_value());
                if (c.rack) {
                    w.str(*c.rack);
                }
                w.boolean(c.layout.has_value());
                if (c.layout) {
                    put(w, *c.layout);
                }
                w.boolean(c.storage_link_mbps.has_value());
                if (c.storage_link_mbps) {
                    w.u32(*c.storage_link_mbps);
                }
                if (c.custody || c.allow_hosted_software) {
                    w.boolean(c.custody.has_value());
                    if (c.custody) {
                        w.u8(static_cast<std::uint8_t>(*c.custody));
                    }
                    w.boolean(c.allow_hosted_software.has_value());
                    if (c.allow_hosted_software) {
                        w.boolean(*c.allow_hosted_software);
                    }
                }
            } else if constexpr (std::is_same_v<T, transition_command>) {
                w.u64(c.host_id);
                put_state(w, c.from);
                put_state(w, c.to);
                w.u64(c.expected_version).str(c.reason).str(c.certificate_serial);
                put(w, c.pinned_pcrs);
                w.boolean(!c.wipe_token.empty());
                if (!c.wipe_token.empty()) {
                    w.octets(c.wipe_token);
                }
                const bool pcr = !c.provisioning_pcr.empty();
                if (!c.ak_public.empty() || !c.certificate_issuer.empty() || pcr) {
                    w.octets(c.ak_public);
                }
                if (!c.certificate_issuer.empty() || pcr) {
                    w.octets(c.certificate_issuer);
                }
                if (pcr) {
                    w.octets(c.provisioning_pcr);
                }
            } else if constexpr (std::is_same_v<T, set_certificate_command>) {
                w.u64(c.host_id).str(c.certificate_serial);
                const bool again = !c.ak_public.empty() || c.by_window;
                const bool pcr = !c.provisioning_pcr.empty() || again;
                if (!c.certificate_issuer.empty() || pcr) {
                    w.octets(c.certificate_issuer);
                }
                if (pcr) {
                    w.octets(c.provisioning_pcr);
                }
                if (again) {
                    w.octets(c.ak_public).boolean(c.by_window);
                }
            } else if constexpr (std::is_same_v<T, put_image_command>) {
                w.str(c.name)
                    .u8(static_cast<std::uint8_t>(c.role))
                    .u8(static_cast<std::uint8_t>(c.kind))
                    .str(c.s3_bucket)
                    .str(c.s3_key)
                    .octets(c.digest)
                    .octets(c.pcr11);
                const bool storage_vm = !c.storage_vm_descriptor.empty();
                const bool hull = !c.descriptor.empty() || !c.profile_sha256.empty() || storage_vm;
                if (!c.pcr13.empty() || hull) {
                    w.octets(c.pcr13);
                }
                if (hull) {
                    w.octets(c.descriptor).octets(c.profile_sha256);
                }
                if (storage_vm) {
                    w.octets(c.storage_vm_descriptor);
                }
            } else if constexpr (std::is_same_v<T, delete_image_command>) {
                w.u64(c.image_id);
            } else if constexpr (std::is_same_v<T, put_boot_node_command>) {
                w.str(c.id).octets(c.certificate_fingerprint).str(c.address);
            } else if constexpr (std::is_same_v<T, report_unclaimed_command>) {
                w.str(c.mac).u32(static_cast<std::uint32_t>(c.macs.size()));
                for (const auto& m : c.macs) {
                    w.str(m);
                }
                w.str(c.serial).octets(c.ek_hash).str(c.boot_node);
            } else if constexpr (std::is_same_v<T, discard_unclaimed_command>) {
                w.str(c.mac);
            } else if constexpr (std::is_same_v<T, set_goal_command>) {
                w.u64(c.host_id).u8(static_cast<std::uint8_t>(c.goal)).u64(c.expected_version);
                w.boolean(c.force).i64(c.drain_window_ms);
                // Only when there is one, so a command without it encodes
                // as it did before task 13 and its digest is unchanged.
                if (c.role) {
                    w.boolean(true)
                        .u8(static_cast<std::uint8_t>(c.role->role))
                        .u8(static_cast<std::uint8_t>(c.role->kind))
                        .u64(c.role->image_id);
                    put(w, c.role->layout);
                }
            } else if constexpr (std::is_same_v<T, open_window_command>) {
                w.u64(c.host_id).i64(c.duration_ms).boolean(c.confirm_fingerprint);
            } else if constexpr (std::is_same_v<T, confirm_window_command>) {
                w.u64(c.host_id).str(c.fingerprint);
            } else if constexpr (std::is_same_v<T, report_helm_command>) {
                w.u64(c.host_id);
                put(w, c.report);
            } else if constexpr (std::is_same_v<T, set_power_on_command>) {
                w.u64(c.host_id).u64(c.expected_version).boolean(c.tier.has_value());
                if (c.tier) {
                    w.u8(*c.tier);
                }
                w.boolean(c.power_domain.has_value());
                if (c.power_domain) {
                    w.str(*c.power_domain);
                }
                w.boolean(c.inrush_w.has_value());
                if (c.inrush_w) {
                    w.u32(*c.inrush_w);
                }
            } else if constexpr (std::is_same_v<T, put_power_domain_command>) {
                w.str(c.id).u64(c.expected_version).u32(c.budget_w).u32(c.hosts_per_slot);
            } else if constexpr (std::is_same_v<T, report_power_policy_command>) {
                w.u64(c.host_id);
                put(w, c.policy);
                put(w, c.state);
                w.str(c.error);
            } else if constexpr (std::is_same_v<T, begin_recovery_command>) {
                w.u8(static_cast<std::uint8_t>(c.entry)).i64(c.max_duration_ms);
            } else if constexpr (std::is_same_v<T, end_recovery_command>) {
                w.u8(static_cast<std::uint8_t>(c.exit));
                put(w, c.still_silent);
            } else if constexpr (std::is_same_v<T, begin_step_command>) {
                w.u64(c.host_id);
                put_state(w, c.state);
                w.u64(c.state_entered).u8(static_cast<std::uint8_t>(c.kind)).i64(c.deadline_ms);
            } else if constexpr (std::is_same_v<T, step_power_command>) {
                w.u64(c.host_id).u64(c.seq).u8(static_cast<std::uint8_t>(c.phase)).str(c.detail);
            } else if constexpr (std::is_same_v<T, report_step_command>) {
                w.u64(c.host_id).u64(c.seq).boolean(c.ok).str(c.detail);
            } else if constexpr (std::is_same_v<T, register_rack_command>) {
                w.str(c.id).str(c.spine).str(c.power_domain);
            } else if constexpr (std::is_same_v<T, update_rack_command>) {
                w.str(c.id).u64(c.expected_version).boolean(c.spine.has_value());
                if (c.spine) {
                    w.str(*c.spine);
                }
                w.boolean(c.power_domain.has_value());
                if (c.power_domain) {
                    w.str(*c.power_domain);
                }
            } else if constexpr (std::is_same_v<T, report_topology_command>) {
                w.u64(c.host_id);
                put(w, c.topology);
            } else if constexpr (std::is_same_v<T, report_checks_command>) {
                w.u64(c.host_id).u64(c.seq);
                put(w, c.report);
            } else if constexpr (std::is_same_v<T, report_wipe_command>) {
                w.u64(c.host_id).u64(c.seq).octets(c.token);
                put(w, c.report);
            } else if constexpr (std::is_same_v<T, begin_enrollment_command>) {
                w.u64(c.host_id);
                put(w, c.session);
            } else if constexpr (std::is_same_v<T, begin_service_enrollment_command>) {
                w.u64(c.host_id).u8(static_cast<std::uint8_t>(c.service));
                put(w, c.session);
            } else if constexpr (std::is_same_v<T, set_service_certificate_command>) {
                w.u64(c.host_id)
                    .u8(static_cast<std::uint8_t>(c.service))
                    .str(c.certificate_serial)
                    .octets(c.ak_public)
                    .octets(c.certificate_issuer);
            } else {
                // boot_node_seen_command, remove_boot_node_command
                w.str(c.id);
            }
        },
        op);
}

inline auto get_operation(rc::reader& r) -> registry_operation {
    switch (r.u8()) {
        case 1: {
            register_host_command c;
            c.cls = get_class(r);
            c.role = get_role(r);
            c.kind = get_kind(r);
            c.identity = get_identity(r);
            c.power = get_power(r);
            c.image_id = r.u64();
            c.boot_node = r.str(registry_limits::name);
            // The operation ends the command, so a field appended later is
            // present exactly when bytes remain.
            if (!r.rest().empty()) {
                c.rack = r.str(registry_limits::name);
            }
            if (!r.rest().empty()) {
                c.layout = get_layout(r);
            }
            if (!r.rest().empty()) {
                c.custody = get_custody(r);
            }
            return c;
        }
        case 2: {
            update_host_command c;
            c.host_id = r.u64();
            c.expected_version = r.u64();
            if (r.boolean()) {
                host_placement p;
                p.cls = get_class(r);
                p.role = get_role(r);
                p.kind = get_kind(r);
                c.placement = p;
            }
            if (r.boolean()) {
                c.identity = get_identity(r);
            }
            if (r.boolean()) {
                c.power = get_power(r);
            }
            if (r.boolean()) {
                c.image_id = r.u64();
            }
            if (r.boolean()) {
                c.boot_node = r.str(registry_limits::name);
            }
            if (!r.rest().empty() && r.boolean()) {
                c.rack = r.str(registry_limits::name);
            }
            if (!r.rest().empty() && r.boolean()) {
                c.layout = get_layout(r);
            }
            if (!r.rest().empty() && r.boolean()) {
                c.storage_link_mbps = r.u32();
            }
            if (!r.rest().empty()) {
                if (r.boolean()) {
                    c.custody = get_custody(r);
                }
                if (r.boolean()) {
                    c.allow_hosted_software = r.boolean();
                }
            }
            return c;
        }
        case 3: {
            transition_command c;
            c.host_id = r.u64();
            c.from = get_state(r);
            c.to = get_state(r);
            c.expected_version = r.u64();
            c.reason = r.str(registry_limits::reason);
            c.certificate_serial = r.str(registry_limits::certificate_serial);
            c.pinned_pcrs = get_pcrs(r);
            if (!r.rest().empty() && r.boolean()) {
                c.wipe_token = r.octets(wipe_limits::token);
            }
            if (!r.rest().empty()) {
                c.ak_public = r.octets(registry_limits::tpm_object);
            }
            if (!r.rest().empty()) {
                c.certificate_issuer = r.octets(registry_limits::hash);
            }
            if (!r.rest().empty()) {
                c.provisioning_pcr = r.octets(registry_limits::hash);
            }
            return c;
        }
        case 4: {
            set_certificate_command c;
            c.host_id = r.u64();
            c.certificate_serial = r.str(registry_limits::certificate_serial);
            if (!r.rest().empty()) {
                c.certificate_issuer = r.octets(registry_limits::hash);
            }
            if (!r.rest().empty()) {
                c.provisioning_pcr = r.octets(registry_limits::hash);
            }
            if (!r.rest().empty()) {
                c.ak_public = r.octets(registry_limits::tpm_object);
                c.by_window = r.boolean();
            }
            return c;
        }
        case 5: {
            put_image_command c;
            c.name = r.str(registry_limits::name);
            c.role = get_role(r);
            c.kind = get_kind(r);
            c.s3_bucket = r.str(registry_limits::text);
            c.s3_key = r.str(registry_limits::text);
            c.digest = r.octets(registry_limits::hash);
            c.pcr11 = r.octets(registry_limits::hash);
            if (!r.rest().empty()) {
                c.pcr13 = r.octets(registry_limits::hash);
            }
            if (!r.rest().empty()) {
                c.descriptor = r.octets(host_image_descriptor_size);
                c.profile_sha256 = r.octets(registry_limits::hash);
            }
            if (!r.rest().empty()) {
                c.storage_vm_descriptor = r.octets(host_image_descriptor_size);
            }
            return c;
        }
        case 6:
            return delete_image_command{.image_id = r.u64()};
        case 7: {
            put_boot_node_command c;
            c.id = r.str(registry_limits::name);
            c.certificate_fingerprint = r.octets(registry_limits::hash);
            c.address = r.str(registry_limits::text);
            return c;
        }
        case 8:
            return boot_node_seen_command{.id = r.str(registry_limits::name)};
        case 9:
            return remove_boot_node_command{.id = r.str(registry_limits::name)};
        case 10: {
            report_unclaimed_command c;
            c.mac = r.str(17);
            const auto n = r.count(4, registry_limits::macs);
            for (std::uint32_t i = 0; i < n; ++i) {
                c.macs.push_back(r.str(17));
            }
            c.serial = r.str(registry_limits::serial);
            c.ek_hash = r.octets(registry_limits::hash);
            c.boot_node = r.str(registry_limits::name);
            return c;
        }
        case 11:
            return discard_unclaimed_command{.mac = r.str(17)};
        case 12: {
            set_goal_command c;
            c.host_id = r.u64();
            c.goal = get_goal(r);
            c.expected_version = r.u64();
            if (!r.rest().empty()) {
                c.force = r.boolean();
                c.drain_window_ms = r.i64();
            }
            if (!r.rest().empty() && r.boolean()) {
                role_change rc;
                rc.role = get_role(r);
                rc.kind = get_kind(r);
                rc.image_id = r.u64();
                rc.layout = get_layout(r);
                c.role = std::move(rc);
            }
            return c;
        }
        case 13: {
            open_window_command c;
            c.host_id = r.u64();
            c.duration_ms = r.i64();
            c.confirm_fingerprint = !r.rest().empty() && r.boolean();
            return c;
        }
        case 14: {
            begin_step_command c;
            c.host_id = r.u64();
            c.state = get_state(r);
            c.state_entered = r.u64();
            c.kind = get_step_kind(r);
            c.deadline_ms = r.i64();
            return c;
        }
        case 15: {
            step_power_command c;
            c.host_id = r.u64();
            c.seq = r.u64();
            c.phase = r.enumeration<power_phase>(1, static_cast<std::uint8_t>(power_phase::failed));
            c.detail = r.str(registry_limits::reason);
            return c;
        }
        case 16: {
            report_step_command c;
            c.host_id = r.u64();
            c.seq = r.u64();
            c.ok = r.boolean();
            c.detail = r.str(registry_limits::reason);
            return c;
        }
        case 17: {
            register_rack_command c;
            c.id = r.str(registry_limits::name);
            c.spine = r.str(registry_limits::name);
            c.power_domain = r.str(registry_limits::name);
            return c;
        }
        case 18: {
            update_rack_command c;
            c.id = r.str(registry_limits::name);
            c.expected_version = r.u64();
            if (r.boolean()) {
                c.spine = r.str(registry_limits::name);
            }
            if (r.boolean()) {
                c.power_domain = r.str(registry_limits::name);
            }
            return c;
        }
        case 19: {
            report_topology_command c;
            c.host_id = r.u64();
            c.topology = get_topology(r);
            return c;
        }
        case 20: {
            report_checks_command c;
            c.host_id = r.u64();
            c.seq = r.u64();
            c.report = get_check_report(r);
            return c;
        }
        case 21: {
            report_wipe_command c;
            c.host_id = r.u64();
            c.seq = r.u64();
            c.token = r.octets(wipe_limits::token);
            c.report = get_wipe_report(r);
            return c;
        }
        case 22: {
            begin_enrollment_command c;
            c.host_id = r.u64();
            c.session = get_session(r);
            return c;
        }
        case 23: {
            begin_service_enrollment_command c;
            c.host_id = r.u64();
            c.service = get_service(r);
            c.session = get_session(r);
            return c;
        }
        case 24: {
            set_service_certificate_command c;
            c.host_id = r.u64();
            c.service = get_service(r);
            c.certificate_serial = r.str(registry_limits::certificate_serial);
            c.ak_public = r.octets(registry_limits::tpm_object);
            c.certificate_issuer = r.octets(registry_limits::hash);
            return c;
        }
        case 25: {
            confirm_window_command c;
            c.host_id = r.u64();
            c.fingerprint = r.str(registry_limits::hash * 2);
            return c;
        }
        case 26: {
            report_helm_command c;
            c.host_id = r.u64();
            c.report = get_helm_report(r);
            return c;
        }
        case 27: {
            set_power_on_command c;
            c.host_id = r.u64();
            c.expected_version = r.u64();
            if (r.boolean()) {
                c.tier = r.u8();
            }
            if (r.boolean()) {
                c.power_domain = r.str(registry_limits::name);
            }
            if (r.boolean()) {
                c.inrush_w = r.u32();
            }
            return c;
        }
        case 28: {
            put_power_domain_command c;
            c.id = r.str(registry_limits::name);
            c.expected_version = r.u64();
            c.budget_w = r.u32();
            c.hosts_per_slot = r.u32();
            return c;
        }
        case 29: {
            report_power_policy_command c;
            c.host_id = r.u64();
            c.policy = get_power_on_policy(r);
            c.state = get_power_policy_state(r);
            c.error = r.str(registry_limits::reason);
            return c;
        }
        case 30: {
            begin_recovery_command c;
            c.entry = get_recovery_entry(r);
            c.max_duration_ms = r.i64();
            return c;
        }
        case 31: {
            end_recovery_command c;
            c.exit = get_recovery_exit(r);
            c.still_silent = get_ids(r);
            return c;
        }
        default:
            throw registry_codec_error("metal registry codec: unknown command");
    }
}

}  // namespace detail

/// Command bytes: `now_ms`, the client token, then the actor and the
/// operation, which are what a token's digest covers.
[[nodiscard]] inline auto encode_command(const registry_command& c) -> std::vector<std::byte> {
    registry_codec::writer w;
    w.i64(c.now_ms).str(c.client_token).str(c.actor);
    detail::put(w, c.op);
    return w.take();
}

[[nodiscard]] inline auto decode_command(std::span<const std::byte> bytes) -> registry_command {
    registry_codec::reader r(bytes);
    registry_command c;
    c.now_ms = r.i64();
    c.client_token = r.str(registry_limits::client_token);
    c.actor = r.str(registry_limits::actor);
    c.op = detail::get_operation(r);
    r.expect_end("command");
    return c;
}

// ---- results ----------------------------------------------------------------

enum class registry_status : std::uint8_t {
    ok = 0,
    /// The command did not decode.
    invalid,
    /// A field breaks a rule; `detail` says which.
    invalid_parameter,
    /// No such host, image or boot node.
    not_found,
    /// The host is not in the transition's `from` state; `state` is where
    /// it is.
    wrong_state,
    /// The table does not allow this transition from that state.
    transition_not_allowed,
    /// The update named a version that is no longer current.
    version_mismatch,
    /// Another host that is not retired presents this EK, MAC or serial;
    /// `id` is that host.
    identity_in_use,
    /// An image with that name exists with different fields.
    image_exists,
    /// A host that is not retired still uses the image or boot node.
    in_use,
    /// The client token was used for a different command.
    token_mismatch,
    /// The unclaimed table is full.
    full,
    /// A rack of that id exists with different fields.
    exists,
    /// A wipe report without the host's one-use token (task 12).
    forbidden,
};
inline constexpr std::uint8_t last_registry_status =
    static_cast<std::uint8_t>(registry_status::forbidden);

struct registry_result {
    registry_status status = registry_status::ok;
    /// The host, image or claiming host the command was about.
    std::uint64_t id = 0;
    /// The host's or boot node's version after the command.
    std::uint64_t version = 0;
    /// The host's state after the command (or where it is, on
    /// `wrong_state`).
    host_state state = host_state::registered;
    /// A put that found the same record, or a report a host claims.
    bool existing = false;
    std::string detail;

    [[nodiscard]] auto ok() const noexcept -> bool { return status == registry_status::ok; }

    friend auto operator==(const registry_result&, const registry_result&) -> bool = default;
};

[[nodiscard]] inline auto encode_result(const registry_result& r) -> std::vector<std::byte> {
    registry_codec::writer w;
    w.u8(static_cast<std::uint8_t>(r.status)).u64(r.id).u64(r.version);
    detail::put_state(w, r.state);
    w.boolean(r.existing).str(r.detail);
    return w.take();
}

[[nodiscard]] inline auto decode_result(std::span<const std::byte> bytes) -> registry_result {
    registry_codec::reader r(bytes);
    registry_result out;
    out.status = r.enumeration<registry_status>(0, last_registry_status);
    out.id = r.u64();
    out.version = r.u64();
    out.state = detail::get_state(r);
    out.existing = r.boolean();
    out.detail = r.str(registry_limits::reason + registry_limits::text);
    r.expect_end("result");
    return out;
}

// ---- the state machine ------------------------------------------------------

template<typename LogIndex = std::uint64_t>
requires log_index<LogIndex>
class registry_state_machine {
public:
    // ---- kythira::state_machine -----------------------------------------

    auto apply(const std::vector<std::byte>& command, LogIndex index) -> std::vector<std::byte> {
        _last_applied = index;
        registry_command c;
        std::span<const std::byte> covered;
        try {
            registry_codec::reader r(command);
            c.now_ms = r.i64();
            c.client_token = r.str(registry_limits::client_token);
            covered = r.rest();
            c.actor = r.str(registry_limits::actor);
            c.op = detail::get_operation(r);
            r.expect_end("command");
        } catch (const registry_codec_error& e) {
            return encode_result({.status = registry_status::invalid, .detail = e.what()});
        }
        _clock_ms = std::max(_clock_ms, c.now_ms);
        prune();

        bytes token_digest;
        if (!c.client_token.empty()) {
            token_digest = tpm2::digest(
                tpm2::alg::sha256,
                std::span(reinterpret_cast<const std::uint8_t*>(covered.data()), covered.size()));
            if (auto it = _tokens.find(c.client_token); it != _tokens.end()) {
                if (it->second.digest != token_digest) {
                    return encode_result({.status = registry_status::token_mismatch,
                                          .detail = "client token used for another command"});
                }
                return it->second.result;
            }
        }
        auto res = std::visit([&](const auto& op) { return this->apply_one(c, op); }, c.op);
        if (res.ok()) {
            after_apply(c, res);
        }
        auto result = encode_result(res);
        if (!c.client_token.empty()) {
            _tokens.insert_or_assign(c.client_token, token_entry{.digest = std::move(token_digest),
                                                                 .result = result,
                                                                 .at_ms = _clock_ms});
        }
        return result;
    }

    [[nodiscard]] auto get_state() const -> std::vector<std::byte> {
        registry_codec::writer w;
        w.u8(snapshot_version)
            .u64(_next_host_id)
            .u64(_next_image_id)
            .i64(_clock_ms)
            .i64(_last_prune_ms);
        w.u32(static_cast<std::uint32_t>(_hosts.size()));
        for (const auto& [id, h] : _hosts) {
            put_host(w, h);
        }
        w.u32(static_cast<std::uint32_t>(_images.size()));
        for (const auto& [id, i] : _images) {
            w.u64(i.image_id)
                .str(i.name)
                .u8(static_cast<std::uint8_t>(i.role))
                .u8(static_cast<std::uint8_t>(i.kind))
                .str(i.s3_bucket)
                .str(i.s3_key)
                .octets(i.digest)
                .octets(i.pcr11)
                .octets(i.pcr13)
                .octets(i.descriptor)
                .octets(i.profile_sha256)
                .octets(i.storage_vm_descriptor)
                .i64(i.created_ms);
        }
        w.u32(static_cast<std::uint32_t>(_boot_nodes.size()));
        for (const auto& [id, b] : _boot_nodes) {
            w.str(b.id)
                .octets(b.certificate_fingerprint)
                .str(b.address)
                .u64(b.version)
                .i64(b.registered_ms)
                .i64(b.last_seen_ms);
        }
        w.u32(static_cast<std::uint32_t>(_unclaimed.size()));
        for (const auto& [mac, u] : _unclaimed) {
            w.str(u.mac).u32(static_cast<std::uint32_t>(u.macs.size()));
            for (const auto& m : u.macs) {
                w.str(m);
            }
            w.str(u.serial)
                .octets(u.ek_hash)
                .str(u.boot_node)
                .i64(u.first_ms)
                .i64(u.last_ms)
                .u64(u.reports);
        }
        w.u32(static_cast<std::uint32_t>(_tokens.size()));
        for (const auto& [token, t] : _tokens) {
            w.str(token).octets(t.digest).u32(static_cast<std::uint32_t>(t.result.size()));
            w.raw(t.result);
            w.i64(t.at_ms);
        }
        w.u32(static_cast<std::uint32_t>(_racks.size()));
        for (const auto& [id, rk] : _racks) {
            w.str(rk.id).str(rk.spine).str(rk.power_domain).u64(rk.version).i64(rk.created_ms);
        }
        w.u32(static_cast<std::uint32_t>(_power_domains.size()));
        for (const auto& [id, d] : _power_domains) {
            w.str(d.id).u32(d.budget_w).u32(d.hosts_per_slot).u64(d.version).i64(d.created_ms);
        }
        const auto& rv = _recovery;
        w.boolean(rv.active)
            .u8(static_cast<std::uint8_t>(rv.entry))
            .i64(rv.began_ms)
            .i64(rv.ends_by_ms)
            .boolean(rv.exit.has_value());
        if (rv.exit) {
            w.u8(static_cast<std::uint8_t>(*rv.exit));
        }
        w.i64(rv.ended_ms);
        detail::put(w, rv.still_silent);
        detail::put(w, rv.window_hosts);
        w.u64(rv.version);
        return w.take();
    }

    auto restore_from_snapshot(const std::vector<std::byte>& snapshot, LogIndex index) -> void {
        registry_state_machine incoming;
        incoming.deserialize(snapshot);
        *this = std::move(incoming);
        _last_applied = index;
    }

    // ---- reads ----------------------------------------------------------

    [[nodiscard]] auto last_applied() const noexcept -> LogIndex { return _last_applied; }
    [[nodiscard]] auto clock_ms() const noexcept -> std::int64_t { return _clock_ms; }
    /// The id the next registration gets; every id below it was used once.
    [[nodiscard]] auto next_host_id() const noexcept -> std::uint64_t { return _next_host_id; }

    [[nodiscard]] auto host(std::uint64_t id) const -> const host_record* {
        auto it = _hosts.find(id);
        return it == _hosts.end() ? nullptr : &it->second;
    }
    /// Every host, tombstones included, by `host_id`.
    [[nodiscard]] auto hosts() const -> const std::map<std::uint64_t, host_record>& {
        return _hosts;
    }
    /// The host that is not retired and presents this MAC, EK hash or
    /// serial.
    [[nodiscard]] auto host_by_mac(const std::string& mac) const -> std::optional<std::uint64_t> {
        return find(_by_mac, mac);
    }
    [[nodiscard]] auto host_by_ek(const bytes& ek_hash) const -> std::optional<std::uint64_t> {
        return find(_by_ek, ek_hash);
    }
    [[nodiscard]] auto host_by_serial(const std::string& serial) const
        -> std::optional<std::uint64_t> {
        return find(_by_serial, serial);
    }

    [[nodiscard]] auto image(std::uint64_t id) const -> const image_record* {
        auto it = _images.find(id);
        return it == _images.end() ? nullptr : &it->second;
    }
    [[nodiscard]] auto images() const -> const std::map<std::uint64_t, image_record>& {
        return _images;
    }
    [[nodiscard]] auto boot_node(const std::string& id) const -> const boot_node_record* {
        auto it = _boot_nodes.find(id);
        return it == _boot_nodes.end() ? nullptr : &it->second;
    }
    [[nodiscard]] auto boot_nodes() const -> const std::map<std::string, boot_node_record>& {
        return _boot_nodes;
    }
    [[nodiscard]] auto rack(const std::string& id) const -> const rack_record* {
        auto it = _racks.find(id);
        return it == _racks.end() ? nullptr : &it->second;
    }
    [[nodiscard]] auto racks() const -> const std::map<std::string, rack_record>& { return _racks; }
    [[nodiscard]] auto unclaimed() const -> const std::map<std::string, unclaimed_report>& {
        return _unclaimed;
    }

    // ---- the power-on order (az-cold-start task 2) -----------------------

    [[nodiscard]] auto power_domain(const std::string& id) const -> const power_domain_record* {
        auto it = _power_domains.find(id);
        return it == _power_domains.end() ? nullptr : &it->second;
    }
    [[nodiscard]] auto power_domains() const -> const std::map<std::string, power_domain_record>& {
        return _power_domains;
    }

    // ---- recovery mode (az-cold-start task 12) ---------------------------

    [[nodiscard]] auto recovery() const noexcept -> const recovery_record& { return _recovery; }
    /// The power domain `h` is in: its own, else its rack's, else none
    /// (empty), which is one domain of its own for slots.
    [[nodiscard]] auto effective_power_domain(const host_record& h) const -> std::string {
        if (!h.power_on.power_domain.empty()) {
            return h.power_on.power_domain;
        }
        if (const auto* rk = rack(h.rack)) {
            return rk->power_domain;
        }
        return {};
    }
    /// Its power-on slot within its power domain and tier; nothing for a
    /// retired or lost host, which takes none.
    [[nodiscard]] auto power_on_slot(std::uint64_t host_id) const -> std::optional<std::uint32_t> {
        auto it = _slots.find(host_id);
        if (it == _slots.end()) {
            return std::nullopt;
        }
        return it->second;
    }
    /// What its BMC (or helm) should hold (Requirement 5.2): power on
    /// after `tier_delay[tier] + slot × slot_interval + jitter`, and stay
    /// off once retired or lost.
    [[nodiscard]] auto power_on_policy_for(const host_record& h) const -> power_on_policy {
        const auto slot = power_on_slot(h.host_id);
        if (!slot) {
            return {.restore = power_restore::always_off, .delay_s = 0};
        }
        const auto& t = default_power_on_timing;
        const auto tier = std::min<std::uint8_t>(h.power_on.tier, max_power_on_tier);
        return {.restore = power_restore::always_on,
                .delay_s = t.tier_delay_s.at(tier) + (*slot * t.slot_interval_s) +
                           power_on_jitter_s(h.host_id, t)};
    }
    /// Why `h`'s slot cannot keep to its domain's budget, or nothing: a
    /// host that draws more than the budget alone, which a rack moved into
    /// the domain can bring (SetHostPowerOn and PutPowerDomain refuse it).
    [[nodiscard]] auto power_on_fault(const host_record& h) const -> std::optional<std::string> {
        const auto* d = power_domain(effective_power_domain(h));
        if (d != nullptr && d->budget_w != 0 && h.power_on.inrush_w > d->budget_w &&
            power_on_slot(h.host_id)) {
            return "inrush " + std::to_string(h.power_on.inrush_w) +
                   " W is more than power domain " + d->id + "'s budget of " +
                   std::to_string(d->budget_w) + " W";
        }
        return std::nullopt;
    }
    [[nodiscard]] auto client_token_count() const noexcept -> std::size_t { return _tokens.size(); }

private:
    /// 2 added racks (task 2b): each host's rack after its events, and the
    /// rack section after the client tokens. Version 1 still restores.
    /// 3 added service layouts (task 18): each host's layout after its rack.
    /// 4 added drain options (task 11) after the layout.
    /// 5 added the staged layout and the reported topology (task 19) after
    /// the drain options.
    /// 17 added each host's power-on tier, domain, inrush and BMC report
    /// (az-cold-start task 2) after its helm report, and the power domain
    /// section after the racks; older hosts take their role's tier.
    static constexpr std::uint8_t snapshot_version = 20;
    static constexpr std::uint8_t first_snapshot_version = 1;
    static constexpr std::int64_t prune_interval_ms = 60'000;

    struct token_entry {
        bytes digest;
        std::vector<std::byte> result;
        std::int64_t at_ms = 0;
    };

    template<typename Map, typename Key>
    [[nodiscard]] static auto find(const Map& m, const Key& k) -> std::optional<std::uint64_t> {
        auto it = m.find(k);
        if (it == m.end()) {
            return std::nullopt;
        }
        return it->second;
    }

    [[nodiscard]] static auto fail(registry_status s, std::string detail) -> registry_result {
        return {.status = s, .detail = std::move(detail)};
    }

    /// Expired unclaimed reports and client tokens go, at most once a
    /// minute of registry time, so every replica prunes at the same entry.
    auto prune() -> void {
        if (_clock_ms < _last_prune_ms + prune_interval_ms) {
            return;
        }
        _last_prune_ms = _clock_ms;
        std::erase_if(_unclaimed, [&](const auto& kv) {
            return kv.second.last_ms + unclaimed_lifetime_ms <= _clock_ms;
        });
        std::erase_if(_tokens, [&](const auto& kv) {
            return kv.second.at_ms + client_token_lifetime_ms <= _clock_ms;
        });
    }

    // ---- identity index (hosts that are not retired) ----------------------

    auto index(const host_record& h) -> void {
        if (h.state == host_state::retired) {
            return;
        }
        if (!h.identity.ek_hash.empty()) {
            _by_ek[h.identity.ek_hash] = h.host_id;
        }
        for (const auto& m : h.identity.macs) {
            _by_mac[m] = h.host_id;
        }
        if (!h.identity.serial.empty()) {
            _by_serial[h.identity.serial] = h.host_id;
        }
    }
    auto unindex(const host_record& h) -> void {
        if (!h.identity.ek_hash.empty()) {
            _by_ek.erase(h.identity.ek_hash);
        }
        for (const auto& m : h.identity.macs) {
            _by_mac.erase(m);
        }
        if (!h.identity.serial.empty()) {
            _by_serial.erase(h.identity.serial);
        }
    }
    /// The live host other than `self` that presents any part of `id`.
    [[nodiscard]] auto identity_conflict(const host_identity& id, std::uint64_t self) const
        -> std::optional<registry_result> {
        auto clash = [&](std::optional<std::uint64_t> other,
                         const std::string& what) -> std::optional<registry_result> {
            if (other && *other != self) {
                registry_result r = fail(registry_status::identity_in_use,
                                         what + " is host " + std::to_string(*other) + "'s");
                r.id = *other;
                return r;
            }
            return std::nullopt;
        };
        if (!id.ek_hash.empty()) {
            if (auto r = clash(host_by_ek(id.ek_hash), "the EK")) {
                return r;
            }
        }
        for (const auto& m : id.macs) {
            if (auto r = clash(host_by_mac(m), "MAC address " + m)) {
                return r;
            }
        }
        if (!id.serial.empty()) {
            if (auto r = clash(host_by_serial(id.serial), "serial " + id.serial)) {
                return r;
            }
        }
        return std::nullopt;
    }

    /// The rules a whole host record must satisfy after a register or an
    /// update.
    [[nodiscard]] auto record_fault(const host_record& h) const -> std::optional<std::string> {
        if (auto f = placement_fault(h.cls, h.role, h.kind)) {
            return f;
        }
        if (auto f = identity_fault(h.identity)) {
            return f;
        }
        if (auto f = power_fault(h.power, h.kind)) {
            return f;
        }
        // Only helm in KVM guests on an antikythera host reports a custody
        // (Requirement 6.7), and only its hosts can run hosted_software work.
        if (h.kind != host_kind::antikythera && h.custody != key_custody::none) {
            return "only an antikythera host reports where helm keeps its keys";
        }
        if (h.kind != host_kind::antikythera && h.allow_hosted_software) {
            return "only an antikythera host can be allowed hosted_software work";
        }
        if (h.image_id != 0) {
            const auto* i = image(h.image_id);
            if (i == nullptr) {
                return "no image " + std::to_string(h.image_id);
            }
            if (i->role != h.role || i->kind != h.kind) {
                return "image " + i->name + " is for " + std::string(to_string(i->role)) + "/" +
                       std::string(to_string(i->kind)) + ", not " + std::string(to_string(h.role)) +
                       "/" + std::string(to_string(h.kind));
            }
        }
        if (!h.boot_node.empty() && boot_node(h.boot_node) == nullptr) {
            return "no boot node " + h.boot_node;
        }
        if (!h.rack.empty() && rack(h.rack) == nullptr) {
            return "no rack " + h.rack;
        }
        // The layout it runs from its next boot on: a staged change is
        // judged against the class and role the host will boot with.
        if (h.pending_role) {
            host_record next = h;
            next.role = h.pending_role->role;
            if (auto f = layout_host_fault(next, h.next_layout())) {
                return f;
            }
        } else if (auto f = layout_host_fault(h, h.next_layout())) {
            return f;
        }
        return std::nullopt;
    }

    /// The rules a layout adds to the host that carries it (Requirement
    /// 17.1-17.2, 17.5, 17.11).
    [[nodiscard]] static auto layout_host_fault(const host_record& h, const service_layout& l)
        -> std::optional<std::string> {
        if (l == service_layout{}) {
            return std::nullopt;
        }
        if (h.cls != host_class::storage || h.role != host_role::vm_host) {
            return "only a storage vm_host carries a service layout";
        }
        if (auto f = layout_fault(l)) {
            return f;
        }
        if (l.find(service_kind::s3_storage) != nullptr && h.identity.ek_hash.empty()) {
            return "an S3 service VM enrolls through the host's TPM, and this host has none";
        }
        // A mixed layout is judged against the last topology the host
        // reported; with none yet, its first checks judge it (and fail a
        // host that does not meet the split).
        if (h.topology) {
            if (auto f = socket_split_fault(l, *h.topology)) {
                return "the socket split is not met: " + *f;
            }
        }
        return std::nullopt;
    }

    /// What an event says about a layout: services and drive counts, never
    /// more than history needs.
    [[nodiscard]] static auto layout_summary(const service_layout& l) -> std::string {
        if (l.empty()) {
            return "layout none";
        }
        std::string out = "layout";
        for (const auto& vm : l.vms) {
            out += (out.size() == 6 ? " " : ", ") + std::string(to_string(vm.service)) + " (" +
                   std::to_string(vm.drives.size()) + " drives)";
        }
        return out + (l.mixed ? ", mixed" : "");
    }

    auto append_event(host_record& h, const registry_command& c, event_kind kind, host_state from,
                      host_state to, std::string detail) -> void {
        h.events.push_back({.seq = h.events.size() + 1,
                            .time_ms = _clock_ms,
                            .kind = kind,
                            .from = from,
                            .to = to,
                            .actor = c.actor,
                            .detail = std::move(detail)});
        ++h.version;
    }

    [[nodiscard]] static auto host_result(const host_record& h) -> registry_result {
        return {.id = h.host_id, .version = h.version, .state = h.state};
    }

    // ---- operations --------------------------------------------------------

    auto apply_one(const registry_command& c, const register_host_command& op) -> registry_result {
        host_record h;
        h.cls = op.cls;
        h.role = op.role;
        h.kind = op.kind;
        h.identity = op.identity;
        h.power = op.power;
        h.image_id = op.image_id;
        h.boot_node = op.boot_node;
        h.rack = op.rack;
        h.layout = op.layout;
        h.custody = op.custody;
        h.power_on.tier = default_power_on_tier(op.role);
        if (auto f = record_fault(h)) {
            return fail(registry_status::invalid_parameter, *f);
        }
        if (auto conflict = identity_conflict(h.identity, 0)) {
            return *conflict;
        }
        h.host_id = _next_host_id++;
        h.created_ms = _clock_ms;
        append_event(h, c, event_kind::registered, host_state::registered, host_state::registered,
                     std::string(to_string(h.cls)) + " " + std::string(to_string(h.role)) + "/" +
                         std::string(to_string(h.kind)) + ", " +
                         std::string(to_string(h.power.driver)) + " driver");
        h.state_entered = h.events.size();
        index(h);
        auto r = host_result(h);
        _hosts.emplace(h.host_id, std::move(h));
        return r;
    }

    auto apply_one(const registry_command& c, const update_host_command& op) -> registry_result {
        auto it = _hosts.find(op.host_id);
        if (it == _hosts.end()) {
            return fail(registry_status::not_found, "no host " + std::to_string(op.host_id));
        }
        const host_record& cur = it->second;
        if (op.expected_version != 0 && op.expected_version != cur.version) {
            auto r = fail(registry_status::version_mismatch,
                          "host is at version " + std::to_string(cur.version));
            r.id = cur.host_id;
            r.version = cur.version;
            r.state = cur.state;
            return r;
        }
        if (cur.state == host_state::retired) {
            return fail(registry_status::wrong_state, "a retired host cannot change");
        }
        // Before enrollment means registered or discovered, or failed from
        // one of those.
        const host_state effective = cur.state == host_state::failed ? cur.failed_from : cur.state;
        const bool before_enrollment =
            effective == host_state::registered || effective == host_state::discovered;
        host_record next = cur;
        std::vector<std::string> changed;
        if (op.placement && (op.placement->cls != cur.cls || op.placement->role != cur.role ||
                             op.placement->kind != cur.kind)) {
            // After enrollment a role change drains the host and wipes its
            // data drives first (task 13, Requirement 12.2): it is the
            // reprovision goal's, never an update's.
            if (!before_enrollment) {
                return fail(registry_status::wrong_state,
                            "class, role and kind change here only before enrollment; after it, "
                            "ReprovisionHost with a Role drains the host and wipes its data "
                            "drives (Requirement 12.2)");
            }
            next.cls = op.placement->cls;
            next.role = op.placement->role;
            next.kind = op.placement->kind;
            changed.emplace_back(std::string(to_string(next.cls)) + " " +
                                 std::string(to_string(next.role)) + "/" +
                                 std::string(to_string(next.kind)));
        }
        if (op.identity && *op.identity != cur.identity) {
            if (!before_enrollment) {
                return fail(registry_status::wrong_state,
                            "identity changes only before enrollment");
            }
            next.identity = *op.identity;
            changed.emplace_back("identity");
        }
        if (op.power && *op.power != cur.power) {
            next.power = *op.power;
            // Never the address or credentials themselves (Requirement 2.5).
            changed.emplace_back(std::string(to_string(next.power.driver)) + " driver settings");
        }
        if (op.image_id && *op.image_id != cur.image_id) {
            next.image_id = *op.image_id;
            changed.emplace_back("image " + std::to_string(next.image_id));
        }
        if (op.boot_node && *op.boot_node != cur.boot_node) {
            next.boot_node = *op.boot_node;
            changed.emplace_back("boot node " + (next.boot_node.empty() ? "none" : next.boot_node));
        }
        // Where a machine stands can change in any state: moving it is the
        // operator's to record (Requirement 1.7).
        if (op.rack && *op.rack != cur.rack) {
            next.rack = *op.rack;
            changed.emplace_back("rack " + (next.rack.empty() ? "none" : next.rack));
        }
        // Before enrollment nothing runs the layout: it changes at once.
        // After, the change is staged and applied at the next boot (task
        // 19, Requirement 17.7); on a host in service that boot is the
        // relayout goal's, which drains what the change takes from first.
        // Asking for the layout the host runs drops a staged change.
        if (op.layout && *op.layout != cur.next_layout()) {
            if (cur.pending_role) {
                return fail(registry_status::wrong_state,
                            "the host's next layout comes with its role change");
            }
            if (before_enrollment) {
                next.layout = *op.layout;
                changed.emplace_back(layout_summary(next.layout));
            } else {
                const bool stageable =
                    effective == host_state::in_service || effective == host_state::cordoned ||
                    effective == host_state::draining || effective == host_state::drained;
                if (!stageable) {
                    return fail(registry_status::wrong_state,
                                "a service layout changes before enrollment, in service, or "
                                "on the way to or at drained; not while the host boots");
                }
                if (*op.layout == cur.layout) {
                    next.pending_layout.reset();
                    changed.emplace_back("staged layout dropped");
                    if (next.goal == host_goal::relayout && cur.state == host_state::in_service) {
                        next.goal = host_goal::none;
                    }
                } else {
                    next.pending_layout = *op.layout;
                    changed.emplace_back("staged " + layout_summary(*op.layout) +
                                         " for the next boot");
                    if (cur.state == host_state::in_service &&
                        (cur.goal == host_goal::none || cur.goal == host_goal::in_service)) {
                        next.goal = host_goal::relayout;
                        changed.emplace_back("goal relayout");
                    }
                }
            }
        }
        if (op.custody && *op.custody != cur.custody) {
            // Part of the hardware identity: it changes with what helm
            // reports, and the next enrollment is judged by it.
            if (!before_enrollment) {
                return fail(registry_status::wrong_state,
                            "key custody changes only before enrollment");
            }
            next.custody = *op.custody;
            changed.emplace_back("key custody " + std::string(to_string(next.custody)));
        }
        if (op.allow_hosted_software && *op.allow_hosted_software != cur.allow_hosted_software) {
            next.allow_hosted_software = *op.allow_hosted_software;
            changed.emplace_back(next.allow_hosted_software ? "hosted_software work allowed"
                                                            : "hosted_software work refused");
        }
        if (op.storage_link_mbps && *op.storage_link_mbps != cur.storage_link_mbps) {
            const auto v = *op.storage_link_mbps;
            if (v != 0 && (v < check_limits::link_floor_mbps || v > check_limits::max_mbps)) {
                return fail(registry_status::invalid_parameter,
                            "a storage link minimum is 1 Gb/s to 1.6 Tb/s, or 0 for the role's");
            }
            next.storage_link_mbps = v;
            changed.emplace_back(v == 0 ? std::string("storage link minimum the role's")
                                        : "storage link minimum " + std::to_string(v) + " Mb/s");
        }
        if (changed.empty()) {
            auto r = host_result(cur);
            r.existing = true;
            return r;
        }
        if (auto f = record_fault(next)) {
            return fail(registry_status::invalid_parameter, *f);
        }
        if (auto conflict = identity_conflict(next.identity, cur.host_id)) {
            return *conflict;
        }
        std::string detail;
        for (const auto& s : changed) {
            detail += detail.empty() ? s : ", " + s;
        }
        append_event(next, c, event_kind::updated, cur.state, cur.state, std::move(detail));
        unindex(cur);
        index(next);
        it->second = std::move(next);
        return host_result(it->second);
    }

    auto apply_one(const registry_command& c, const transition_command& op) -> registry_result {
        auto it = _hosts.find(op.host_id);
        if (it == _hosts.end()) {
            return fail(registry_status::not_found, "no host " + std::to_string(op.host_id));
        }
        host_record& h = it->second;
        if (h.state != op.from) {
            auto r =
                fail(registry_status::wrong_state, "host is " + std::string(to_string(h.state)) +
                                                       ", not " + std::string(to_string(op.from)));
            r.id = h.host_id;
            r.version = h.version;
            r.state = h.state;
            return r;
        }
        if (op.expected_version != 0 && op.expected_version != h.version) {
            auto r = fail(registry_status::version_mismatch,
                          "host is at version " + std::to_string(h.version));
            r.id = h.host_id;
            r.version = h.version;
            r.state = h.state;
            return r;
        }
        if (!allowed_transition(h.state, op.to, h.failed_from)) {
            const auto target = h.state == host_state::failed
                                    ? std::string(to_string(h.failed_from)) + " (failed from)"
                                    : std::string(to_string(h.state));
            auto r = fail(registry_status::transition_not_allowed,
                          "no transition from " + target + " to " + std::string(to_string(op.to)));
            r.id = h.host_id;
            r.version = h.version;
            r.state = h.state;
            return r;
        }
        if (op.to == host_state::failed && op.reason.empty()) {
            return fail(registry_status::invalid_parameter, "a failure needs a reason");
        }
        const bool enrolled = h.state == host_state::enrolling && op.to == host_state::checking;
        if (!enrolled &&
            (!op.certificate_serial.empty() || !op.pinned_pcrs.empty() || !op.ak_public.empty() ||
             !op.certificate_issuer.empty() || !op.provisioning_pcr.empty())) {
            return fail(registry_status::invalid_parameter,
                        "a certificate, pinned PCRs and an attestation key come only with "
                        "enrolling to checking");
        }
        if (op.to == host_state::wiping && op.wipe_token.size() != wipe_limits::token) {
            return fail(registry_status::invalid_parameter,
                        "into wiping needs a 32-byte wipe token (Requirement 11.4)");
        }
        if (op.to != host_state::wiping && !op.wipe_token.empty()) {
            return fail(registry_status::invalid_parameter,
                        "a wipe token comes only with a move into wiping");
        }
        // A role change boots only from a finished wipe, and a host with
        // one boots only that way (Requirement 12.2).
        if (h.state == host_state::wiping && op.to == host_state::booting && !h.pending_role) {
            return wrong_state_result(h, "only a role change boots a host from wiping");
        }
        if (h.state == host_state::drained && op.to == host_state::booting && h.pending_role) {
            return wrong_state_result(
                h, "a role change wipes the data drives before the host boots (Requirement 12.2)");
        }
        if (enrolled && op.certificate_serial.empty()) {
            return fail(registry_status::invalid_parameter,
                        "enrolling to checking needs the issued certificate's serial");
        }
        // Custody disagreeing with how the host enrolled (Requirement 6.7):
        // helm's keys in software enroll only through a window.
        if (enrolled && h.custody == key_custody::software && !op.ak_public.empty()) {
            return fail(registry_status::invalid_parameter,
                        "helm keeps this host's keys in software: it enrolls only through a "
                        "window (Requirement 6.7)");
        }
        if (enrolled && !op.pinned_pcrs.empty() && !h.pinned_pcrs.empty() &&
            op.pinned_pcrs != h.pinned_pcrs) {
            return fail(registry_status::invalid_parameter,
                        "firmware PCRs are already pinned and differ (Requirement 9.2)");
        }

        const host_state from = h.state;
        if (op.to == host_state::failed) {
            h.failed_from = from;
            h.failure_reason = op.reason;
        } else if (from == host_state::failed) {
            h.failed_from = host_state::failed;
            h.failure_reason.clear();
        }
        if (enrolled) {
            h.certificate_serial = op.certificate_serial;
            if (h.pinned_pcrs.empty()) {
                h.pinned_pcrs = op.pinned_pcrs;
            }
            h.ak_public = op.ak_public;
            h.certificate_issuer = op.certificate_issuer;
            h.provisioning_pcr = op.provisioning_pcr;
            // By a TPM when it brought an attestation key, and always for
            // an antikythera host whose helm keys are not in software: no
            // window opens for one (Requirement 6.3).
            const bool by_tpm = !op.ak_public.empty() || (h.kind == host_kind::antikythera &&
                                                          h.custody != key_custody::software);
            h.trust_level = enrolled_trust(h.custody, by_tpm);
        }
        // A session belongs to the state it was begun in: whatever moved
        // the host on, its finish is no longer wanted.
        h.enrollment.reset();
        std::string applied;
        if (op.to == host_state::booting && h.pending_role) {
            // The boot that carries the new role: the provisioning file
            // served for this state entry renders it, and the image is the
            // role's. The host keeps its id and its identity (12.1).
            auto& rc = *h.pending_role;
            h.role = rc.role;
            h.kind = rc.kind;
            h.image_id = rc.image_id;
            h.layout = std::move(rc.layout);
            h.pending_layout.reset();
            h.pending_role.reset();
            applied = "applied role " + std::string(to_string(h.role)) + "/" +
                      std::string(to_string(h.kind)) + ", image " + std::to_string(h.image_id);
            if (!h.layout.empty()) {
                applied += ", " + layout_summary(h.layout);
            }
        } else if (op.to == host_state::booting && h.pending_layout) {
            // The boot that carries the staged layout (Requirement 17.7):
            // the provisioning file served for this state entry renders it.
            h.layout = *h.pending_layout;
            h.pending_layout.reset();
            applied = "applied " + layout_summary(h.layout);
        } else if (op.to == host_state::wiping || op.to == host_state::retired) {
            h.pending_layout.reset();
        }
        if (op.to == host_state::retired || op.to == host_state::lost) {
            h.pending_role.reset();
        }
        // Credentials go first (Requirements 11.1, 13.1): into `wiping` or
        // `lost` revokes the certificate before anything else runs, so a
        // host that stops halfway never rejoins with it; renewal, the
        // checks and every mutual-TLS call name the current serial, which
        // is now none.
        std::string revoked;
        if ((op.to == host_state::wiping || op.to == host_state::lost) &&
            !h.certificate_serial.empty()) {
            revoked = "revoked certificate " + h.certificate_serial;
            h.revoked_serials.push_back(std::move(h.certificate_serial));
            h.certificate_serial.clear();
        }
        if (op.to == host_state::wiping || op.to == host_state::lost) {
            // The next boot enrolls again with a fresh key (Requirement 12.2).
            h.ak_public.clear();
            h.certificate_issuer.clear();
            h.trust_level = trust::none;
            // Its service VMs' certificates go with the host's.
            for (auto& [service, cred] : h.service_credentials) {
                if (!cred.certificate_serial.empty()) {
                    h.revoked_serials.push_back(std::move(cred.certificate_serial));
                }
            }
        }
        if (op.to == host_state::booting || op.to == host_state::wiping ||
            op.to == host_state::lost || op.to == host_state::retired) {
            // hull starts the service VMs again after the host enrolls in
            // its new boot, and they enroll after it (task 7c), held to
            // the PCR 15 that enrollment attests (task 16).
            h.service_credentials.clear();
            h.provisioning_pcr.clear();
        }
        h.wipe_token = op.wipe_token;  // empty unless into wiping
        if (op.to == host_state::wiping) {
            h.wipe.reset();
        }
        if (from == host_state::lost && op.to == host_state::retired) {
            applied = "its media were not wiped (Requirement 11.6)";
        }
        h.state = op.to;
        if ((from == host_state::ready && op.to == host_state::in_service &&
             (h.goal == host_goal::in_service || h.goal == host_goal::reprovision ||
              h.goal == host_goal::relayout)) ||
            (op.to == host_state::drained && h.goal == host_goal::drained) ||
            op.to == host_state::retired) {
            h.goal = host_goal::none;
            h.drain_force = false;
            h.drain_window_ms = 0;
        }
        if (op.to == host_state::checking || op.to == host_state::retired ||
            op.to == host_state::lost) {
            // Enrolled (or gone): the window has done its job.
            h.window_expires_ms = 0;
            h.window_confirm = false;
            h.window_fingerprint.clear();
        }
        std::string detail = op.reason;
        if (enrolled) {
            detail +=
                (detail.empty() ? "" : "; ") + std::string("certificate ") + op.certificate_serial;
        }
        if (!applied.empty()) {
            detail += (detail.empty() ? "" : "; ") + applied;
        }
        if (!revoked.empty()) {
            detail += (detail.empty() ? "" : "; ") + revoked;
        }
        append_event(h, c, event_kind::transition, from, op.to, std::move(detail));
        h.state_entered = h.events.size();
        h.retry_pending = false;
        if (op.to == host_state::retired) {
            // A tombstone: history kept, identity free (Requirement 1.6).
            unindex(h);
        }
        return host_result(h);
    }

    auto apply_one(const registry_command& c, const set_certificate_command& op)
        -> registry_result {
        auto it = _hosts.find(op.host_id);
        if (it == _hosts.end()) {
            return fail(registry_status::not_found, "no host " + std::to_string(op.host_id));
        }
        host_record& h = it->second;
        if (!holds_certificate(h.state)) {
            auto r = fail(registry_status::wrong_state, "a " + std::string(to_string(h.state)) +
                                                            " host does not renew its certificate");
            r.id = h.host_id;
            r.version = h.version;
            r.state = h.state;
            return r;
        }
        if (op.certificate_serial.empty()) {
            return fail(registry_status::invalid_parameter, "empty certificate serial");
        }
        if (op.certificate_serial == h.certificate_serial) {
            auto r = host_result(h);
            r.existing = true;
            return r;
        }
        if (!op.ak_public.empty() && op.by_window) {
            return fail(registry_status::invalid_parameter,
                        "a re-enrollment is by a TPM or through a window, not both");
        }
        if (!op.ak_public.empty() &&
            (!h.enrollment || h.enrollment->renewal || h.enrollment->ak_public != op.ak_public)) {
            // Only the finish of the session begun for this boot moves the
            // host to a new attestation key.
            return wrong_state_result(
                h, "a re-enrollment's attestation key is the one its open session was begun with");
        }
        if (op.by_window && (h.window_expires_ms == 0 || _clock_ms >= h.window_expires_ms)) {
            return wrong_state_result(h, "no enrollment window is open for the host");
        }
        h.certificate_serial = op.certificate_serial;
        h.certificate_issuer = op.certificate_issuer;
        if (!op.provisioning_pcr.empty()) {
            h.provisioning_pcr = op.provisioning_pcr;
        }
        h.enrollment.reset();
        std::string detail = "certificate " + op.certificate_serial;
        if (!op.ak_public.empty()) {
            h.ak_public = op.ak_public;
            detail = "enrolled again, " + detail;
        }
        if (op.by_window) {
            h.window_expires_ms = 0;
            h.window_confirm = false;
            h.window_fingerprint.clear();
            detail = "enrolled again through a window, " + detail;
        }
        append_event(h, c, event_kind::certificate, h.state, h.state, detail);
        return host_result(h);
    }

    auto apply_one(const registry_command& c, const begin_enrollment_command& op)
        -> registry_result {
        auto it = _hosts.find(op.host_id);
        if (it == _hosts.end()) {
            return fail(registry_status::not_found, "no host " + std::to_string(op.host_id));
        }
        host_record& h = it->second;
        const auto& e = op.session;
        if (e.ak_public.empty() || e.nonce.size() != registry_limits::hash || e.pcrs.empty() ||
            e.expires_ms <= c.now_ms) {
            return fail(registry_status::invalid_parameter,
                        "a session needs an attestation key, a 32-byte nonce, a PCR selection "
                        "and an expiry after now");
        }
        if (e.renewal) {
            if (!e.ek_public.empty() || !e.credential_digest.empty()) {
                return fail(registry_status::invalid_parameter,
                            "a renewal carries no endorsement key or credential");
            }
            if (h.certificate_serial.empty() || h.ak_public.empty()) {
                return wrong_state_result(
                    h, "the host has no certificate and attestation key to renew with");
            }
            if (e.ak_public != h.ak_public) {
                return fail(registry_status::invalid_parameter,
                            "a renewal is signed by the attestation key recorded at enrollment");
            }
        } else {
            if (e.ek_public.empty() || e.credential_digest.size() != registry_limits::hash) {
                return fail(registry_status::invalid_parameter,
                            "an enrollment needs the endorsement key and the credential's digest");
            }
            if (h.state != host_state::enrolling && !holds_certificate(h.state)) {
                return wrong_state_result(
                    h,
                    "a host enrolls only while enrolling, or again once it holds a "
                    "certificate (az-cold-start Requirement 9.2)");
            }
        }
        h.enrollment = e;
        ++h.version;
        return host_result(h);
    }

    /// Whether `h` may hold credentials for its `service` VM now: the
    /// layout runs one, and the host enrolled in this boot and has not
    /// left it (task 7c).
    [[nodiscard]] static auto service_fault(const host_record& h, service_kind service)
        -> std::optional<registry_result> {
        if (h.layout.find(service) == nullptr) {
            return fail(registry_status::invalid_parameter,
                        "host " + std::to_string(h.host_id) + " runs no " +
                            std::string(to_string(service)) + " service VM");
        }
        using enum host_state;
        const bool running = h.state == checking || h.state == ready || h.state == in_service ||
                             h.state == cordoned || h.state == draining || h.state == drained;
        if (!running || h.certificate_serial.empty()) {
            return wrong_state_result(h, "a service VM enrolls only after its host, in its boot");
        }
        return std::nullopt;
    }

    auto apply_one(const registry_command& c, const begin_service_enrollment_command& op)
        -> registry_result {
        auto it = _hosts.find(op.host_id);
        if (it == _hosts.end()) {
            return fail(registry_status::not_found, "no host " + std::to_string(op.host_id));
        }
        host_record& h = it->second;
        if (auto f = service_fault(h, op.service)) {
            return *f;
        }
        const auto& e = op.session;
        if (e.ak_public.empty() || e.nonce.size() != registry_limits::hash || e.pcrs.empty() ||
            e.expires_ms <= c.now_ms) {
            return fail(registry_status::invalid_parameter,
                        "a session needs an attestation key, a 32-byte nonce, a PCR selection "
                        "and an expiry after now");
        }
        auto found = h.service_credentials.find(op.service);
        if (e.renewal) {
            if (!e.ek_public.empty() || !e.credential_digest.empty()) {
                return fail(registry_status::invalid_parameter,
                            "a renewal carries no endorsement key or credential");
            }
            if (found == h.service_credentials.end() || found->second.certificate_serial.empty() ||
                found->second.ak_public.empty()) {
                return wrong_state_result(h, "the service VM has no certificate to renew");
            }
            if (e.ak_public != found->second.ak_public) {
                return fail(registry_status::invalid_parameter,
                            "a renewal is signed by the attestation key recorded at enrollment");
            }
        } else if (e.ek_public.empty() || e.credential_digest.size() != registry_limits::hash) {
            return fail(registry_status::invalid_parameter,
                        "an enrollment needs the endorsement key and the credential's digest");
        }
        h.service_credentials[op.service].enrollment = e;
        ++h.version;
        return host_result(h);
    }

    auto apply_one(const registry_command& c, const set_service_certificate_command& op)
        -> registry_result {
        auto it = _hosts.find(op.host_id);
        if (it == _hosts.end()) {
            return fail(registry_status::not_found, "no host " + std::to_string(op.host_id));
        }
        host_record& h = it->second;
        if (auto f = service_fault(h, op.service)) {
            return *f;
        }
        if (op.certificate_serial.empty() || op.ak_public.empty()) {
            return fail(registry_status::invalid_parameter,
                        "a service VM's certificate needs its serial and attestation key");
        }
        auto found = h.service_credentials.find(op.service);
        if (found != h.service_credentials.end() &&
            found->second.certificate_serial == op.certificate_serial) {
            auto r = host_result(h);
            r.existing = true;
            return r;
        }
        if (found == h.service_credentials.end() || !found->second.enrollment) {
            return wrong_state_result(h, "no enrollment of the service VM is open");
        }
        auto& cred = found->second;
        if (cred.enrollment->renewal && op.ak_public != cred.ak_public) {
            return fail(registry_status::invalid_parameter,
                        "a renewal keeps the attestation key recorded at enrollment");
        }
        if (!cred.certificate_serial.empty() && !cred.enrollment->renewal) {
            // Enrolled again in the same boot (the VM restarted): the
            // certificate it held is no longer anyone's.
            h.revoked_serials.push_back(cred.certificate_serial);
        }
        cred.certificate_serial = op.certificate_serial;
        cred.ak_public = op.ak_public;
        cred.certificate_issuer = op.certificate_issuer;
        cred.enrollment.reset();
        append_event(h, c, event_kind::certificate, h.state, h.state,
                     std::string(to_string(op.service)) + " service VM certificate " +
                         op.certificate_serial);
        return host_result(h);
    }

    [[nodiscard]] static auto wrong_state_result(const host_record& h, std::string why)
        -> registry_result {
        auto r = fail(registry_status::wrong_state, std::move(why));
        r.id = h.host_id;
        r.version = h.version;
        r.state = h.state;
        return r;
    }

    auto apply_one(const registry_command& c, const set_goal_command& op) -> registry_result {
        auto it = _hosts.find(op.host_id);
        if (it == _hosts.end()) {
            return fail(registry_status::not_found, "no host " + std::to_string(op.host_id));
        }
        host_record& h = it->second;
        if (op.expected_version != 0 && op.expected_version != h.version) {
            auto r = fail(registry_status::version_mismatch,
                          "host is at version " + std::to_string(h.version));
            r.id = h.host_id;
            r.version = h.version;
            r.state = h.state;
            return r;
        }
        const auto effective = h.state == host_state::failed ? h.failed_from : h.state;
        if (!goal_allowed(op.goal, effective)) {
            return wrong_state_result(h, "a " + std::string(to_string(h.state)) +
                                             " host cannot be given the goal " +
                                             std::string(to_string(op.goal)));
        }
        const bool leaves = op.goal == host_goal::drained || op.goal == host_goal::retired ||
                            op.goal == host_goal::reprovision;
        if (!leaves && (op.force || op.drain_window_ms != 0)) {
            return fail(registry_status::invalid_parameter,
                        "Force and a drain deadline go with a goal that drains the host");
        }
        if (op.drain_window_ms < 0 || op.drain_window_ms > max_drain_window_ms) {
            return fail(registry_status::invalid_parameter,
                        "a drain deadline is at most 30 days after the drain begins");
        }
        if (auto refusal = role_change_fault(h, effective, op)) {
            return *refusal;
        }
        // The options change with the goal, or with the same goal asked
        // again (DrainHost with Force after a refusal).
        const bool options = h.drain_force != op.force || h.drain_window_ms != op.drain_window_ms ||
                             h.pending_role != op.role;
        auto set_options = [&]() -> std::string {
            h.drain_force = op.force;
            h.drain_window_ms = op.drain_window_ms;
            h.pending_role = op.role;
            std::string d;
            if (op.role) {
                d += ", role " + std::string(to_string(op.role->role)) + "/" +
                     std::string(to_string(op.role->kind)) + " image " +
                     std::to_string(op.role->image_id);
            }
            if (op.force) {
                d += ", forced";
            }
            if (op.drain_window_ms != 0) {
                d += ", deadline " + std::to_string(op.drain_window_ms / 60'000) + " min";
            }
            return d;
        };
        if (h.state == host_state::failed && op.goal != host_goal::none) {
            // Asking again is the retry (Requirement 1.3): the engine
            // returns the host to where it failed from.
            if (h.goal == op.goal && h.retry_pending && !options) {
                auto r = host_result(h);
                r.existing = true;
                return r;
            }
            h.goal = op.goal;
            h.retry_pending = true;
            const auto d = set_options();
            append_event(h, c, event_kind::goal, h.state, h.state,
                         "goal " + std::string(to_string(op.goal)) + d + ", retry");
            return host_result(h);
        }
        if (h.goal == op.goal && !options) {
            auto r = host_result(h);
            r.existing = true;
            return r;
        }
        h.goal = op.goal;
        if (op.goal == host_goal::none) {
            h.retry_pending = false;
        }
        const auto d = set_options();
        append_event(h, c, event_kind::goal, h.state, h.state,
                     "goal " + std::string(to_string(op.goal)) + d);
        return host_result(h);
    }

    /// Why `op` may not set or keep `h`'s role change (task 13,
    /// Requirement 12), or nothing. `effective` is the state `h` is in, or
    /// failed from.
    [[nodiscard]] auto role_change_fault(const host_record& h, host_state effective,
                                         const set_goal_command& op) const
        -> std::optional<registry_result> {
        if (op.role && op.goal != host_goal::reprovision) {
            return fail(registry_status::invalid_parameter,
                        "a new role comes only with the reprovision goal");
        }
        // Once the drives are being wiped for the new role there is no way
        // back to the old one: the host goes on, or retires.
        if (effective == host_state::wiping) {
            if (op.goal == host_goal::retired) {
                return std::nullopt;
            }
            if (!h.pending_role) {
                return wrong_state_result(h, "a host wiping to retire cannot be reprovisioned");
            }
            if (op.goal != host_goal::reprovision || op.role != h.pending_role) {
                return wrong_state_result(h,
                                          "the host's drives are being wiped for its new role: it "
                                          "goes on to that role or retires");
            }
            return std::nullopt;
        }
        if (!op.role) {
            return std::nullopt;
        }
        const auto& rc = *op.role;
        if (rc.role == h.role && rc.kind == h.kind) {
            return fail(registry_status::invalid_parameter,
                        "that is the host's role: reprovision it without a role to upgrade its "
                        "image and keep its data drives");
        }
        if (auto f = placement_fault(h.cls, rc.role, rc.kind)) {
            return fail(registry_status::invalid_parameter, *f);
        }
        if (rc.image_id == 0 && h.image_id != 0) {
            return fail(registry_status::invalid_parameter,
                        "a role change needs an image for the new role");
        }
        // Judged as the record the host boots with.
        host_record probe = h;
        probe.role = rc.role;
        probe.kind = rc.kind;
        probe.image_id = rc.image_id;
        probe.layout = rc.layout;
        probe.pending_layout.reset();
        probe.pending_role.reset();
        if (auto f = record_fault(probe)) {
            return fail(registry_status::invalid_parameter, *f);
        }
        return std::nullopt;
    }

    /// The host's current step `seq`, or the refusal for a stale one.
    [[nodiscard]] auto current_step(host_record& h, std::uint64_t seq) const
        -> std::optional<registry_result> {
        if (h.step.seq != seq || h.step.state_entered != h.state_entered) {
            return wrong_state_result(h, "step " + std::to_string(seq) + " is not current");
        }
        return std::nullopt;
    }

    auto apply_one(const registry_command& c, const begin_step_command& op) -> registry_result {
        auto it = _hosts.find(op.host_id);
        if (it == _hosts.end()) {
            return fail(registry_status::not_found, "no host " + std::to_string(op.host_id));
        }
        host_record& h = it->second;
        if (h.state != op.state || h.state_entered != op.state_entered) {
            return wrong_state_result(h, "the host has left that state");
        }
        if (h.state == host_state::failed || h.state == host_state::retired ||
            h.state == host_state::lost) {
            return wrong_state_result(
                h, "no steps for a " + std::string(to_string(h.state)) + " host");
        }
        if (h.step.seq != 0 && h.step.state_entered == h.state_entered) {
            if (h.step.kind == op.kind) {
                auto r = host_result(h);
                r.existing = true;
                return r;
            }
            return wrong_state_result(
                h, "step " + std::string(to_string(h.step.kind)) + " is already under way");
        }
        if (op.deadline_ms < 0) {
            return fail(registry_status::invalid_parameter, "a negative deadline");
        }
        h.step = host_step{.seq = h.step.seq + 1,
                           .kind = op.kind,
                           .state = h.state,
                           .state_entered = h.state_entered,
                           .begun_ms = _clock_ms,
                           .deadline_ms = op.deadline_ms,
                           .status = step_status::pending,
                           .powered = false,
                           .detail = {}};
        append_event(h, c, event_kind::step, h.state, h.state,
                     "step " + std::to_string(h.step.seq) + " " + std::string(to_string(op.kind)) +
                         " begun");
        return host_result(h);
    }

    auto apply_one(const registry_command& c, const step_power_command& op) -> registry_result {
        auto it = _hosts.find(op.host_id);
        if (it == _hosts.end()) {
            return fail(registry_status::not_found, "no host " + std::to_string(op.host_id));
        }
        host_record& h = it->second;
        if (auto stale = current_step(h, op.seq)) {
            return *stale;
        }
        auto& s = h.step;
        if (!needs_power(s.kind)) {
            return fail(registry_status::invalid_parameter,
                        "step " + std::string(to_string(s.kind)) + " takes no power action");
        }
        auto existing = [&] {
            auto r = host_result(h);
            r.existing = true;
            return r;
        };
        if (s.status == step_status::failed || (s.powered && op.phase != power_phase::failed)) {
            return existing();  // a duplicate or late report
        }
        std::string what;
        switch (op.phase) {
            case power_phase::started:
                if (s.status == step_status::running) {
                    return existing();
                }
                s.status = step_status::running;
                what = "power action started";
                // A manual driver's operator task (Requirement 5.5).
                if (!op.detail.empty()) {
                    s.detail = op.detail;
                    what += ": " + op.detail;
                }
                break;
            case power_phase::done:
                s.powered = true;
                if (s.kind == step_kind::netboot) {
                    s.status = step_status::done;
                }
                what = "powered on for network boot";
                break;
            case power_phase::failed:
                if (s.powered) {
                    return existing();
                }
                s.status = step_status::failed;
                s.detail = op.detail.empty() ? "power driver failed" : op.detail;
                what = "power action failed: " + s.detail;
                break;
        }
        append_event(h, c, event_kind::step, h.state, h.state,
                     "step " + std::to_string(s.seq) + " " + what);
        return host_result(h);
    }

    auto apply_one(const registry_command& c, const report_step_command& op) -> registry_result {
        auto it = _hosts.find(op.host_id);
        if (it == _hosts.end()) {
            return fail(registry_status::not_found, "no host " + std::to_string(op.host_id));
        }
        host_record& h = it->second;
        if (auto stale = current_step(h, op.seq)) {
            return *stale;
        }
        auto& s = h.step;
        if (s.kind == step_kind::netboot || s.kind == step_kind::enroll) {
            return fail(registry_status::invalid_parameter,
                        "step " + std::string(to_string(s.kind)) + " ends without a report");
        }
        if (s.kind == step_kind::checks) {
            return fail(registry_status::invalid_parameter,
                        "a checks step ends with the host's self-check report");
        }
        if (s.kind == step_kind::wipe && op.ok) {
            // A boot node may fail it (the power action); only the wipe
            // image's report, with its token, finishes it.
            return fail(registry_status::invalid_parameter,
                        "a wipe step ends with the wipe image's report");
        }
        if (s.status == step_status::done || s.status == step_status::failed) {
            auto r = host_result(h);
            r.existing = true;
            return r;
        }
        finish_step(h, c, op.ok, op.detail);
        return host_result(h);
    }

    auto finish_step(host_record& h, const registry_command& c, bool ok, std::string detail)
        -> void {
        auto& s = h.step;
        s.status = ok ? step_status::done : step_status::failed;
        s.detail = std::move(detail);
        append_event(h, c, event_kind::step, h.state, h.state,
                     "step " + std::to_string(s.seq) + " " + std::string(to_string(s.kind)) +
                         (ok ? " done" : " failed") +
                         (s.detail.empty() ? std::string() : ": " + s.detail));
    }

    auto apply_one(const registry_command& c, const report_checks_command& op) -> registry_result {
        auto it = _hosts.find(op.host_id);
        if (it == _hosts.end()) {
            return fail(registry_status::not_found, "no host " + std::to_string(op.host_id));
        }
        host_record& h = it->second;
        if (auto stale = current_step(h, op.seq)) {
            return *stale;
        }
        auto& s = h.step;
        if (s.kind != step_kind::checks) {
            return fail(registry_status::invalid_parameter,
                        "step " + std::string(to_string(s.kind)) + " takes no self-check report");
        }
        if (s.status == step_status::done || s.status == step_status::failed) {
            auto r = host_result(h);
            r.existing = true;
            return r;
        }
        if (auto f = check_report_fault(op.report)) {
            return fail(registry_status::invalid_parameter, *f);
        }
        if (op.report.topology) {
            note_topology(h, c, *op.report.topology);
        }
        // A mixed host's split is judged against a topology from this boot
        // (Requirement 17.11), with the report or just before it.
        auto report = op.report;
        if (!report.topology && h.topology && h.topology_entered == h.state_entered) {
            report.topology = h.topology;
        }
        const auto failures = check_failures(report, host_minimums(h), h.layout);
        h.checks = op.report;
        std::string detail;
        for (const auto& f : failures) {
            detail += (detail.empty() ? "" : "; ") + f;
        }
        finish_step(h, c, failures.empty(), std::move(detail));
        return host_result(h);
    }

    auto apply_one(const registry_command& c, const report_wipe_command& op) -> registry_result {
        auto it = _hosts.find(op.host_id);
        if (it == _hosts.end()) {
            return fail(registry_status::not_found, "no host " + std::to_string(op.host_id));
        }
        host_record& h = it->second;
        if (auto stale = current_step(h, op.seq)) {
            return *stale;
        }
        auto& s = h.step;
        if (s.kind != step_kind::wipe) {
            return fail(registry_status::invalid_parameter,
                        "step " + std::string(to_string(s.kind)) + " takes no wipe report");
        }
        if (s.status == step_status::done || s.status == step_status::failed) {
            auto r = host_result(h);
            r.existing = true;
            return r;
        }
        // One use (Requirement 11.4): the token is gone once a report used
        // it, so a replay finds none and is refused.
        if (!detail::same_token(h.wipe_token, op.token)) {
            return fail(registry_status::forbidden, "the wipe token is not this host's");
        }
        if (auto f = wipe_report_fault(op.report)) {
            return fail(registry_status::invalid_parameter, *f);
        }
        h.wipe = op.report;
        h.wipe_token.clear();
        // A retiring host's unsanitized drives are listed for destruction
        // (11.5); a host changing role boots its new role on them, so each
        // must be sanitized first (12.2): replace the drive, then retry.
        const auto left = drives_to_destroy(op.report);
        auto detail = wipe_summary(op.report);
        const bool kept = !h.pending_role || left.empty();
        if (!kept) {
            detail += "; a role change needs every drive sanitized: replace them, then retry";
        }
        finish_step(h, c, op.report.tpm_cleared && kept, std::move(detail));
        return host_result(h);
    }

    auto note_topology(host_record& h, const registry_command& c, const host_topology& t) -> void {
        h.topology = t;
        h.topology_entered = h.state_entered;
        std::string detail = "topology: " + std::to_string(t.nodes.size()) + " NUMA nodes, IOMMU " +
                             (t.iommu_strict ? "strict" : "not strict");
        if (auto f = socket_split_fault(h.layout, t)) {
            detail += "; the socket split is not met: " + *f;
        }
        append_event(h, c, event_kind::updated, h.state, h.state, std::move(detail));
    }

    auto apply_one(const registry_command& c, const report_topology_command& op)
        -> registry_result {
        auto it = _hosts.find(op.host_id);
        if (it == _hosts.end()) {
            return fail(registry_status::not_found, "no host " + std::to_string(op.host_id));
        }
        host_record& h = it->second;
        if (h.state == host_state::retired) {
            return wrong_state_result(h, "a retired host reports nothing");
        }
        if (auto f = topology_fault(op.topology)) {
            return fail(registry_status::invalid_parameter, *f);
        }
        if (h.topology == op.topology && h.topology_entered == h.state_entered) {
            auto r = host_result(h);
            r.existing = true;
            return r;
        }
        note_topology(h, c, op.topology);
        return host_result(h);
    }

    auto apply_one(const registry_command& c, const open_window_command& op) -> registry_result {
        auto it = _hosts.find(op.host_id);
        if (it == _hosts.end()) {
            return fail(registry_status::not_found, "no host " + std::to_string(op.host_id));
        }
        host_record& h = it->second;
        if (op.duration_ms <= 0 || op.duration_ms > max_enrollment_window_ms) {
            return fail(registry_status::invalid_parameter,
                        "an enrollment window lasts at most 60 minutes");
        }
        // An antikythera host enrolls with its TPM (Requirement 6.3), unless
        // helm on the host keeps its keys in software (6.7).
        if (h.kind == host_kind::antikythera && h.custody != key_custody::software) {
            return fail(registry_status::invalid_parameter,
                        "an antikythera host enrolls only with its TPM (Requirement 6.3) "
                        "unless its helm keeps its keys in software (6.7)");
        }
        const auto effective = h.state == host_state::failed ? h.failed_from : h.state;
        switch (effective) {
            case host_state::registered:
            case host_state::discovered:
            case host_state::booting:
            case host_state::enrolling:
                break;
            default:
                // An enrolled host enrolls through a window again only if it
                // enrolled through one (az-cold-start Requirement 9.3): its
                // certificate expired while it was off, and it has no TPM
                // to quote with.
                if (h.state == effective && holds_certificate(h.state) &&
                    (h.trust_level == trust::window || h.trust_level == trust::hosted_software)) {
                    break;
                }
                return wrong_state_result(h,
                                          "a window is for a host not yet enrolled, or one "
                                          "that enrolled through a window");
        }
        h.window_expires_ms = _clock_ms + op.duration_ms;
        h.window_confirm = op.confirm_fingerprint;
        h.window_fingerprint.clear();
        append_event(h, c, event_kind::enrollment_window, h.state, h.state,
                     "enrollment window for " + std::to_string(op.duration_ms / 1000) + " s" +
                         (op.confirm_fingerprint ? ", key fingerprint to be confirmed" : ""));
        return host_result(h);
    }

    auto apply_one(const registry_command& c, const report_helm_command& op) -> registry_result {
        auto it = _hosts.find(op.host_id);
        if (it == _hosts.end()) {
            return fail(registry_status::not_found, "no host " + std::to_string(op.host_id));
        }
        host_record& h = it->second;
        if (h.kind != host_kind::antikythera) {
            return fail(registry_status::invalid_parameter, "only an antikythera host has a helm");
        }
        if (h.state == host_state::retired) {
            return wrong_state_result(h, "a retired host reports nothing");
        }
        if (auto f = helm_report_fault(op.report)) {
            return fail(registry_status::invalid_parameter, *f);
        }
        if (h.helm && h.helm->same_facts(op.report)) {
            auto r = host_result(h);
            r.existing = true;
            return r;
        }
        h.helm = op.report;
        h.helm->changed_ms = _clock_ms;
        std::string detail = "helm: " + h.helm->profile;
        if (h.helm->custody != key_custody::none) {
            detail += ", key custody " + std::string(to_string(h.helm->custody));
        }
        for (const auto& vm : h.helm->vms) {
            detail += ", " + std::string(to_string(vm.service)) + " service VM " +
                      std::string(to_string(vm.state));
        }
        for (const auto& f : helm_faults(h)) {
            detail += "; " + f;
        }
        append_event(h, c, event_kind::updated, h.state, h.state, std::move(detail));
        return host_result(h);
    }

    auto apply_one(const registry_command& c, const confirm_window_command& op) -> registry_result {
        auto it = _hosts.find(op.host_id);
        if (it == _hosts.end()) {
            return fail(registry_status::not_found, "no host " + std::to_string(op.host_id));
        }
        host_record& h = it->second;
        const auto hex = op.fingerprint.size() == registry_limits::hash * 2 &&
                         std::ranges::all_of(op.fingerprint, [](char ch) {
                             return (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f');
                         });
        if (!hex) {
            return fail(registry_status::invalid_parameter,
                        "a key fingerprint is 64 lower-case hex digits (SHA-256 of the key)");
        }
        if (h.window_expires_ms == 0 || _clock_ms >= h.window_expires_ms) {
            return wrong_state_result(h, "no enrollment window is open for the host");
        }
        if (!h.window_confirm) {
            return wrong_state_result(h, "the window was opened without ConfirmFingerprint");
        }
        if (h.window_fingerprint == op.fingerprint) {
            auto r = host_result(h);
            r.existing = true;
            return r;
        }
        h.window_fingerprint = op.fingerprint;
        append_event(h, c, event_kind::enrollment_window, h.state, h.state,
                     "key fingerprint " + op.fingerprint + " confirmed");
        return host_result(h);
    }

    auto apply_one(const registry_command& c, const put_image_command& op) -> registry_result {
        (void)c;
        if (op.name.empty() || op.s3_bucket.empty() || op.s3_key.empty()) {
            return fail(registry_status::invalid_parameter,
                        "an image needs a name and S3 location");
        }
        if (op.digest.size() != 32 || op.pcr11.size() != 32) {
            return fail(registry_status::invalid_parameter,
                        "an image needs its SHA-256 and expected PCR 11");
        }
        if (!op.pcr13.empty() && (op.pcr13.size() != 32 || op.role != host_role::vm_host)) {
            return fail(registry_status::invalid_parameter,
                        "an expected PCR 13 is 32 bytes and only a vm_host image's");
        }
        if (!op.descriptor.empty() && op.role != host_role::vm_host) {
            return fail(registry_status::invalid_parameter,
                        "only a vm_host image has an antikythera descriptor");
        }
        if (auto f = hull_descriptor_fault(op.descriptor, op.digest)) {
            return fail(registry_status::invalid_parameter, *f);
        }
        if (!op.profile_sha256.empty() &&
            (op.descriptor.empty() || op.profile_sha256.size() != 32 ||
             std::ranges::all_of(op.profile_sha256, [](std::uint8_t b) { return b == 0; }))) {
            return fail(registry_status::invalid_parameter,
                        "a model profile is a non-zero SHA-256 and needs the image's descriptor");
        }
        if (!op.storage_vm_descriptor.empty() && op.descriptor.empty()) {
            return fail(registry_status::invalid_parameter,
                        "a storage VM descriptor needs the image's hull descriptor");
        }
        if (auto f = storage_vm_descriptor_fault(op.storage_vm_descriptor)) {
            return fail(registry_status::invalid_parameter, *f);
        }
        if (auto f = placement_fault(host_class::storage, op.role, op.kind)) {
            return fail(registry_status::invalid_parameter, *f);
        }
        for (const auto& [id, i] : _images) {
            if (i.name == op.name) {
                if (i.role == op.role && i.kind == op.kind && i.s3_bucket == op.s3_bucket &&
                    i.s3_key == op.s3_key && i.digest == op.digest && i.pcr11 == op.pcr11 &&
                    i.pcr13 == op.pcr13 && i.descriptor == op.descriptor &&
                    i.profile_sha256 == op.profile_sha256 &&
                    i.storage_vm_descriptor == op.storage_vm_descriptor) {
                    return {.id = id, .existing = true};
                }
                auto r = fail(registry_status::image_exists,
                              "image " + op.name + " exists with other fields");
                r.id = id;
                return r;
            }
        }
        image_record i{.image_id = _next_image_id++,
                       .name = op.name,
                       .role = op.role,
                       .kind = op.kind,
                       .s3_bucket = op.s3_bucket,
                       .s3_key = op.s3_key,
                       .digest = op.digest,
                       .pcr11 = op.pcr11,
                       .pcr13 = op.pcr13,
                       .descriptor = op.descriptor,
                       .profile_sha256 = op.profile_sha256,
                       .storage_vm_descriptor = op.storage_vm_descriptor,
                       .created_ms = _clock_ms};
        const auto id = i.image_id;
        _images.emplace(id, std::move(i));
        return {.id = id};
    }

    auto apply_one(const registry_command& c, const delete_image_command& op) -> registry_result {
        (void)c;
        if (_images.find(op.image_id) == _images.end()) {
            return fail(registry_status::not_found, "no image " + std::to_string(op.image_id));
        }
        for (const auto& [id, h] : _hosts) {
            if (h.state != host_state::retired && h.image_id == op.image_id) {
                auto r = fail(registry_status::in_use,
                              "host " + std::to_string(id) + " boots this image");
                r.id = id;
                return r;
            }
        }
        _images.erase(op.image_id);
        return {.id = op.image_id};
    }

    [[nodiscard]] static auto valid_node_id(std::string_view id) -> bool {
        if (id.empty()) {
            return false;
        }
        return std::ranges::all_of(id, [](char ch) {
            return (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '.';
        });
    }

    auto apply_one(const registry_command& c, const put_boot_node_command& op) -> registry_result {
        (void)c;
        if (!valid_node_id(op.id)) {
            return fail(registry_status::invalid_parameter,
                        "a boot node id is lower-case letters, digits, '-' and '.'");
        }
        if (op.certificate_fingerprint.size() != 32) {
            return fail(registry_status::invalid_parameter,
                        "a boot node needs its certificate key's SHA-256");
        }
        auto [it, inserted] = _boot_nodes.try_emplace(op.id);
        auto& b = it->second;
        if (inserted) {
            b = {.id = op.id,
                 .certificate_fingerprint = op.certificate_fingerprint,
                 .address = op.address,
                 .version = 1,
                 .registered_ms = _clock_ms,
                 .last_seen_ms = 0};
            return {.version = b.version};
        }
        if (b.certificate_fingerprint == op.certificate_fingerprint && b.address == op.address) {
            return {.version = b.version, .existing = true};
        }
        b.certificate_fingerprint = op.certificate_fingerprint;
        b.address = op.address;
        ++b.version;
        return {.version = b.version};
    }

    auto apply_one(const registry_command& c, const boot_node_seen_command& op) -> registry_result {
        (void)c;
        auto it = _boot_nodes.find(op.id);
        if (it == _boot_nodes.end()) {
            return fail(registry_status::not_found, "no boot node " + op.id);
        }
        it->second.last_seen_ms = _clock_ms;
        return {.version = it->second.version};
    }

    auto apply_one(const registry_command& c, const remove_boot_node_command& op)
        -> registry_result {
        (void)c;
        if (_boot_nodes.find(op.id) == _boot_nodes.end()) {
            return fail(registry_status::not_found, "no boot node " + op.id);
        }
        for (const auto& [id, h] : _hosts) {
            if (h.state != host_state::retired && h.boot_node == op.id) {
                auto r = fail(registry_status::in_use,
                              "host " + std::to_string(id) + " is assigned to it");
                r.id = id;
                return r;
            }
        }
        _boot_nodes.erase(op.id);
        return {};
    }

    [[nodiscard]] static auto domain_fault(const std::string& what, const std::string& v)
        -> std::optional<registry_result> {
        if (!v.empty() && !valid_node_id(v)) {
            return fail(registry_status::invalid_parameter,
                        "a " + what + " is lower-case letters, digits, '-' and '.'");
        }
        return std::nullopt;
    }

    auto apply_one(const registry_command& c, const set_power_on_command& op) -> registry_result {
        auto it = _hosts.find(op.host_id);
        if (it == _hosts.end()) {
            return fail(registry_status::not_found, "no host " + std::to_string(op.host_id));
        }
        host_record& h = it->second;
        if (op.expected_version != 0 && op.expected_version != h.version) {
            auto r = fail(registry_status::version_mismatch,
                          "host is at version " + std::to_string(h.version));
            r.id = h.host_id;
            r.version = h.version;
            return r;
        }
        if (h.state == host_state::retired) {
            return wrong_state_result(h, "a retired host takes no power-on slot");
        }
        auto next = h.power_on;
        if (op.tier) {
            if (*op.tier > max_power_on_tier) {
                return fail(registry_status::invalid_parameter, "a tier is 0 to 3");
            }
            next.tier = *op.tier;
        }
        if (op.power_domain) {
            if (auto f = domain_fault("power domain", *op.power_domain)) {
                return *f;
            }
            next.power_domain = *op.power_domain;
        }
        if (op.inrush_w) {
            if (*op.inrush_w > max_inrush_w) {
                return fail(registry_status::invalid_parameter, "an inrush is at most 1000000 W");
            }
            next.inrush_w = *op.inrush_w;
        }
        if (next == h.power_on) {
            auto r = host_result(h);
            r.existing = true;
            return r;
        }
        auto probe = h;
        probe.power_on = next;
        if (const auto* d = power_domain(effective_power_domain(probe));
            d != nullptr && d->budget_w != 0 && next.inrush_w > d->budget_w) {
            return fail(registry_status::invalid_parameter,
                        "inrush " + std::to_string(next.inrush_w) +
                            " W is more than power domain " + d->id + "'s budget of " +
                            std::to_string(d->budget_w) + " W");
        }
        h.power_on = std::move(next);
        append_event(h, c, event_kind::updated, h.state, h.state,
                     "power-on tier " + std::to_string(h.power_on.tier) + ", power domain " +
                         (h.power_on.power_domain.empty() ? std::string("from the rack")
                                                          : h.power_on.power_domain) +
                         ", inrush " + std::to_string(h.power_on.inrush_w) + " W");
        return host_result(h);
    }

    auto apply_one(const registry_command& c, const put_power_domain_command& op)
        -> registry_result {
        (void)c;
        if (!valid_node_id(op.id)) {
            return fail(registry_status::invalid_parameter,
                        "a power domain id is lower-case letters, digits, '-' and '.'");
        }
        if (op.hosts_per_slot > max_hosts_per_slot) {
            return fail(registry_status::invalid_parameter, "at most 1024 hosts per slot");
        }
        const auto* cur = power_domain(op.id);
        const std::uint64_t at = cur == nullptr ? 0 : cur->version;
        if (op.expected_version != 0 && op.expected_version != at) {
            auto r = fail(registry_status::version_mismatch,
                          "power domain is at version " + std::to_string(at));
            r.version = at;
            return r;
        }
        if (cur != nullptr && cur->budget_w == op.budget_w &&
            cur->hosts_per_slot == op.hosts_per_slot) {
            return {.version = cur->version, .existing = true};
        }
        if (op.budget_w != 0) {
            for (const auto& [id, h] : _hosts) {
                if (_slots.contains(id) && h.power_on.inrush_w > op.budget_w &&
                    effective_power_domain(h) == op.id) {
                    return fail(registry_status::invalid_parameter,
                                "host " + std::to_string(id) + " draws " +
                                    std::to_string(h.power_on.inrush_w) +
                                    " W on its own, more than the budget");
                }
            }
        }
        auto& d = _power_domains[op.id];
        if (cur == nullptr) {
            d.id = op.id;
            d.created_ms = _clock_ms;
        }
        d.budget_w = op.budget_w;
        d.hosts_per_slot = op.hosts_per_slot;
        ++d.version;
        return {.version = d.version};
    }

    auto apply_one(const registry_command& c, const report_power_policy_command& op)
        -> registry_result {
        auto it = _hosts.find(op.host_id);
        if (it == _hosts.end()) {
            return fail(registry_status::not_found, "no host " + std::to_string(op.host_id));
        }
        host_record& h = it->second;
        if (h.state == host_state::retired) {
            return wrong_state_result(h, "a retired host reports nothing");
        }
        if (op.error.empty() && !op.state) {
            return fail(registry_status::invalid_parameter,
                        "a power policy report carries what the BMC holds or the error");
        }
        power_policy_report next{
            .policy = op.policy, .state = op.state, .error = op.error, .at_ms = _clock_ms};
        const auto before = h.power_policy ? h.power_policy->fault() : std::nullopt;
        const bool same = h.power_policy && h.power_policy->same_facts(next);
        h.power_policy = std::move(next);
        if (same) {
            // A re-check that found the same: only its time moves, so the
            // host's version does not.
            auto r = host_result(h);
            r.existing = true;
            return r;
        }
        const auto after = h.power_policy->fault();
        if (after != before || !after) {
            append_event(h, c, event_kind::updated, h.state, h.state,
                         after ? "power-on policy not held: " + *after
                               : "power-on policy held: " +
                                     std::string(to_string(h.power_policy->policy.restore)) +
                                     " after " + std::to_string(h.power_policy->policy.delay_s) +
                                     " s");
        }
        return host_result(h);
    }

    /// After every command that applied: keep each host in its power-on
    /// group (domain, tier) and the slots of the groups that changed.
    auto apply_one(const registry_command& c, const begin_recovery_command& op) -> registry_result {
        (void)c;
        if (op.max_duration_ms <= 0 || op.max_duration_ms > max_recovery_ms) {
            return fail(registry_status::invalid_parameter,
                        "recovery mode lasts more than 0 and at most 24 hours");
        }
        if (_recovery.active) {
            return {.version = _recovery.version, .existing = true};
        }
        _recovery.active = true;
        _recovery.entry = op.entry;
        _recovery.began_ms = _clock_ms;
        _recovery.ends_by_ms = _clock_ms + op.max_duration_ms;
        ++_recovery.version;
        return {.version = _recovery.version};
    }

    auto apply_one(const registry_command& c, const end_recovery_command& op) -> registry_result {
        if (!_recovery.active) {
            return {.version = _recovery.version, .existing = true};
        }
        std::set<std::uint64_t> silent;
        for (const auto id : op.still_silent) {
            if (_hosts.contains(id)) {
                silent.insert(id);
            }
        }
        _recovery.active = false;
        _recovery.exit = op.exit;
        _recovery.ended_ms = _clock_ms;
        _recovery.still_silent.assign(silent.begin(), silent.end());
        _recovery.window_hosts.clear();
        const std::string why =
            "silent when recovery mode ended (" + std::string(raft::to_string(op.exit)) + ")";
        for (const auto id : _recovery.still_silent) {
            auto& h = _hosts.at(id);
            const bool window =
                h.trust_level == trust::window || h.trust_level == trust::hosted_software;
            if (window) {
                _recovery.window_hosts.push_back(id);
            }
            append_event(h, c, event_kind::updated, h.state, h.state,
                         window ? why +
                                      "; it enrolled through a window, so it waits for the "
                                      "operator to open one"
                                : why);
        }
        ++_recovery.version;
        return {.version = _recovery.version};
    }

    auto after_apply(const registry_command& c, registry_result& res) -> void {
        std::visit(
            [&](const auto& op) {
                using T = std::decay_t<decltype(op)>;
                if constexpr (std::is_same_v<T, register_host_command>) {
                    regroup(res.id);
                } else if constexpr (std::is_same_v<T, update_rack_command>) {
                    for (const auto& [id, h] : _hosts) {
                        if (h.rack == op.id) {
                            regroup(id);
                        }
                    }
                } else if constexpr (std::is_same_v<T, put_power_domain_command>) {
                    for (const auto& [key, ids] : _power_groups) {
                        if (key.first == op.id) {
                            _dirty_groups.insert(key);
                        }
                    }
                } else if constexpr (std::is_same_v<T, set_power_on_command>) {
                    regroup(op.host_id);
                    // An inrush change keeps the group but not its slots.
                    if (auto g = _power_group_of.find(op.host_id); g != _power_group_of.end()) {
                        _dirty_groups.insert(g->second);
                    }
                } else if constexpr (requires { op.host_id; }) {
                    regroup(op.host_id);
                }
            },
            c.op);
        place_dirty();
    }

    using power_group_key = std::pair<std::string, std::uint8_t>;

    /// Moves `host_id` to the group it belongs in now; a retired or lost
    /// host leaves its group.
    auto regroup(std::uint64_t host_id) -> void {
        auto it = _hosts.find(host_id);
        std::optional<power_group_key> want;
        if (it != _hosts.end() && it->second.state != host_state::retired &&
            it->second.state != host_state::lost) {
            want = power_group_key{effective_power_domain(it->second), it->second.power_on.tier};
        }
        auto cur = _power_group_of.find(host_id);
        if (cur != _power_group_of.end() && want == cur->second) {
            return;
        }
        if (cur != _power_group_of.end()) {
            auto g = _power_groups.find(cur->second);
            g->second.erase(host_id);
            _dirty_groups.insert(cur->second);
            if (g->second.empty()) {
                _power_groups.erase(g);
            }
            _power_group_of.erase(cur);
            _slots.erase(host_id);
        }
        if (want) {
            _power_groups[*want].insert(host_id);
            _power_group_of.emplace(host_id, *want);
            _dirty_groups.insert(*want);
        }
    }

    /// Works out the slots of every changed group (Requirements 5.1 and
    /// 5.5): hosts in id order, each in the lowest slot that has room for
    /// one more host and for its inrush in the domain's budget. A host that
    /// alone draws more than the budget gets a slot of its own and is
    /// flagged (`power_on_fault`). The order is the state's alone, so every
    /// replica, and a replica restored from a snapshot, holds the same
    /// slots; a host leaving a group moves the hosts after it up.
    auto place_dirty() -> void {
        for (const auto& key : _dirty_groups) {
            auto g = _power_groups.find(key);
            if (g == _power_groups.end()) {
                continue;
            }
            const auto* d = power_domain(key.first);
            const std::uint32_t cap = d != nullptr && d->hosts_per_slot != 0
                                          ? d->hosts_per_slot
                                          : default_power_on_timing.hosts_per_slot;
            const std::uint64_t budget = d == nullptr ? 0 : d->budget_w;
            struct use {
                std::uint32_t hosts = 0;
                std::uint64_t watts = 0;
            };
            std::vector<use> slots;
            for (const auto id : g->second) {
                const std::uint64_t w = _hosts.at(id).power_on.inrush_w;
                std::uint32_t s = 0;
                for (;; ++s) {
                    if (s == slots.size()) {
                        slots.emplace_back();
                    }
                    const auto& u = slots[s];
                    if (u.hosts < cap &&
                        (budget == 0 || u.watts + w <= budget || (u.hosts == 0 && w > budget))) {
                        break;
                    }
                }
                ++slots[s].hosts;
                slots[s].watts += w;
                _slots[id] = s;
            }
        }
        _dirty_groups.clear();
    }

    /// Every host into its group and every group's slots, from the state
    /// alone (a restore).
    auto rebuild_power_groups() -> void {
        _power_groups.clear();
        _power_group_of.clear();
        _slots.clear();
        _dirty_groups.clear();
        for (const auto& [id, h] : _hosts) {
            regroup(id);
        }
        place_dirty();
    }

    auto apply_one(const registry_command& c, const register_rack_command& op) -> registry_result {
        (void)c;
        if (!valid_node_id(op.id)) {
            return fail(registry_status::invalid_parameter,
                        "a rack id is lower-case letters, digits, '-' and '.'");
        }
        if (auto f = domain_fault("spine", op.spine)) {
            return *f;
        }
        if (auto f = domain_fault("power domain", op.power_domain)) {
            return *f;
        }
        auto [it, inserted] = _racks.try_emplace(op.id);
        auto& rk = it->second;
        if (inserted) {
            rk = {.id = op.id,
                  .spine = op.spine,
                  .power_domain = op.power_domain,
                  .version = 1,
                  .created_ms = _clock_ms};
            return {.version = rk.version};
        }
        if (rk.spine == op.spine && rk.power_domain == op.power_domain) {
            return {.version = rk.version, .existing = true};
        }
        auto r = fail(registry_status::exists, "rack " + op.id + " exists with other fields");
        r.version = rk.version;
        return r;
    }

    auto apply_one(const registry_command& c, const update_rack_command& op) -> registry_result {
        (void)c;
        auto it = _racks.find(op.id);
        if (it == _racks.end()) {
            return fail(registry_status::not_found, "no rack " + op.id);
        }
        auto& rk = it->second;
        if (op.expected_version != 0 && op.expected_version != rk.version) {
            auto r = fail(registry_status::version_mismatch,
                          "rack is at version " + std::to_string(rk.version));
            r.version = rk.version;
            return r;
        }
        auto next = rk;
        if (op.spine) {
            if (auto f = domain_fault("spine", *op.spine)) {
                return *f;
            }
            next.spine = *op.spine;
        }
        if (op.power_domain) {
            if (auto f = domain_fault("power domain", *op.power_domain)) {
                return *f;
            }
            next.power_domain = *op.power_domain;
        }
        if (next == rk) {
            return {.version = rk.version, .existing = true};
        }
        ++next.version;
        rk = std::move(next);
        return {.version = rk.version};
    }

    auto apply_one(const registry_command& c, const report_unclaimed_command& op)
        -> registry_result {
        (void)c;
        if (canonical_mac(op.mac) != op.mac) {
            return fail(registry_status::invalid_parameter, "the reporting MAC is not canonical");
        }
        if (!op.ek_hash.empty() && op.ek_hash.size() != 32) {
            return fail(registry_status::invalid_parameter, "an EK hash is a SHA-256");
        }
        for (const auto& m : op.macs) {
            if (canonical_mac(m) != m) {
                return fail(registry_status::invalid_parameter, "MAC " + m + " is not canonical");
            }
        }
        if (auto owner = host_by_mac(op.mac)) {
            // Discovery of a registered host is the boot layer's match
            // (task 5), not an unclaimed report.
            return {.id = *owner, .existing = true};
        }
        auto it = _unclaimed.find(op.mac);
        if (it == _unclaimed.end()) {
            if (_unclaimed.size() >= max_unclaimed_reports) {
                return fail(registry_status::full, "too many unclaimed reports");
            }
            it = _unclaimed.emplace(op.mac, unclaimed_report{.mac = op.mac, .first_ms = _clock_ms})
                     .first;
        }
        auto& u = it->second;
        u.macs = op.macs;
        u.serial = op.serial;
        u.ek_hash = op.ek_hash;
        u.boot_node = op.boot_node;
        u.last_ms = _clock_ms;
        ++u.reports;
        return {};
    }

    auto apply_one(const registry_command& c, const discard_unclaimed_command& op)
        -> registry_result {
        (void)c;
        if (_unclaimed.erase(op.mac) == 0) {
            return fail(registry_status::not_found, "no unclaimed report from " + op.mac);
        }
        return {};
    }

    // ---- snapshot ----------------------------------------------------------

    static auto put_host(registry_codec::writer& w, const host_record& h) -> void {
        w.u64(h.host_id)
            .u64(h.version)
            .u8(static_cast<std::uint8_t>(h.cls))
            .u8(static_cast<std::uint8_t>(h.role))
            .u8(static_cast<std::uint8_t>(h.kind));
        detail::put(w, h.identity);
        detail::put(w, h.power);
        detail::put_state(w, h.state);
        detail::put_state(w, h.failed_from);
        w.str(h.failure_reason).u64(h.image_id).str(h.boot_node).str(h.certificate_serial);
        detail::put(w, h.pinned_pcrs);
        w.u8(static_cast<std::uint8_t>(h.goal)).i64(h.window_expires_ms);
        w.u64(h.state_entered).boolean(h.retry_pending);
        w.u64(h.step.seq).u8(static_cast<std::uint8_t>(h.step.kind));
        detail::put_state(w, h.step.state);
        w.u64(h.step.state_entered)
            .i64(h.step.begun_ms)
            .i64(h.step.deadline_ms)
            .u8(static_cast<std::uint8_t>(h.step.status))
            .boolean(h.step.powered)
            .str(h.step.detail);
        w.i64(h.created_ms).u32(static_cast<std::uint32_t>(h.events.size()));
        for (const auto& e : h.events) {
            w.u64(e.seq).i64(e.time_ms).u8(static_cast<std::uint8_t>(e.kind));
            detail::put_state(w, e.from);
            detail::put_state(w, e.to);
            w.str(e.actor).str(e.detail);
        }
        w.str(h.rack);
        put(w, h.layout);
        w.boolean(h.drain_force).i64(h.drain_window_ms);
        w.boolean(h.pending_layout.has_value());
        if (h.pending_layout) {
            put(w, *h.pending_layout);
        }
        w.boolean(h.topology.has_value());
        if (h.topology) {
            put(w, *h.topology);
        }
        w.u64(h.topology_entered);
        w.boolean(h.checks.has_value());
        if (h.checks) {
            put(w, *h.checks);
        }
        w.u32(h.storage_link_mbps);
        w.u32(static_cast<std::uint32_t>(h.revoked_serials.size()));
        for (const auto& serial : h.revoked_serials) {
            w.str(serial);
        }
        w.octets(h.wipe_token);
        w.boolean(h.wipe.has_value());
        if (h.wipe) {
            put(w, *h.wipe);
        }
        w.boolean(h.pending_role.has_value());
        if (h.pending_role) {
            w.u8(static_cast<std::uint8_t>(h.pending_role->role))
                .u8(static_cast<std::uint8_t>(h.pending_role->kind))
                .u64(h.pending_role->image_id);
            put(w, h.pending_role->layout);
        }
        w.octets(h.ak_public);
        w.boolean(h.enrollment.has_value());
        if (h.enrollment) {
            detail::put(w, *h.enrollment);
        }
        w.octets(h.certificate_issuer);
        w.u32(static_cast<std::uint32_t>(h.service_credentials.size()));
        for (const auto& [service, cred] : h.service_credentials) {
            w.u8(static_cast<std::uint8_t>(service))
                .str(cred.certificate_serial)
                .octets(cred.ak_public)
                .octets(cred.certificate_issuer);
            w.boolean(cred.enrollment.has_value());
            if (cred.enrollment) {
                detail::put(w, *cred.enrollment);
            }
        }
        w.u8(static_cast<std::uint8_t>(h.custody))
            .u8(static_cast<std::uint8_t>(h.trust_level))
            .boolean(h.allow_hosted_software);
        w.boolean(h.window_confirm).str(h.window_fingerprint);
        w.octets(h.provisioning_pcr);
        w.boolean(h.helm.has_value());
        if (h.helm) {
            detail::put(w, *h.helm);
        }
        w.u8(h.power_on.tier).str(h.power_on.power_domain).u32(h.power_on.inrush_w);
        w.boolean(h.power_policy.has_value());
        if (h.power_policy) {
            detail::put(w, h.power_policy->policy);
            detail::put(w, h.power_policy->state);
            w.str(h.power_policy->error).i64(h.power_policy->at_ms);
        }
    }

    static auto get_host(registry_codec::reader& r, std::uint8_t version) -> host_record {
        constexpr std::size_t any = static_cast<std::size_t>(1) << 24U;
        host_record h;
        h.host_id = r.u64();
        h.version = r.u64();
        h.cls = detail::get_class(r);
        h.role = detail::get_role(r);
        h.kind = detail::get_kind(r);
        h.identity = detail::get_identity(r);
        h.power = detail::get_power(r);
        h.state = detail::get_state(r);
        h.failed_from = detail::get_state(r);
        h.failure_reason = r.str(registry_limits::reason);
        h.image_id = r.u64();
        h.boot_node = r.str(registry_limits::name);
        h.certificate_serial = r.str(registry_limits::certificate_serial);
        h.pinned_pcrs = detail::get_pcrs(r);
        h.goal = detail::get_goal(r);
        h.window_expires_ms = r.i64();
        h.state_entered = r.u64();
        h.retry_pending = r.boolean();
        h.step.seq = r.u64();
        h.step.kind = detail::get_step_kind(r);
        h.step.state = detail::get_state(r);
        h.step.state_entered = r.u64();
        h.step.begun_ms = r.i64();
        h.step.deadline_ms = r.i64();
        h.step.status =
            r.enumeration<step_status>(1, static_cast<std::uint8_t>(step_status::failed));
        h.step.powered = r.boolean();
        h.step.detail = r.str(registry_limits::reason);
        h.created_ms = r.i64();
        const auto n = r.count(28, any);
        h.events.reserve(n);
        for (std::uint32_t i = 0; i < n; ++i) {
            host_event e;
            e.seq = r.u64();
            e.time_ms = r.i64();
            e.kind = r.enumeration<event_kind>(1, static_cast<std::uint8_t>(event_kind::step));
            e.from = detail::get_state(r);
            e.to = detail::get_state(r);
            e.actor = r.str(registry_limits::actor);
            e.detail = r.str(any);
            h.events.push_back(std::move(e));
        }
        if (version >= 2) {
            h.rack = r.str(registry_limits::name);
        }
        if (version >= 3) {
            h.layout = get_layout(r);
        }
        if (version >= 4) {
            h.drain_force = r.boolean();
            h.drain_window_ms = r.i64();
        }
        if (version >= 5) {
            if (r.boolean()) {
                h.pending_layout = get_layout(r);
            }
            if (r.boolean()) {
                h.topology = get_topology(r);
            }
            h.topology_entered = r.u64();
        }
        if (version >= 6 && r.boolean()) {
            h.checks = get_check_report(r);
        }
        if (version >= 7) {
            h.storage_link_mbps = r.u32();
        }
        if (version >= 8) {
            const auto revoked = r.count(4, any);
            for (std::uint32_t i = 0; i < revoked; ++i) {
                h.revoked_serials.push_back(r.str(registry_limits::certificate_serial));
            }
            h.wipe_token = r.octets(wipe_limits::token);
            if (r.boolean()) {
                h.wipe = get_wipe_report(r);
            }
        }
        if (version >= 9 && r.boolean()) {
            role_change rc;
            rc.role = detail::get_role(r);
            rc.kind = detail::get_kind(r);
            rc.image_id = r.u64();
            rc.layout = get_layout(r);
            h.pending_role = std::move(rc);
        }
        if (version >= 10) {
            h.ak_public = r.octets(registry_limits::tpm_object);
            if (r.boolean()) {
                h.enrollment = detail::get_session(r);
            }
        }
        if (version >= 11) {
            h.certificate_issuer = r.octets(registry_limits::hash);
        }
        if (version >= 12) {
            const auto n = r.count(2, 2);
            for (std::uint32_t k = 0; k < n; ++k) {
                const auto service = detail::get_service(r);
                service_credential cred;
                cred.certificate_serial = r.str(registry_limits::certificate_serial);
                cred.ak_public = r.octets(registry_limits::tpm_object);
                cred.certificate_issuer = r.octets(registry_limits::hash);
                if (r.boolean()) {
                    cred.enrollment = detail::get_session(r);
                }
                if (!h.service_credentials.emplace(service, std::move(cred)).second) {
                    throw registry_codec_error("metal registry: duplicate service credential");
                }
            }
        }
        if (version >= 13) {
            h.custody = detail::get_custody(r);
            h.trust_level =
                r.enumeration<trust>(0, static_cast<std::uint8_t>(trust::hosted_software));
            h.allow_hosted_software = r.boolean();
        }
        if (version >= 14) {
            h.window_confirm = r.boolean();
            h.window_fingerprint = r.str(registry_limits::hash * 2);
        }
        if (version >= 15) {
            h.provisioning_pcr = r.octets(registry_limits::hash);
        }
        if (version >= 16 && r.boolean()) {
            h.helm = detail::get_helm_report(r);
        }
        h.power_on.tier = default_power_on_tier(h.role);
        if (version >= 17) {
            h.power_on.tier = r.u8();
            if (h.power_on.tier > max_power_on_tier) {
                throw registry_codec_error("metal registry: power-on tier past 3");
            }
            h.power_on.power_domain = r.str(registry_limits::name);
            h.power_on.inrush_w = r.u32();
            if (r.boolean()) {
                power_policy_report p;
                p.policy = detail::get_power_on_policy(r);
                p.state = detail::get_power_policy_state(r);
                p.error = r.str(registry_limits::reason);
                p.at_ms = r.i64();
                h.power_policy = std::move(p);
            }
        }
        return h;
    }

    auto deserialize(std::span<const std::byte> in) -> void {
        constexpr std::size_t any = static_cast<std::size_t>(1) << 24U;
        registry_codec::reader r(in);
        const auto version = r.u8();
        if (version < first_snapshot_version || version > snapshot_version) {
            throw registry_codec_error("metal registry: unknown snapshot version");
        }
        _next_host_id = r.u64();
        _next_image_id = r.u64();
        _clock_ms = r.i64();
        _last_prune_ms = r.i64();
        auto n = r.count(16, any);
        for (std::uint32_t i = 0; i < n; ++i) {
            auto h = get_host(r, version);
            if (h.host_id == 0 || h.host_id >= _next_host_id) {
                throw registry_codec_error("metal registry: host id past the allocator");
            }
            index(h);
            const auto id = h.host_id;
            if (!_hosts.emplace(id, std::move(h)).second) {
                throw registry_codec_error("metal registry: duplicate host");
            }
        }
        n = r.count(16, any);
        for (std::uint32_t k = 0; k < n; ++k) {
            image_record i;
            i.image_id = r.u64();
            i.name = r.str(registry_limits::name);
            i.role = detail::get_role(r);
            i.kind = detail::get_kind(r);
            i.s3_bucket = r.str(registry_limits::text);
            i.s3_key = r.str(registry_limits::text);
            i.digest = r.octets(registry_limits::hash);
            i.pcr11 = r.octets(registry_limits::hash);
            if (version >= 12) {
                i.pcr13 = r.octets(registry_limits::hash);
            }
            if (version >= 19) {
                i.descriptor = r.octets(host_image_descriptor_size);
                i.profile_sha256 = r.octets(registry_limits::hash);
            }
            if (version >= 20) {
                i.storage_vm_descriptor = r.octets(host_image_descriptor_size);
            }
            i.created_ms = r.i64();
            const auto id = i.image_id;
            _images.emplace(id, std::move(i));
        }
        n = r.count(16, any);
        for (std::uint32_t k = 0; k < n; ++k) {
            boot_node_record b;
            b.id = r.str(registry_limits::name);
            b.certificate_fingerprint = r.octets(registry_limits::hash);
            b.address = r.str(registry_limits::text);
            b.version = r.u64();
            b.registered_ms = r.i64();
            b.last_seen_ms = r.i64();
            auto id = b.id;
            _boot_nodes.emplace(std::move(id), std::move(b));
        }
        n = r.count(16, any);
        for (std::uint32_t k = 0; k < n; ++k) {
            unclaimed_report u;
            u.mac = r.str(17);
            const auto m = r.count(4, registry_limits::macs);
            for (std::uint32_t j = 0; j < m; ++j) {
                u.macs.push_back(r.str(17));
            }
            u.serial = r.str(registry_limits::serial);
            u.ek_hash = r.octets(registry_limits::hash);
            u.boot_node = r.str(registry_limits::name);
            u.first_ms = r.i64();
            u.last_ms = r.i64();
            u.reports = r.u64();
            auto mac = u.mac;
            _unclaimed.emplace(std::move(mac), std::move(u));
        }
        n = r.count(16, any);
        for (std::uint32_t k = 0; k < n; ++k) {
            auto token = r.str(registry_limits::client_token);
            token_entry t;
            t.digest = r.octets(registry_limits::hash);
            const auto len = r.u32();
            auto res = r.take(len);
            t.result.assign(res.begin(), res.end());
            t.at_ms = r.i64();
            _tokens.emplace(std::move(token), std::move(t));
        }
        if (version >= 2) {
            n = r.count(28, any);
            for (std::uint32_t k = 0; k < n; ++k) {
                rack_record rk;
                rk.id = r.str(registry_limits::name);
                rk.spine = r.str(registry_limits::name);
                rk.power_domain = r.str(registry_limits::name);
                rk.version = r.u64();
                rk.created_ms = r.i64();
                auto id = rk.id;
                if (!_racks.emplace(std::move(id), std::move(rk)).second) {
                    throw registry_codec_error("metal registry: duplicate rack");
                }
            }
        }
        if (version >= 17) {
            n = r.count(28, any);
            for (std::uint32_t k = 0; k < n; ++k) {
                power_domain_record d;
                d.id = r.str(registry_limits::name);
                d.budget_w = r.u32();
                d.hosts_per_slot = r.u32();
                d.version = r.u64();
                d.created_ms = r.i64();
                auto id = d.id;
                if (!_power_domains.emplace(std::move(id), std::move(d)).second) {
                    throw registry_codec_error("metal registry: duplicate power domain");
                }
            }
        }
        if (version >= 18) {
            auto& rv = _recovery;
            rv.active = r.boolean();
            rv.entry = detail::get_recovery_entry(r);
            rv.began_ms = r.i64();
            rv.ends_by_ms = r.i64();
            if (r.boolean()) {
                rv.exit = detail::get_recovery_exit(r);
            }
            rv.ended_ms = r.i64();
            rv.still_silent = detail::get_ids(r);
            rv.window_hosts = detail::get_ids(r);
            rv.version = r.u64();
        }
        r.expect_end("snapshot");
        rebuild_power_groups();
    }

    LogIndex _last_applied{0};
    std::uint64_t _next_host_id = 1;
    std::uint64_t _next_image_id = 1;
    std::int64_t _clock_ms = 0;
    std::int64_t _last_prune_ms = 0;
    std::map<std::uint64_t, host_record> _hosts;
    std::map<std::uint64_t, image_record> _images;
    std::map<std::string, boot_node_record> _boot_nodes;
    std::map<std::string, unclaimed_report> _unclaimed;
    std::map<std::string, token_entry> _tokens;
    std::map<std::string, rack_record> _racks;
    std::map<std::string, power_domain_record> _power_domains;
    recovery_record _recovery;
    // Derived from _hosts, _racks and _power_domains (az-cold-start task
    // 2), rebuilt on restore: each host's power-on group and slot.
    std::map<power_group_key, std::set<std::uint64_t>> _power_groups;
    std::map<std::uint64_t, power_group_key> _power_group_of;
    std::map<std::uint64_t, std::uint32_t> _slots;
    std::set<power_group_key> _dirty_groups;
    // Rebuilt from _hosts on restore.
    std::map<bytes, std::uint64_t> _by_ek;
    std::map<std::string, std::uint64_t> _by_mac;
    std::map<std::string, std::uint64_t> _by_serial;
};

static_assert(state_machine<registry_state_machine<>, std::uint64_t>);

}  // namespace kythira::metal
