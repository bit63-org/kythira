// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file helm_driver.hpp
/// @brief The `helm` power driver and the drive sanitizer that goes through
///        a host's helm (.kiro/specs/metal-host-lifecycle/ task 16c, design
///        "Power drivers"; antikythera server-provisioning Requirement 3 and
///        hull-host-agent Requirement 11.6).
///
/// Metal does not sign anything a helm runs: only the EC2 module's data
/// layer holds the controller key hull and helm accept. So the `helm`
/// driver asks the EC2 module's helm relay (`POST /kythira-ec2/v1/helm`,
/// EC2 `ec2_helm_relay.hpp`, task 16b) to record a `host_power` order; the
/// server group signs it and the fleet sends it to the host's helm in
/// order with every other command for that server. This header owns metal's
/// side of that JSON (the module boundary keeps the two codecs apart).
///
/// ### Power
///
/// - Every order names its origin `metal:host:<id>:step:<seq>:<action>`, so
///   the boot agent may call again after a lost answer and nothing new is
///   recorded. An order the relay recorded but could not sign is a
///   failure: nothing after it reaches helm until it is signed.
/// - An order helm already answered with something other than `ok` (a
///   refused signature, `conflict` because VMs run and the order was not
///   forced, `use_redfish_driver` from a BlueField card asked to power on)
///   fails the call with helm's answer, so the step fails saying why.
/// - `read_state` is `on` while the host's helm is connected, else `off`.
///   On a card host helm stays up while the host is off, so that is not
///   exact; it does not need to be, because the boot agent then asks for a
///   `cycle`, and helm boots a host that is not running when told to cycle
///   it. A host the EC2 module declared lost fails.
/// - A `kvm` host's helm runs inside the host: with it disconnected the
///   host is off and no order can reach it, so `power_on` fails and says
///   to use the host's BMC driver instead.
/// - `set_next_boot` does nothing: helm boots an antikythera host from the
///   boot image it holds every time.
///
/// ### Power-on policy (az-cold-start task 2c)
///
/// helm keeps a `power_policy` (antikythera link record 24) and holds its
/// host in reset for `tier_delay + slot x slot_interval + jitter` after
/// helm's own power returns, with no controller up. `apply_power_policy`
/// gives the relay's `PowerPolicy` op the host's tier and metal's whole
/// wait (`helm_timing`): metal already spread its hosts by domain, tier,
/// slot and jitter (task 2a), so helm is asked to wait exactly that long,
/// as the tier delay (up to helm's 1800 s) plus the rest in one-second
/// slots, with no jitter of its own. helm has no setting that keeps a host
/// off after power returns, so a policy of `always_off` (a host with no
/// slot in its domain's budget) fails, as does a wait over helm's hour.
/// The relay stores a new version only when the timing changed, so the
/// call costs nothing when it did not. helm answers nothing, so what
/// `apply_power_policy` and `read_power_policy` report is what the EC2
/// module holds to send to helm whenever it connects.
///
/// ### Sanitize
///
/// `helm_drive_sanitizer` runs a `SERVICE_VM` sanitize for each service VM
/// of the host's current layout that holds a released drive. hull
/// sanitizes all of that VM's drives, which the layout change drained
/// first (task 19). It is done once helm answered `ok` and each released
/// drive has an `ok` result, refused when helm refused or a drive did not
/// sanitize, and pending otherwise. The EC2 module drops a service's
/// results when it records a new sanitize, so a result read after the
/// order answers it.

#include <kythira/metal/metal_api.hpp>
#include <kythira/metal/registry.hpp>
#include <kythira/metal/service_layout.hpp>
#include <kythira/metal/service_link.hpp>
#include <kythira/metal/tpm2_wire.hpp>
#include <kythira/metal/workflow.hpp>

#include <boost/json.hpp>

#include <algorithm>
#include <array>
#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace kythira::metal {

inline constexpr std::string_view helm_relay_path = "/kythira-ec2/v1/helm";

/// antikythera `CommandStatus` values the driver names (proto/report.hpp).
inline constexpr std::uint16_t helm_status_ok = 0;
inline constexpr std::uint16_t helm_status_conflict = 9;
inline constexpr std::uint16_t helm_status_use_redfish = 15;
/// What the EC2 module records for a command hull ran but never answered.
inline constexpr std::uint16_t helm_status_unreported = 0xFFFF;

/// The reason for an antikythera `CommandStatus`, for a step's detail.
[[nodiscard]] inline auto helm_status_reason(std::uint16_t s) -> std::string {
    static constexpr std::array<std::string_view, 16> names{"ok",
                                                            "accepted",
                                                            "bad_signature",
                                                            "stale_sequence",
                                                            "malformed",
                                                            "unknown_vm",
                                                            "unknown_device",
                                                            "unknown_volume",
                                                            "insufficient_resources",
                                                            "conflict",
                                                            "timed_out",
                                                            "internal_error",
                                                            "unsupported",
                                                            "wrong_server",
                                                            "busy",
                                                            "use_redfish_driver"};
    if (s == helm_status_unreported) {
        return "no outcome came (helm restarted)";
    }
    if (s < names.size()) {
        return std::string(names[s]);
    }
    return "status " + std::to_string(s);
}

/// The release timing the relay holds for a server's helm.
struct helm_power_policy {
    std::uint64_t version = 0;
    std::uint8_t tier = 0;
    std::uint16_t slot = 0;
    std::uint16_t tier_delay_s = 0;
    std::uint16_t slot_interval_ms = 0;
    std::uint16_t max_jitter_ms = 0;

    friend auto operator==(const helm_power_policy&, const helm_power_policy&) -> bool = default;
};

/// helm's limits (antikythera `power_policy.hpp`).
inline constexpr std::uint32_t helm_max_tier_delay_s = 1800;
inline constexpr std::uint32_t helm_max_wait_s = 3600;
inline constexpr std::uint16_t helm_wait_slot_ms = 1000;

/// What metal asks a helm host's helm for `policy` at `tier`: the whole
/// wait as the tier delay plus one-second slots, no jitter, or why helm
/// cannot do it.
[[nodiscard]] inline auto helm_timing(const power_on_policy& policy, std::uint8_t tier)
    -> tpm2::decoded<helm_power_policy> {
    if (policy.restore != power_restore::always_on) {
        return tpm2::failed(
            "helm powers its host on whenever its own power returns; it has no setting that "
            "keeps the host off (the policy is " +
            std::string(to_string(policy.restore)) + ")");
    }
    if (policy.delay_s > helm_max_wait_s) {
        return tpm2::failed("a wait of " + std::to_string(policy.delay_s) +
                            " s is more than helm's limit of an hour");
    }
    const auto delay = std::min(policy.delay_s, helm_max_tier_delay_s);
    return helm_power_policy{.tier = std::min<std::uint8_t>(tier, max_power_on_tier),
                             .slot = static_cast<std::uint16_t>(policy.delay_s - delay),
                             .tier_delay_s = static_cast<std::uint16_t>(delay),
                             .slot_interval_ms = helm_wait_slot_ms};
}

/// What a helm holding `p` does after its power returns, in the BMC terms
/// of the settings check: power the host on, after the wait before jitter
/// (whole seconds).
[[nodiscard]] inline auto helm_held(const helm_power_policy& p) -> power_policy_state {
    const auto wait_ms = (std::uint64_t{p.tier_delay_s} * 1000) +
                         (std::uint64_t{p.slot} * std::uint64_t{p.slot_interval_ms});
    return {.restore = power_restore::always_on,
            .delay_s = static_cast<std::uint32_t>(wait_ms / 1000)};
}

/// One order's answer from the relay.
struct helm_order {
    std::uint64_t seq = 0;
    bool is_signed = false;
};

struct helm_outcome {
    std::uint64_t seq = 0;
    std::string origin;
    std::uint16_t command = 0;
    std::uint16_t status = 0;
};

struct helm_sanitized_drive {
    service_kind service = service_kind::khold;
    std::string result;  ///< ok, failed, unsupported or unreachable
    std::string serial;
};

/// What the relay's `Status` says of one server.
struct helm_status {
    std::string state;  ///< registered, up or lost
    bool connected = false;
    std::vector<std::string> pending;  ///< origins of orders not yet answered
    std::vector<helm_outcome> outcomes;
    /// helm's hardware identity, when it reported one.
    std::optional<std::string> profile;
    key_custody custody = key_custody::none;
    std::uint8_t service_vms = 0;
    std::uint8_t split = 0;
    std::vector<helm_service_vm> vms;
    std::vector<helm_sanitized_drive> sanitized;
    /// The power policy the EC2 module holds for helm (task 2c); nothing
    /// when it holds none, or from a relay that predates it.
    std::optional<helm_power_policy> power_policy;

    [[nodiscard]] auto outcome(std::string_view origin) const -> const helm_outcome* {
        const auto it = std::ranges::find(outcomes, origin, &helm_outcome::origin);
        return it == outcomes.end() ? nullptr : &*it;
    }
};

namespace helm_detail {

using tpm2::failed;

[[nodiscard]] inline auto u64_at(const boost::json::object& o, std::string_view key)
    -> std::optional<std::uint64_t> {
    const auto* v = o.if_contains(key);
    if (v == nullptr) {
        return std::nullopt;
    }
    if (v->is_uint64()) {
        return v->get_uint64();
    }
    if (v->is_int64() && v->get_int64() >= 0) {
        return static_cast<std::uint64_t>(v->get_int64());
    }
    return std::nullopt;
}

[[nodiscard]] inline auto string_at(const boost::json::object& o, std::string_view key)
    -> std::optional<std::string> {
    const auto* v = o.if_contains(key);
    if (v == nullptr || !v->is_string()) {
        return std::nullopt;
    }
    return std::string(v->get_string());
}

[[nodiscard]] inline auto array_at(const boost::json::object& o, std::string_view key)
    -> const boost::json::array* {
    const auto* v = o.if_contains(key);
    return v == nullptr || !v->is_array() ? nullptr : &v->get_array();
}

[[nodiscard]] inline auto parse_object(std::string_view body)
    -> tpm2::decoded<boost::json::object> {
    boost::system::error_code ec;
    auto v = boost::json::parse(body, ec);
    if (ec || !v.is_object()) {
        return failed("the helm relay answered something that is not a JSON object");
    }
    return std::move(v.get_object());
}

[[nodiscard]] inline auto hex(const bytes& b) -> std::string {
    static constexpr std::string_view digits = "0123456789abcdef";
    std::string out;
    out.reserve(b.size() * 2);
    for (const auto x : b) {
        out.push_back(digits[x >> 4U]);
        out.push_back(digits[x & 0xFU]);
    }
    return out;
}

[[nodiscard]] inline auto parse_service(std::string_view s) -> std::optional<service_kind> {
    if (s == "khold") {
        return service_kind::khold;
    }
    if (s == "s3_storage") {
        return service_kind::s3_storage;
    }
    return std::nullopt;
}

}  // namespace helm_detail

/// A stored power policy as the relay's `Status` shows it, strictly.
[[nodiscard]] inline auto decode_helm_power_policy(const boost::json::object& o)
    -> tpm2::decoded<helm_power_policy> {
    namespace d = helm_detail;
    const auto version = d::u64_at(o, "Version");
    const auto tier = d::u64_at(o, "Tier");
    const auto slot = d::u64_at(o, "Slot");
    const auto delay = d::u64_at(o, "TierDelaySeconds");
    const auto interval = d::u64_at(o, "SlotIntervalMs");
    const auto jitter = d::u64_at(o, "MaxJitterMs");
    if (!version || *version == 0 || !tier || *tier > max_power_on_tier || !slot ||
        *slot > 0xFFFF || !delay || *delay > helm_max_tier_delay_s || !interval ||
        *interval > 0xFFFF || !jitter || *jitter > 0xFFFF) {
        return d::failed("a power policy field is missing or out of range");
    }
    return helm_power_policy{.version = *version,
                             .tier = static_cast<std::uint8_t>(*tier),
                             .slot = static_cast<std::uint16_t>(*slot),
                             .tier_delay_s = static_cast<std::uint16_t>(*delay),
                             .slot_interval_ms = static_cast<std::uint16_t>(*interval),
                             .max_jitter_ms = static_cast<std::uint16_t>(*jitter)};
}

/// Decodes the relay's answer to `PowerPolicy`: the version it holds.
[[nodiscard]] inline auto decode_helm_policy_answer(std::string_view body)
    -> tpm2::decoded<std::uint64_t> {
    namespace d = helm_detail;
    auto o = d::parse_object(body);
    if (!o) {
        return d::failed(o.error());
    }
    const auto version = d::u64_at(*o, "Version");
    const auto* changed = o->if_contains("Changed");
    if (!version || *version == 0 || changed == nullptr || !changed->is_bool()) {
        return d::failed("the helm relay's policy answer needs Version and a bool Changed");
    }
    return *version;
}

/// Decodes the relay's answer to `ServiceVmLayout` (`name` Generation) or
/// `BootImage` (`name` Version): the version it holds.
[[nodiscard]] inline auto decode_helm_versioned_answer(std::string_view body, std::string_view name)
    -> tpm2::decoded<std::uint64_t> {
    namespace d = helm_detail;
    auto o = d::parse_object(body);
    if (!o) {
        return d::failed(o.error());
    }
    const auto version = d::u64_at(*o, name);
    const auto* changed = o->if_contains("Changed");
    if (!version || *version == 0 || changed == nullptr || !changed->is_bool()) {
        return d::failed("the helm relay's answer needs " + std::string(name) +
                         " and a bool Changed");
    }
    return *version;
}

/// Decodes the relay's answer to `Power` or `ServiceVm`.
[[nodiscard]] inline auto decode_helm_order(std::string_view body) -> tpm2::decoded<helm_order> {
    namespace d = helm_detail;
    auto o = d::parse_object(body);
    if (!o) {
        return d::failed(o.error());
    }
    const auto seq = d::u64_at(*o, "Seq");
    const auto* sig = o->if_contains("Signed");
    if (!seq || *seq == 0 || sig == nullptr || !sig->is_bool()) {
        return d::failed("the helm relay's order answer needs Seq and a bool Signed");
    }
    return helm_order{.seq = *seq, .is_signed = sig->get_bool()};
}

/// Decodes the relay's answer to `Status`. Strict on what the driver uses;
/// fields it does not use are not read.
[[nodiscard]] inline auto decode_helm_status(std::string_view body) -> tpm2::decoded<helm_status> {
    namespace d = helm_detail;
    auto o = d::parse_object(body);
    if (!o) {
        return d::failed(o.error());
    }
    helm_status out;
    auto state = d::string_at(*o, "State");
    const auto* connected = o->if_contains("Connected");
    const auto* pending = d::array_at(*o, "Pending");
    const auto* outcomes = d::array_at(*o, "Outcomes");
    const auto* sanitized = d::array_at(*o, "Sanitized");
    const auto* identity = o->if_contains("Identity");
    if (!state || (*state != "registered" && *state != "up" && *state != "lost") ||
        connected == nullptr || !connected->is_bool() || pending == nullptr ||
        outcomes == nullptr || sanitized == nullptr || identity == nullptr ||
        (!identity->is_null() && !identity->is_object())) {
        return d::failed(
            "the helm relay's status needs State, a bool Connected, Pending, Outcomes, "
            "Sanitized and Identity");
    }
    out.state = std::move(*state);
    out.connected = connected->get_bool();
    for (const auto& v : *pending) {
        const auto* j = v.if_object();
        auto origin = j == nullptr ? std::nullopt : d::string_at(*j, "Origin");
        if (!origin) {
            return d::failed("a pending order without an Origin");
        }
        out.pending.push_back(std::move(*origin));
    }
    for (const auto& v : *outcomes) {
        const auto* j = v.if_object();
        if (j == nullptr) {
            return d::failed("an outcome that is not an object");
        }
        const auto seq = d::u64_at(*j, "Seq");
        auto origin = d::string_at(*j, "Origin");
        const auto command = d::u64_at(*j, "Command");
        const auto status = d::u64_at(*j, "Status");
        if (!seq || !origin || !command || *command > 0xFFFF || !status || *status > 0xFFFF) {
            return d::failed("an outcome needs Seq, Origin, Command and Status");
        }
        out.outcomes.push_back({.seq = *seq,
                                .origin = std::move(*origin),
                                .command = static_cast<std::uint16_t>(*command),
                                .status = static_cast<std::uint16_t>(*status)});
    }
    if (identity->is_object()) {
        const auto& id = identity->get_object();
        auto profile = d::string_at(id, "Profile");
        const auto* custody = id.if_contains("KeyCustody");
        const auto vms = d::u64_at(id, "ServiceVms");
        const auto split = d::u64_at(id, "Split");
        if (!profile || custody == nullptr || !vms || *vms > 0xFF || !split || *split > 0xFF) {
            return d::failed("an Identity needs Profile, KeyCustody, ServiceVms and Split");
        }
        if (custody->is_string() && custody->get_string() == "tpm") {
            out.custody = key_custody::tpm;
        } else if (custody->is_string() && custody->get_string() == "software") {
            out.custody = key_custody::software;
        } else if (!custody->is_null()) {
            return d::failed("an Identity's KeyCustody is tpm, software or null");
        }
        out.profile = std::move(*profile);
        out.service_vms = static_cast<std::uint8_t>(*vms);
        out.split = static_cast<std::uint8_t>(*split);
    }
    if (const auto* vms = d::array_at(*o, "ServiceVms")) {
        for (const auto& v : *vms) {
            const auto* j = v.if_object();
            const auto service = j == nullptr ? std::nullopt : d::string_at(*j, "Service");
            const auto state = j == nullptr ? std::nullopt : d::string_at(*j, "State");
            const auto restarts = j == nullptr ? std::nullopt : d::u64_at(*j, "Restarts");
            const auto kind = service ? d::parse_service(*service) : std::nullopt;
            std::optional<helm_vm_state> st;
            for (const auto s : {helm_vm_state::running, helm_vm_state::restarting,
                                 helm_vm_state::stopped, helm_vm_state::sanitizing}) {
                if (state && *state == to_string(s)) {
                    st = s;
                }
            }
            if (!kind || !st || !restarts || *restarts > 0xFFFF) {
                return d::failed("a service VM needs Service, State and Restarts");
            }
            out.vms.push_back({.service = *kind,
                               .state = *st,
                               .restarts = static_cast<std::uint16_t>(*restarts)});
        }
    }
    for (const auto& v : *sanitized) {
        const auto* j = v.if_object();
        const auto service = j == nullptr ? std::nullopt : d::string_at(*j, "Service");
        auto result = j == nullptr ? std::nullopt : d::string_at(*j, "Result");
        auto serial = j == nullptr ? std::nullopt : d::string_at(*j, "Serial");
        const auto kind = service ? d::parse_service(*service) : std::nullopt;
        if (!kind || !result || !serial) {
            return d::failed("a sanitized drive needs Service, Result and Serial");
        }
        out.sanitized.push_back(
            {.service = *kind, .result = std::move(*result), .serial = std::move(*serial)});
    }
    if (const auto* pp = o->if_contains("PowerPolicy"); pp != nullptr && !pp->is_null()) {
        auto p = pp->is_object() ? decode_helm_power_policy(pp->get_object())
                                 : tpm2::decoded<helm_power_policy>::fail("");
        if (!p) {
            return d::failed(
                "a PowerPolicy needs Version, Tier, Slot, TierDelaySeconds, "
                "SlotIntervalMs and MaxJitterMs in range");
        }
        out.power_policy = *p;
    }
    return out;
}

/// The EC2 module's helm relay, over a transport (one POST of a body to
/// `helm_relay_path`: the HTTP status and body, or nothing).
class helm_relay {
public:
    explicit helm_relay(link_transport transport) : _transport(std::move(transport)) {}

    [[nodiscard]] auto power(std::uint64_t server, std::string_view action, bool force,
                             const std::string& origin) -> tpm2::decoded<helm_order> {
        boost::json::object o;
        o["Op"] = "Power";
        o["Server"] = server;
        o["Action"] = action;
        o["Force"] = force;
        o["Origin"] = origin;
        return order(o);
    }

    [[nodiscard]] auto service_vm(std::uint64_t server, service_kind service,
                                  std::string_view action, const std::string& origin)
        -> tpm2::decoded<helm_order> {
        boost::json::object o;
        o["Op"] = "ServiceVm";
        o["Server"] = server;
        o["Service"] = to_string(service);
        o["Action"] = action;
        o["Origin"] = origin;
        return order(o);
    }

    /// Gives the server's helm `p`'s timing; the answer is the version the
    /// relay holds (the stored one when nothing changed).
    [[nodiscard]] auto power_policy(std::uint64_t server, const helm_power_policy& p)
        -> tpm2::decoded<std::uint64_t> {
        boost::json::object o;
        o["Op"] = "PowerPolicy";
        o["Server"] = server;
        o["Tier"] = p.tier;
        o["Slot"] = p.slot;
        o["TierDelaySeconds"] = p.tier_delay_s;
        o["SlotIntervalMs"] = p.slot_interval_ms;
        o["MaxJitterMs"] = p.max_jitter_ms;
        auto r = call(o);
        if (!r) {
            return tpm2::failed(r.error());
        }
        return decode_helm_policy_answer(*r);
    }

    /// Gives the server's helm the `service-vm` lines of its next boot
    /// (link record 36); the answer is the generation the relay holds.
    [[nodiscard]] auto service_vm_layout(std::uint64_t server, const std::string& lines)
        -> tpm2::decoded<std::uint64_t> {
        boost::json::object o;
        o["Op"] = "ServiceVmLayout";
        o["Server"] = server;
        o["Layout"] = lines;
        return versioned(o, "Generation");
    }

    /// Assigns the server's helm the hull image `descriptor` names, booted
    /// with the model profile `profile_sha256` (none: a baked config), as
    /// link record 25; the answer is the assignment version the relay holds.
    [[nodiscard]] auto boot_image(std::uint64_t server, const bytes& descriptor,
                                  const bytes& profile_sha256) -> tpm2::decoded<std::uint64_t> {
        boost::json::object o;
        o["Op"] = "BootImage";
        o["Server"] = server;
        o["Descriptor"] = helm_detail::hex(descriptor);
        if (profile_sha256.empty()) {
            o["ProfileSha256"] = nullptr;
        } else {
            o["ProfileSha256"] = helm_detail::hex(profile_sha256);
        }
        return versioned(o, "Version");
    }

    [[nodiscard]] auto status(std::uint64_t server, const std::string& origin_prefix)
        -> tpm2::decoded<helm_status> {
        boost::json::object o;
        o["Op"] = "Status";
        o["Server"] = server;
        o["OriginPrefix"] = origin_prefix;
        auto r = call(o);
        if (!r) {
            return tpm2::failed(r.error());
        }
        return decode_helm_status(*r);
    }

private:
    auto versioned(const boost::json::object& o, std::string_view name)
        -> tpm2::decoded<std::uint64_t> {
        auto r = call(o);
        if (!r) {
            return tpm2::failed(r.error());
        }
        return decode_helm_versioned_answer(*r, name);
    }

    auto order(const boost::json::object& o) -> tpm2::decoded<helm_order> {
        auto r = call(o);
        if (!r) {
            return tpm2::failed(r.error());
        }
        return decode_helm_order(*r);
    }

    /// The answer's body on 200, else why not.
    auto call(const boost::json::object& o) -> tpm2::decoded<std::string> {
        const auto res = _transport(boost::json::serialize(o));
        if (!res) {
            return tpm2::failed("the EC2 module's helm relay is unreachable");
        }
        if (res->first != 200) {
            std::string why =
                "the EC2 module's helm relay answered HTTP " + std::to_string(res->first);
            if (auto body = helm_detail::parse_object(res->second)) {
                if (auto m = helm_detail::string_at(*body, "Message")) {
                    why += ": " + *m;
                }
            }
            return tpm2::failed(std::move(why));
        }
        return res->second;
    }

    link_transport _transport;
};

/// The origin prefix of everything metal asks of host `id`'s helm.
[[nodiscard]] inline auto helm_origin_prefix(std::uint64_t host_id) -> std::string {
    return "metal:host:" + std::to_string(host_id) + ":";
}

/// The `helm` driver of one host's current step.
class helm_power_driver final : public host_power {
public:
    helm_power_driver(helm_relay& relay, std::uint64_t host_id, std::uint64_t step_seq)
        : _relay(relay), _host(host_id), _step(step_seq) {}

    /// Follows the host to its next step (the driver is kept per host).
    auto set_step(std::uint64_t seq) -> void { _step = seq; }
    /// The host's power-on tier, which its helm policy names (task 2c).
    auto set_tier(std::uint8_t tier) -> void { _tier = tier; }

    [[nodiscard]] auto apply_power_policy(const power_on_policy& policy)
        -> tpm2::decoded<power_policy_state> override {
        auto want = helm_timing(policy, _tier);
        if (!want) {
            return tpm2::failed(want.error());
        }
        auto version = _relay.power_policy(_host, *want);
        if (!version) {
            return tpm2::failed(version.error());
        }
        return helm_held(*want);
    }

    [[nodiscard]] auto read_power_policy() -> tpm2::decoded<power_policy_state> override {
        // An origin prefix no order has: only the link and the policy matter.
        auto s = _relay.status(_host, helm_origin_prefix(_host) + "policy:");
        if (!s) {
            return tpm2::failed(s.error());
        }
        if (!s->power_policy) {
            return tpm2::failed("the EC2 module holds no power policy for host " +
                                std::to_string(_host) + "'s helm");
        }
        return helm_held(*s->power_policy);
    }

    [[nodiscard]] auto read_state() -> tpm2::decoded<power_state> override {
        auto s = _relay.status(_host, helm_origin_prefix(_host));
        if (!s) {
            return tpm2::failed(s.error());
        }
        if (s->state == "lost") {
            return tpm2::failed("the EC2 module declared server " + std::to_string(_host) +
                                " lost; reinstate it there first");
        }
        return s->connected ? power_state::on : power_state::off;
    }

    [[nodiscard]] auto power_on() -> std::optional<std::string> override { return order("on"); }
    [[nodiscard]] auto power_off() -> std::optional<std::string> override { return order("off"); }
    [[nodiscard]] auto power_cycle() -> std::optional<std::string> override {
        return order("cycle");
    }
    [[nodiscard]] auto set_next_boot(boot_source /*source*/)
        -> std::optional<std::string> override {
        return std::nullopt;  // helm boots the host from its own boot image
    }

private:
    auto order(std::string_view action) -> std::optional<std::string> {
        const auto origin =
            helm_origin_prefix(_host) + "step:" + std::to_string(_step) + ":" + std::string(action);
        auto s = _relay.status(_host, origin);
        if (!s) {
            return s.error();
        }
        if (const auto* o = s->outcome(origin)) {
            return answer(action, *o);
        }
        if (action == "on" && !s->connected && s->profile == std::optional<std::string>{"kvm"}) {
            return "host " + std::to_string(_host) +
                   "'s helm runs inside it (kvm) and is not connected: power it on with its "
                   "BMC driver";
        }
        // Not forced: helm refuses to take running VMs down (Requirement
        // 3.2), and metal reaches power only once a host is drained.
        auto r = _relay.power(_host, action, false, origin);
        if (!r) {
            return r.error();
        }
        if (!r->is_signed) {
            return "the EC2 module recorded the " + std::string(action) +
                   " order but could not sign it (no signing key?)";
        }
        return std::nullopt;
    }

    [[nodiscard]] auto answer(std::string_view action, const helm_outcome& o) const
        -> std::optional<std::string> {
        if (o.status == helm_status_ok) {
            return std::nullopt;
        }
        std::string why = "helm refused " + std::string(action) + " on host " +
                          std::to_string(_host) + ": " + helm_status_reason(o.status);
        if (o.status == helm_status_use_redfish) {
            why += " (a BlueField card powers its host on through the redfish driver)";
        } else if (o.status == helm_status_conflict) {
            why += " (VMs still run on the host)";
        }
        return why;
    }

    helm_relay& _relay;
    std::uint64_t _host;
    std::uint64_t _step;
    std::uint8_t _tier = max_power_on_tier;
};

/// The `helm` drivers of a boot node, one per host, kept across steps.
class helm_drivers {
public:
    explicit helm_drivers(link_transport transport) : _relay(std::move(transport)) {}

    [[nodiscard]] auto lookup(const host_record& h) -> host_power* {
        if (h.power.driver != power_driver::helm) {
            return nullptr;
        }
        auto& d = _drivers[h.host_id];
        if (!d) {
            d = std::make_unique<helm_power_driver>(_relay, h.host_id, h.step.seq);
        }
        d->set_step(h.step.seq);
        d->set_tier(h.power_on.tier);
        return d.get();
    }

    [[nodiscard]] auto relay() -> helm_relay& { return _relay; }

private:
    helm_relay _relay;
    std::map<std::uint64_t, std::unique_ptr<helm_power_driver>> _drivers;
};

#if KYTHIRA_ANTIKYTHERA_CARDLESS_HOSTS
/// Sanitizes released drives through the host's helm (task 19's
/// `drive_sanitizer`, hull-host-agent Requirement 11.6). Service VMs run
/// only on cardless hosts, so it is built only with them
/// (`build_options.hpp`).
class helm_drive_sanitizer final : public drive_sanitizer {
public:
    explicit helm_drive_sanitizer(helm_relay& relay) : _relay(relay) {}

    [[nodiscard]] auto sanitize(const host_record& host, const std::vector<std::string>& drives)
        -> link_answer override {
        // The service VMs of the running layout that hold a released drive.
        std::vector<const service_vm*> vms;
        for (const auto& vm : host.layout.vms) {
            if (std::ranges::any_of(vm.drives, [&](const std::string& d) {
                    return std::ranges::find(drives, d) != drives.end();
                })) {
                vms.push_back(&vm);
            }
        }
        for (const auto& d : drives) {
            if (std::ranges::none_of(vms, [&](const service_vm* vm) {
                    return std::ranges::find(vm->drives, d) != vm->drives.end();
                })) {
                return refused("drive " + d + " is in no service VM of host " +
                               std::to_string(host.host_id) + "'s layout");
            }
        }
        const auto prefix = helm_origin_prefix(host.host_id) +
                            "step:" + std::to_string(host.step.seq) + ":sanitize:";
        auto s = _relay.status(host.host_id, prefix);
        if (!s) {
            return pending(s.error());
        }
        bool waiting = false;
        std::vector<std::string> failed_drives;
        for (const auto* vm : vms) {
            const auto origin = prefix + std::string(to_string(vm->service));
            const auto* o = s->outcome(origin);
            if (o == nullptr) {
                waiting = true;
                if (std::ranges::find(s->pending, origin) != s->pending.end()) {
                    continue;
                }
                auto r = _relay.service_vm(host.host_id, vm->service, "sanitize", origin);
                if (!r) {
                    return pending(r.error());
                }
                continue;
            }
            if (o->status != helm_status_ok) {
                return refused("hull refused to sanitize the " +
                               std::string(to_string(vm->service)) +
                               " service VM: " + helm_status_reason(o->status));
            }
            for (const auto& d : vm->drives) {
                if (std::ranges::find(drives, d) == drives.end()) {
                    continue;
                }
                const auto it = std::ranges::find_if(s->sanitized, [&](const auto& r) {
                    return r.service == vm->service && r.serial == d;
                });
                if (it == s->sanitized.end()) {
                    waiting = true;
                } else if (it->result != "ok") {
                    failed_drives.push_back(d + " (" + it->result + ")");
                }
            }
        }
        if (!failed_drives.empty()) {
            std::string why = "drives did not sanitize:";
            for (const auto& f : failed_drives) {
                why += " " + f;
            }
            return refused(std::move(why));
        }
        if (waiting) {
            return pending("waiting for hull to sanitize " + std::to_string(drives.size()) +
                           " drives");
        }
        return {.status = link_status::done, .detail = {}, .degraded = {}};
    }

private:
    static auto pending(std::string why) -> link_answer {
        return {.status = link_status::pending, .detail = std::move(why), .degraded = {}};
    }
    static auto refused(std::string why) -> link_answer {
        return {.status = link_status::refused, .detail = std::move(why), .degraded = {}};
    }

    helm_relay& _relay;
};
#endif  // KYTHIRA_ANTIKYTHERA_CARDLESS_HOSTS

/// What a relay status says helm reported, as the registry keeps it, or
/// nothing when helm reported no identity yet.
[[nodiscard]] inline auto helm_report_of(const helm_status& s) -> std::optional<helm_report> {
    if (!s.profile) {
        return std::nullopt;
    }
    helm_report r{.profile = *s.profile,
                  .custody = s.custody,
                  .service_vms = s.service_vms,
                  .split = s.split,
                  .vms = s.vms,
                  .changed_ms = 0};
    std::ranges::sort(r.vms, {}, &helm_service_vm::service);
    return r;
}

/// Brings what each antikythera host's helm reports into its record (task
/// 16c-2), on the registry leader: each host is asked at most once per
/// `interval_ms`, and a report is proposed only when it changed. A host the
/// EC2 module does not know, or whose helm reported no identity yet, is
/// left as it is.
class helm_report_agent {
public:
    helm_report_agent(registry_access& registry, helm_relay& relay, std::string actor,
                      std::int64_t interval_ms = 60'000)
        : _registry(registry), _relay(relay), _actor(std::move(actor)), _interval(interval_ms) {}

    /// One pass at `now_ms`; the number of reports proposed.
    auto tick(std::int64_t now_ms) -> std::size_t {
        std::vector<host_record> hosts;
        if (!_registry.read([&](const registry_state_machine<>& sm) {
                for (const auto& [id, h] : sm.hosts()) {
                    if (h.kind == host_kind::antikythera && h.state != host_state::retired) {
                        hosts.push_back(h);
                    }
                }
            })) {
            return 0;
        }
        std::size_t proposed = 0;
        for (const auto& h : hosts) {
            auto& last = _asked[h.host_id];
            if (last != 0 && now_ms - last < _interval) {
                continue;
            }
            last = now_ms;
            auto s = _relay.status(h.host_id, helm_origin_prefix(h.host_id));
            if (!s) {
                continue;
            }
            auto r = helm_report_of(*s);
            if (!r || (h.helm && h.helm->same_facts(*r)) || helm_report_fault(*r)) {
                continue;
            }
            const auto res = _registry.propose(
                {.now_ms = now_ms,
                 .actor = _actor,
                 .op = report_helm_command{.host_id = h.host_id, .report = std::move(*r)}});
            if (res && res->ok()) {
                ++proposed;
            }
        }
        return proposed;
    }

private:
    registry_access& _registry;
    helm_relay& _relay;
    std::string _actor;
    std::int64_t _interval;
    std::map<std::uint64_t, std::int64_t> _asked;
};

/// What metal wants an antikythera host's helm to hold (task 16c-3): the
/// `service-vm` lines of a `vm_host`'s next boot, and the hull image (and
/// model profile) of the image record the host boots, when that record
/// carries antikythera's descriptor.
struct helm_records {
    std::optional<std::string> layout;
    bytes descriptor;
    bytes profile_sha256;
    /// The storage VM image the release ships with that hull (antikythera
    /// storage-vm-nvme task 6d), sent as a `boot_image` of its own kind
    /// and with no profile; empty for none.
    bytes storage_vm_descriptor;

    friend auto operator==(const helm_records&, const helm_records&) -> bool = default;
};

/// The records `h`'s helm should hold, read from `sm`.
[[nodiscard]] inline auto helm_records_for(const registry_state_machine<>& sm, const host_record& h)
    -> helm_records {
    helm_records r;
    if (h.role == host_role::vm_host) {
        // The running layout: a staged one or a role change's is applied
        // when the host enters `booting` (task 19), after the drain and
        // the sanitize, so helm gets it only for the boot that carries it.
        r.layout = render_service_vm_lines(h.layout);
    }
    if (const auto* image = h.image_id == 0 ? nullptr : sm.image(h.image_id);
        image != nullptr && !image->descriptor.empty()) {
        r.descriptor = image->descriptor;
        r.profile_sha256 = image->profile_sha256;
        r.storage_vm_descriptor = image->storage_vm_descriptor;
    }
    return r;
}

/// Sends each antikythera host's helm the records it boots from (task
/// 16c-3; antikythera hull-host-agent Requirement 12.5 and
/// host-model-profiles Requirement 5), on the registry leader, through the
/// EC2 module's relay: the `service_vm_layout` record of a `vm_host`
/// (cardless or card, helm writes its lines into the next boot's frame)
/// and the `boot_image` assignment of the hull image the host's image
/// record describes, version 2 when that record names a model profile,
/// and of the storage VM image the record names beside it, if any
/// (antikythera storage-vm-nvme task 6d: helm writes it into the boot
/// slot with the hull).
///
/// The relay stores a new generation or assignment only when what it is
/// given changed, so a call costs one round trip. A host is sent its
/// records whenever they differ from what the relay last confirmed, and
/// again every `refresh_ms` (the EC2 module may have lost its copy), and a
/// failed call is tried again after `retry_ms`. The leader runs it after
/// the workflow engine and before the boot agent in each pass, so a host
/// that entered `booting` with a new layout has it stored, and sent ahead
/// of the boot's power order on helm's link, before that order is
/// recorded. A host the EC2 module does not know yet is tried again.
class helm_records_agent {
public:
    helm_records_agent(registry_access& registry, helm_relay& relay,
                       std::int64_t refresh_ms = 600'000, std::int64_t retry_ms = 5'000)
        : _registry(registry), _relay(relay), _refresh(refresh_ms), _retry(retry_ms) {}

    /// One pass at `now_ms`; the number of hosts whose records the relay
    /// now holds as wanted after a call.
    auto tick(std::int64_t now_ms) -> std::size_t {
        std::vector<std::pair<std::uint64_t, helm_records>> wanted;
        if (!_registry.read([&](const registry_state_machine<>& sm) {
                for (const auto& [id, h] : sm.hosts()) {
                    if (h.kind == host_kind::antikythera && h.state != host_state::retired) {
                        wanted.emplace_back(id, helm_records_for(sm, h));
                    }
                }
            })) {
            return 0;
        }
        std::size_t sent = 0;
        std::map<std::uint64_t, sent_state> kept;
        for (auto& [id, want] : wanted) {
            auto st = _sent.contains(id) ? _sent.at(id) : sent_state{};
            const bool fresh = st.confirmed && st.records == want && now_ms - st.at_ms < _refresh;
            const bool waiting =
                !st.confirmed && st.at_ms != 0 && now_ms - st.at_ms < _retry && st.records == want;
            if (!fresh && !waiting) {
                st = {.records = want, .at_ms = now_ms, .confirmed = send(id, want)};
                if (st.confirmed) {
                    ++sent;
                }
            }
            kept.emplace(id, std::move(st));
        }
        _sent = std::move(kept);
        return sent;
    }

    /// Why the last call for `host_id` failed, if it did.
    [[nodiscard]] auto last_error(std::uint64_t host_id) const -> std::string {
        const auto it = _errors.find(host_id);
        return it == _errors.end() ? std::string{} : it->second;
    }

private:
    struct sent_state {
        helm_records records;
        std::int64_t at_ms = 0;
        bool confirmed = false;
    };

    auto send(std::uint64_t id, const helm_records& want) -> bool {
        _errors.erase(id);
        if (want.layout) {
            if (auto r = _relay.service_vm_layout(id, *want.layout); !r) {
                _errors[id] = r.error();
                return false;
            }
        }
        if (!want.descriptor.empty()) {
            if (auto r = _relay.boot_image(id, want.descriptor, want.profile_sha256); !r) {
                _errors[id] = r.error();
                return false;
            }
        }
        // The relay keeps one assignment per image kind, so this one
        // stands beside the hull's rather than replacing it.
        if (!want.storage_vm_descriptor.empty()) {
            if (auto r = _relay.boot_image(id, want.storage_vm_descriptor, {}); !r) {
                _errors[id] = r.error();
                return false;
            }
        }
        return true;
    }

    registry_access& _registry;
    helm_relay& _relay;
    std::int64_t _refresh;
    std::int64_t _retry;
    std::map<std::uint64_t, sent_state> _sent;
    std::map<std::uint64_t, std::string> _errors;
};

}  // namespace kythira::metal
