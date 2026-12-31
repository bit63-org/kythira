// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file ec2_helm_relay.hpp
/// @brief The helm relay: how kythira metal reaches a host's helm through
///        the EC2 module's fleet link (`.kiro/specs/metal-host-lifecycle/`
///        task 16b, design "Power drivers": the `helm` driver; antikythera
///        server-provisioning Requirement 3 and hull-host-agent
///        Requirement 11).
///
/// Metal owns a host's lifecycle; the EC2 module owns the link to its helm
/// and the only keys hull and helm accept (Requirement 6.1 of the EC2
/// spec: only the data layer signs). So metal does not sign or send
/// anything itself: it asks the server group to record an order, the
/// server group's leader signs it with the controller key, and the fleet
/// sends it in sequence order with every other command for that server.
/// What helm and hull answer comes back as `command_outcome` reports,
/// which metal reads by the origin it gave.
///
/// ### Wire format
///
/// `POST /kythira-ec2/v1/helm`, a JSON object with `Op`:
///
/// - `{"Op":"Power","Server":N,"Action":"on"|"off"|"cycle"|"hold",
///   "Force":false,"Origin":"..."}` records a `host_power` order.
/// - `{"Op":"ServiceVm","Server":N,"Service":"khold"|"s3_storage",
///   "Action":"status"|"stop"|"start"|"sanitize","Origin":"..."}` records
///   a `SERVICE_VM` mailbox command (hull runs it; a sanitize ends in one
///   `drive_sanitized` report per drive, and recording it drops that
///   service's earlier results).
///
///   Both answer `{"Seq":N,"Signed":true|false}`. `Origin` is required and
///   makes the call idempotent: an order with the origin of one already
///   recorded (pending or closed) returns that one's sequence number and
///   records nothing, so metal may retry a step after a lost answer.
///   `Signed` is false when the leader has no signing key or the signer
///   failed: the order stays recorded and is signed by the next
///   `sign_pending`, and nothing after it is sent before it.
/// - `{"Op":"PowerPolicy","Server":N,"Tier":T,"Slot":S,
///   "TierDelaySeconds":D,"SlotIntervalMs":I,"MaxJitterMs":J}` sets when
///   the server's helm releases its host after helm's own power returns
///   (link record 24 `power_policy`, antikythera cold-start Requirement 3;
///   az-cold-start task 2c). It is not an order: helm keeps only the
///   newest version, answers nothing, and applies it with no controller.
///   So it is a signed frame in the outbox under the key `power_policy`
///   (see `k_power_policy_frame`), versioned one above the stored one, and
///   the fleet sends it on every connection like the other frames. The
///   values must keep to helm's rules (`check_power_policy`: tier 0-3,
///   delay at most 1800 s, interval and jitter at most 30 s, the wait
///   before jitter at most an hour). The answer is
///   `{"Version":N,"Changed":true|false}`: the same values as the stored
///   policy store nothing and answer its version. The frame is signed
///   before it is stored, so with no signing key the answer is 503 and
///   nothing is stored. It carries no time floor and no image to keep.
/// - `{"Op":"Status","Server":N,"OriginPrefix":"..."}` answers the link
///   (`State`, `Connected`, `BootId`, `LastSeenMs`), the orders still
///   pending and the outcomes kept whose origin starts with
///   `OriginPrefix` (`Status` is antikythera's `CommandStatus`, or 65535
///   when hull ran the command but its outcome never came), helm's newest
///   hardware identity (`Identity`: profile, key custody, EK hash, board
///   serial, drives, service VM count and socket split byte), the newest
///   state of each service VM, the kept drive sanitize results, and the
///   stored power policy (`PowerPolicy`: `Version`, `Tier`, `Slot`,
///   `TierDelaySeconds`, `SlotIntervalMs`, `MaxJitterMs`, or null). That is
///   what the fleet sends, not what helm took: helm answers nothing.
///
/// Errors are `{"Error":"...","Message":"..."}`: 400 `InvalidRequest`,
/// 404 `UnknownServer`, 409 `ServerLost`, 409 `NotEnabled` (a cardless
/// host's order in a build without them, below), 503 `Unavailable` (nothing was
/// committed; retry). Only metal may call it: `ec2_node` serves it on the
/// data layer's admin listener (`EC2_ADMIN_PORT`) to the URI SANs
/// `EC2_HELM_CLIENTS` lists (cmd/ec2_node/ec2_module.hpp, task 12a-2b).
///
/// Built only under `KYTHIRA_EC2_FLEET`.
///
/// Hosts without a helm card (helm profile `kvm`, antikythera's
/// cardless-host-option spec) are served only when the build has
/// `KYTHIRA_ANTIKYTHERA_CARDLESS_HOSTS`: without it `ServiceVm` is
/// refused (service VMs run only beside helm on such a host), and so is
/// a `Power` cycle or off for a server whose helm reports profile `kvm`,
/// which helm would hand to hull. A card's power path is unchanged.

#include <kythira/ec2/ec2_fleet.hpp>
#include <kythira/ec2/ec2_server_group.hpp>
#include <kythira/ec2/ec2_signer.hpp>

#include "helm/mailbox.hpp"
#include "proto/boot_image.hpp"
#include "proto/host_image.hpp"
#include "proto/host_lifecycle.hpp"
#include "proto/link.hpp"
#include "proto/power_policy.hpp"
#include "proto/report.hpp"
#include "proto/service_vm.hpp"
#include "proto/service_vm_layout.hpp"

#include <boost/json.hpp>

#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#ifndef KYTHIRA_ANTIKYTHERA_CARDLESS_HOSTS
#error "KYTHIRA_ANTIKYTHERA_CARDLESS_HOSTS is not defined: link kythira_ec2"
#endif

namespace kythira::ec2 {

/// Whether this build serves antikythera hosts without a helm card, and
/// the reason it gives when it does not (the same words as metal's).
inline constexpr bool k_cardless_hosts_built = KYTHIRA_ANTIKYTHERA_CARDLESS_HOSTS != 0;
inline constexpr std::string_view k_cardless_hosts_off =
    "cardless antikythera hosts are not enabled in this build "
    "(CONFIG_ANTIKYTHERA_CARDLESS_HOSTS)";

inline constexpr std::string_view k_helm_relay_path = "/kythira-ec2/v1/helm";
/// Longest `Origin` accepted: a workflow step name, not data.
inline constexpr std::size_t k_max_relay_origin = 256;
/// The outbox frame key of a server's power policy (az-cold-start task 2c).
inline constexpr std::string_view k_power_policy_frame = "power_policy";

/// The power policy stored for `rec`'s helm, if any.
[[nodiscard]] inline auto stored_power_policy(const server_record& rec)
    -> std::optional<ak::proto::PowerPolicy> {
    const auto it = rec._frames.find(std::string(k_power_policy_frame));
    if (it == rec._frames.end()) {
        return std::nullopt;
    }
    auto p = ak::proto::decode_power_policy(it->second._payload);
    if (!p) {
        return std::nullopt;
    }
    return *p;
}

/// The outbox frame key of a server's service VM layout (link record 36).
inline constexpr std::string_view k_service_vm_layout_frame = "service_vm_layout";
/// The outbox frame keys of a server's boot image assignments (link record
/// 25): one per image kind (and service, for a service VM image), since
/// helm keeps the host's hull apart from a card, helm guest, storage VM or
/// service VM image.
inline constexpr std::string_view k_boot_image_frame_prefix = "boot_image/";

[[nodiscard]] inline auto boot_image_frame_key(const ak::proto::HostImage& image) -> std::string {
    auto key =
        std::string(k_boot_image_frame_prefix) + std::to_string(static_cast<unsigned>(image.kind));
    if (image.kind == ak::proto::HostImageKind::service_vm) {
        key += "/" + std::to_string(static_cast<unsigned>(image.service));
    }
    return key;
}

/// The service VM layout stored for `rec`'s helm, if any.
[[nodiscard]] inline auto stored_service_vm_layout(const server_record& rec)
    -> std::optional<ak::proto::ServiceVmLayout> {
    const auto it = rec._frames.find(std::string(k_service_vm_layout_frame));
    if (it == rec._frames.end()) {
        return std::nullopt;
    }
    auto l = ak::proto::decode_service_vm_layout(it->second._payload);
    if (!l) {
        return std::nullopt;
    }
    return *l;
}

/// The boot image assignment stored under `key` for `rec`'s helm, if any.
[[nodiscard]] inline auto stored_boot_image(const server_record& rec, const std::string& key)
    -> std::optional<ak::proto::BootImage> {
    const auto it = rec._frames.find(key);
    if (it == rec._frames.end()) {
        return std::nullopt;
    }
    auto b = ak::proto::decode_boot_image(it->second._payload);
    if (!b) {
        return std::nullopt;
    }
    return *b;
}

/// What the relay runs on: the server group's leader.
struct helm_relay_context {
    server_group_propose _propose;
    server_group_read _read;
    /// The key that signs now (the catalog's key table), if any.
    std::function<std::optional<signing_key>()> _signing_key;
    signer* _signer = nullptr;
};

struct helm_relay_response {
    int _status = 200;
    std::string _body{};
};

namespace helm_relay_detail {

[[nodiscard]] inline auto error(int status, std::string_view code, std::string_view message)
    -> helm_relay_response {
    boost::json::object o;
    o["Error"] = code;
    o["Message"] = message;
    return {._status = status, ._body = boost::json::serialize(o)};
}

[[nodiscard]] inline auto hex(std::span<const std::byte> b) -> std::string {
    static constexpr std::string_view digits = "0123456789abcdef";
    std::string out;
    out.reserve(b.size() * 2);
    for (const auto x : b) {
        const auto v = std::to_integer<unsigned>(x);
        out.push_back(digits[v >> 4U]);
        out.push_back(digits[v & 0xFU]);
    }
    return out;
}

/// Text helm or hull reported, as printable ASCII: a byte outside it
/// becomes '?', so the answer is always valid JSON. Trailing spaces go
/// (an NVMe serial is padded with them).
[[nodiscard]] inline auto text(std::string_view s) -> std::string {
    std::string out;
    for (const char c : s) {
        if (c == '\0') {
            break;
        }
        const auto u = static_cast<unsigned char>(c);
        out.push_back(u >= 0x20 && u < 0x7F ? c : '?');
    }
    while (!out.empty() && out.back() == ' ') {
        out.pop_back();
    }
    return out;
}

template<std::size_t N> [[nodiscard]] auto text(const std::array<char, N>& a) -> std::string {
    return text(std::string_view{a.data(), a.size()});
}

/// A member that must be a string, or nullopt.
[[nodiscard]] inline auto string_at(const boost::json::object& o, std::string_view key)
    -> std::optional<std::string> {
    const auto* v = o.if_contains(key);
    if (v == nullptr || !v->is_string()) {
        return std::nullopt;
    }
    return std::string(v->get_string());
}

/// `Server`: a positive integer that fits in 64 bits.
[[nodiscard]] inline auto server_at(const boost::json::object& o) -> std::optional<std::uint64_t> {
    const auto* v = o.if_contains("Server");
    if (v == nullptr) {
        return std::nullopt;
    }
    if (v->is_uint64() && v->get_uint64() > 0) {
        return v->get_uint64();
    }
    if (v->is_int64() && v->get_int64() > 0) {
        return static_cast<std::uint64_t>(v->get_int64());
    }
    return std::nullopt;
}

[[nodiscard]] inline auto power_action(std::string_view s)
    -> std::optional<ak::proto::HostPowerAction> {
    using a = ak::proto::HostPowerAction;
    if (s == "on") {
        return a::on;
    }
    if (s == "off") {
        return a::off;
    }
    if (s == "cycle") {
        return a::cycle;
    }
    if (s == "hold") {
        return a::hold;
    }
    return std::nullopt;
}

[[nodiscard]] inline auto service_vm_op(std::string_view s)
    -> std::optional<ak::helm::mailbox::ServiceVmOp> {
    using op = ak::helm::mailbox::ServiceVmOp;
    if (s == "status") {
        return op::status;
    }
    if (s == "stop") {
        return op::stop;
    }
    if (s == "start") {
        return op::start;
    }
    if (s == "sanitize") {
        return op::sanitize;
    }
    return std::nullopt;
}

[[nodiscard]] inline auto state_name(server_status s) -> std::string_view {
    switch (s) {
        case server_status::registered:
            return "registered";
        case server_status::up:
            return "up";
        case server_status::lost:
            return "lost";
    }
    return "registered";
}

[[nodiscard]] inline auto profile_name(ak::proto::Profile p) -> std::string_view {
    using P = ak::proto::Profile;
    switch (p) {
        case P::harbor:
            return "harbor";
        case P::backplane:
            return "backplane";
        case P::bluefield2:
            return "bluefield2";
        case P::bluefield3:
            return "bluefield3";
        case P::kvm:
            return "kvm";
    }
    return "unknown";
}

[[nodiscard]] inline auto vm_state_name(ak::proto::ServiceVmState s) -> std::string_view {
    using S = ak::proto::ServiceVmState;
    switch (s) {
        case S::running:
            return "running";
        case S::restarting:
            return "restarting";
        case S::stopped:
            return "stopped";
        case S::sanitizing:
            return "sanitizing";
    }
    return "unknown";
}

[[nodiscard]] inline auto sanitize_name(ak::proto::ServiceVmSanitize s) -> std::string_view {
    using S = ak::proto::ServiceVmSanitize;
    switch (s) {
        case S::ok:
            return "ok";
        case S::failed:
            return "failed";
        case S::unsupported:
            return "unsupported";
        case S::unreachable:
            return "unreachable";
    }
    return "unknown";
}

[[nodiscard]] inline auto identity_json(const ak::proto::HardwareIdentity& id)
    -> boost::json::object {
    boost::json::object o;
    o["Profile"] = profile_name(id.profile);
    if (id.key_custody) {
        o["KeyCustody"] = *id.key_custody == ak::proto::KeyCustody::tpm ? "tpm" : "software";
    } else {
        o["KeyCustody"] = nullptr;
    }
    o["EkHash"] = hex(id.ek_hash);
    o["BoardSerial"] = text(id.board_serial);
    o["CpuCount"] = id.cpu_count;
    o["MemoryBytes"] = id.memory_bytes;
    o["ServiceVms"] = id.service_vms;
    o["Split"] = id.split;
    boost::json::array drives;
    for (const auto& d : id.drives) {
        boost::json::object j;
        j["Slot"] = d.slot;
        j["Serial"] = text(d.serial);
        j["SizeBytes"] = d.size_bytes;
        drives.push_back(std::move(j));
    }
    o["Drives"] = std::move(drives);
    return o;
}

/// Records one order, then signs what is pending. The answer is the
/// order's sequence number and whether it is signed.
[[nodiscard]] inline auto record_order(const helm_relay_context& ctx, std::uint64_t server,
                                       std::uint16_t type, std::vector<std::byte> body,
                                       std::string origin) -> helm_relay_response {
    const auto r =
        ctx._propose(server, encode_command(record_command_command{._server_id = server,
                                                                   ._type = type,
                                                                   ._body = std::move(body),
                                                                   ._origin = std::move(origin)}));
    if (!r) {
        return error(503, "Unavailable", "the order was not committed; retry");
    }
    const auto res = decode_server_result(*r);
    switch (res._status) {
        case server_group_status::ok:
            break;
        case server_group_status::unknown_server:
            return error(404, "UnknownServer", "no server with that id is registered");
        case server_group_status::lost:
            return error(409, "ServerLost", "the server was declared lost; reinstate it first");
        default:
            return error(400, "InvalidRequest", "the server group refused the order");
    }
    bool is_signed = false;
    if (auto rec = ctx._read(server)) {
        if (ctx._signer != nullptr && ctx._signing_key) {
            if (const auto key = ctx._signing_key()) {
                (void)sign_pending(*ctx._signer, *key, *rec, ctx._propose);
                rec = ctx._read(server);
            }
        }
        if (rec) {
            if (const auto it = rec->_commands.find(res._seq); it != rec->_commands.end()) {
                is_signed = !it->second._envelope.empty();
            } else {
                // Closed already (a retried order whose outcome came).
                is_signed = true;
            }
        }
    }
    boost::json::object o;
    o["Seq"] = res._seq;
    o["Signed"] = is_signed;
    return {._body = boost::json::serialize(o)};
}

[[nodiscard]] inline auto origin_at(const boost::json::object& o) -> std::optional<std::string> {
    auto origin = string_at(o, "Origin");
    if (!origin || origin->empty() || origin->size() > k_max_relay_origin) {
        return std::nullopt;
    }
    return origin;
}

[[nodiscard]] inline auto power(const helm_relay_context& ctx, const boost::json::object& o)
    -> helm_relay_response {
    const auto server = server_at(o);
    const auto action = string_at(o, "Action");
    const auto origin = origin_at(o);
    const auto* force = o.if_contains("Force");
    if (!server || !action || !origin || (force != nullptr && !force->is_bool())) {
        return error(400, "InvalidRequest", "Power needs Server, Action, Origin and a bool Force");
    }
    const auto a = power_action(*action);
    if (!a) {
        return error(400, "InvalidRequest", "Action is one of on, off, cycle, hold");
    }
    if constexpr (!k_cardless_hosts_built) {
        // On a kvm host helm hands cycle and off to hull (task 16b).
        if (*a == ak::proto::HostPowerAction::cycle || *a == ak::proto::HostPowerAction::off) {
            if (const auto rec = ctx._read(*server)) {
                if (const auto id = hardware_identity_of(*rec);
                    id && id->profile == ak::proto::Profile::kvm) {
                    return error(409, "NotEnabled",
                                 "the server's helm runs on the host (profile kvm): " +
                                     std::string(k_cardless_hosts_off));
                }
            }
        }
    }
    return record_order(ctx, *server, k_host_power_command,
                        host_power_body(*a, force != nullptr && force->get_bool()), *origin);
}

#if KYTHIRA_ANTIKYTHERA_CARDLESS_HOSTS
[[nodiscard]] inline auto service_vm(const helm_relay_context& ctx, const boost::json::object& o)
    -> helm_relay_response {
    namespace mb = ak::helm::mailbox;
    const auto server = server_at(o);
    const auto service = string_at(o, "Service");
    const auto action = string_at(o, "Action");
    const auto origin = origin_at(o);
    if (!server || !service || !action || !origin) {
        return error(400, "InvalidRequest", "ServiceVm needs Server, Service, Action and Origin");
    }
    const auto kind = ak::proto::parse_service_kind(*service);
    const auto op = service_vm_op(*action);
    if (!kind || !op) {
        return error(400, "InvalidRequest",
                     "Service is khold or s3_storage; Action is status, stop, start or sanitize");
    }
    std::vector<std::byte> body(mb::service_vm_body_len);
    body[0] = static_cast<std::byte>(*op);
    body[1] = static_cast<std::byte>(*kind);
    return record_order(ctx, *server, static_cast<std::uint16_t>(mb::Type::service_vm),
                        std::move(body), *origin);
}
#endif

/// A member that must be an unsigned integer of at most `max`.
[[nodiscard]] inline auto uint_at(const boost::json::object& o, std::string_view key,
                                  std::uint64_t max) -> std::optional<std::uint64_t> {
    const auto* v = o.if_contains(key);
    if (v == nullptr) {
        return std::nullopt;
    }
    std::uint64_t n = 0;
    if (v->is_uint64()) {
        n = v->get_uint64();
    } else if (v->is_int64() && v->get_int64() >= 0) {
        n = static_cast<std::uint64_t>(v->get_int64());
    } else {
        return std::nullopt;
    }
    if (n > max) {
        return std::nullopt;
    }
    return n;
}

/// The same release timing: what makes a new version.
[[nodiscard]] inline auto same_timing(const ak::proto::PowerPolicy& a,
                                      const ak::proto::PowerPolicy& b) -> bool {
    return a.tier == b.tier && a.slot == b.slot && a.tier_delay_s == b.tier_delay_s &&
           a.slot_interval_ms == b.slot_interval_ms && a.max_jitter_ms == b.max_jitter_ms;
}

[[nodiscard]] inline auto power_policy_json(const ak::proto::PowerPolicy& p)
    -> boost::json::object {
    boost::json::object o;
    o["Version"] = p.policy_version;
    o["Tier"] = p.tier;
    o["Slot"] = p.slot;
    o["TierDelaySeconds"] = p.tier_delay_s;
    o["SlotIntervalMs"] = p.slot_interval_ms;
    o["MaxJitterMs"] = p.max_jitter_ms;
    return o;
}

[[nodiscard]] inline auto power_policy_answer(std::uint64_t version, bool changed)
    -> helm_relay_response {
    boost::json::object o;
    o["Version"] = version;
    o["Changed"] = changed;
    return {._body = boost::json::serialize(o)};
}

[[nodiscard]] inline auto power_policy(const helm_relay_context& ctx, const boost::json::object& o)
    -> helm_relay_response {
    namespace p = ak::proto;
    const auto server = server_at(o);
    const auto tier = uint_at(o, "Tier", 0xFF);
    const auto slot = uint_at(o, "Slot", 0xFFFF);
    const auto delay = uint_at(o, "TierDelaySeconds", 0xFFFF);
    const auto interval = uint_at(o, "SlotIntervalMs", 0xFFFF);
    const auto jitter = uint_at(o, "MaxJitterMs", 0xFFFF);
    if (!server || !tier || !slot || !delay || !interval || !jitter) {
        return error(400, "InvalidRequest",
                     "PowerPolicy needs Server, Tier, Slot, TierDelaySeconds, SlotIntervalMs and "
                     "MaxJitterMs");
    }
    p::PowerPolicy want{.server_id = *server,
                        .tier = static_cast<std::uint8_t>(*tier),
                        .slot = static_cast<std::uint16_t>(*slot),
                        .tier_delay_s = static_cast<std::uint16_t>(*delay),
                        .slot_interval_ms = static_cast<std::uint16_t>(*interval),
                        .max_jitter_ms = static_cast<std::uint16_t>(*jitter)};
    // helm's rules, checked with a stand-in key and version so the caller
    // learns of a bad value before the signing key matters.
    {
        auto probe = want;
        probe.key_id = 1;
        probe.policy_version = 1;
        if (auto f = p::encode_power_policy(probe); !f) {
            return error(400, "InvalidRequest",
                         std::string("the policy breaks helm's rules: ") + p::to_string(f.error()));
        }
    }
    const auto rec = ctx._read(*server);
    if (!rec) {
        return error(404, "UnknownServer", "no server with that id is registered");
    }
    if (rec->_status == server_status::lost) {
        return error(409, "ServerLost", "the server was declared lost; reinstate it first");
    }
    const auto stored = stored_power_policy(*rec);
    if (stored && same_timing(*stored, want)) {
        return power_policy_answer(stored->policy_version, false);
    }
    const auto key = ctx._signer != nullptr && ctx._signing_key ? ctx._signing_key()
                                                                : std::optional<signing_key>{};
    if (!key) {
        return error(503, "Unavailable", "no signing key: the policy was not stored");
    }
    want.key_id = key->_key_id;
    want.policy_version = stored ? stored->policy_version + 1 : 1;
    auto frame = p::encode_power_policy(want);
    if (!frame) {
        return error(400, "InvalidRequest",
                     std::string("the policy breaks helm's rules: ") + p::to_string(frame.error()));
    }
    auto signed_frame = sign_frame(*ctx._signer, *key, std::move(*frame));
    if (!signed_frame) {
        return error(503, "Unavailable", "the signer failed: the policy was not stored");
    }
    const auto r =
        ctx._propose(*server, encode_command(store_frame_command{
                                  ._server_id = *server,
                                  ._key = std::string(k_power_policy_frame),
                                  ._type = static_cast<std::uint16_t>(p::RecordType::power_policy),
                                  ._version = want.policy_version,
                                  ._key_id = key->_key_id,
                                  ._payload = std::move(*signed_frame)}));
    if (!r) {
        return error(503, "Unavailable", "the policy was not committed; retry");
    }
    switch (decode_server_result(*r)._status) {
        case server_group_status::ok:
            return power_policy_answer(want.policy_version, true);
        case server_group_status::unknown_server:
            return error(404, "UnknownServer", "no server with that id is registered");
        case server_group_status::stale:
            // Another call stored a version first.
            return error(503, "Unavailable", "the policy changed meanwhile; retry");
        default:
            return error(400, "InvalidRequest", "the server group refused the policy");
    }
}

/// `s` as bytes: lowercase or uppercase hex, two digits a byte.
[[nodiscard]] inline auto unhex(std::string_view s) -> std::optional<std::vector<std::byte>> {
    if (s.size() % 2 != 0) {
        return std::nullopt;
    }
    const auto digit = [](char c) -> int {
        if (c >= '0' && c <= '9') {
            return c - '0';
        }
        if (c >= 'a' && c <= 'f') {
            return c - 'a' + 10;
        }
        if (c >= 'A' && c <= 'F') {
            return c - 'A' + 10;
        }
        return -1;
    };
    std::vector<std::byte> out;
    out.reserve(s.size() / 2);
    for (std::size_t i = 0; i < s.size(); i += 2) {
        const auto hi = digit(s[i]);
        const auto lo = digit(s[i + 1]);
        if (hi < 0 || lo < 0) {
            return std::nullopt;
        }
        out.push_back(
            static_cast<std::byte>((static_cast<unsigned>(hi) << 4U) | static_cast<unsigned>(lo)));
    }
    return out;
}

/// The answer to `ServiceVmLayout` and `BootImage`: the version the
/// relay holds and whether this call stored it.
[[nodiscard]] inline auto versioned_answer(std::string_view name, std::uint64_t version,
                                           bool changed) -> helm_relay_response {
    boost::json::object o;
    o[name] = version;
    o["Changed"] = changed;
    return {._body = boost::json::serialize(o)};
}

/// Signs `frame` (whose key id is already the signing key's) and commits
/// it to `server`'s outbox under `key` at `version`: an answer on
/// failure, nothing on success.
[[nodiscard]] inline auto store_signed_frame(const helm_relay_context& ctx, std::uint64_t server,
                                             const signing_key& key, std::string_view frame_key,
                                             ak::proto::RecordType type, std::uint64_t version,
                                             std::vector<std::byte> frame, std::string_view what)
    -> std::optional<helm_relay_response> {
    auto signed_frame = sign_frame(*ctx._signer, key, std::move(frame));
    if (!signed_frame) {
        return error(503, "Unavailable",
                     "the signer failed: the " + std::string(what) + " was not stored");
    }
    const auto r = ctx._propose(
        server, encode_command(store_frame_command{._server_id = server,
                                                   ._key = std::string(frame_key),
                                                   ._type = static_cast<std::uint16_t>(type),
                                                   ._version = version,
                                                   ._key_id = key._key_id,
                                                   ._payload = std::move(*signed_frame)}));
    if (!r) {
        return error(503, "Unavailable", "the " + std::string(what) + " was not committed; retry");
    }
    switch (decode_server_result(*r)._status) {
        case server_group_status::ok:
            return std::nullopt;
        case server_group_status::unknown_server:
            return error(404, "UnknownServer", "no server with that id is registered");
        case server_group_status::stale:
            return error(503, "Unavailable",
                         "the " + std::string(what) + " changed meanwhile; retry");
        default:
            return error(400, "InvalidRequest",
                         "the server group refused the " + std::string(what));
    }
}

/// The server's record for a stored-frame op, or the answer refusing it.
[[nodiscard]] inline auto frame_target(const helm_relay_context& ctx, std::uint64_t server)
    -> std::expected<server_record, helm_relay_response> {
    auto rec = ctx._read(server);
    if (!rec) {
        return std::unexpected(error(404, "UnknownServer", "no server with that id is registered"));
    }
    if (rec->_status == server_status::lost) {
        return std::unexpected(
            error(409, "ServerLost", "the server was declared lost; reinstate it first"));
    }
    return std::move(*rec);
}

[[nodiscard]] inline auto service_vm_layout(const helm_relay_context& ctx,
                                            const boost::json::object& o) -> helm_relay_response {
    namespace p = ak::proto;
    const auto server = server_at(o);
    auto layout = string_at(o, "Layout");
    if (!server || !layout) {
        return error(400, "InvalidRequest", "ServiceVmLayout needs Server and a string Layout");
    }
    p::ServiceVmLayout want{
        .key_id = 1, .server_id = *server, .generation = 1, .layout = std::move(*layout)};
    // helm's rules, checked with a stand-in key and generation first.
    if (auto f = p::encode_service_vm_layout(want); !f) {
        return error(400, "InvalidRequest",
                     std::string("the layout breaks helm's rules: ") + p::to_string(f.error()));
    }
    auto rec = frame_target(ctx, *server);
    if (!rec) {
        return std::move(rec.error());
    }
    const auto stored = stored_service_vm_layout(*rec);
    if (stored && stored->layout == want.layout) {
        return versioned_answer("Generation", stored->generation, false);
    }
    const auto key = ctx._signer != nullptr && ctx._signing_key ? ctx._signing_key()
                                                                : std::optional<signing_key>{};
    if (!key) {
        return error(503, "Unavailable", "no signing key: the layout was not stored");
    }
    want.key_id = key->_key_id;
    want.generation = stored ? stored->generation + 1 : 1;
    auto frame = p::encode_service_vm_layout(want);
    if (!frame) {
        return error(400, "InvalidRequest",
                     std::string("the layout breaks helm's rules: ") + p::to_string(frame.error()));
    }
    if (auto e = store_signed_frame(ctx, *server, *key, k_service_vm_layout_frame,
                                    p::RecordType::service_vm_layout, want.generation,
                                    std::move(*frame), "layout")) {
        return std::move(*e);
    }
    return versioned_answer("Generation", want.generation, true);
}

[[nodiscard]] inline auto boot_image(const helm_relay_context& ctx, const boost::json::object& o)
    -> helm_relay_response {
    namespace p = ak::proto;
    const auto server = server_at(o);
    const auto descriptor_hex = string_at(o, "Descriptor");
    const auto* profile_v = o.if_contains("ProfileSha256");
    if (!server || !descriptor_hex ||
        (profile_v != nullptr && !profile_v->is_string() && !profile_v->is_null())) {
        return error(400, "InvalidRequest",
                     "BootImage needs Server, a hex Descriptor and a hex or null ProfileSha256");
    }
    const auto descriptor = unhex(*descriptor_hex);
    if (!descriptor) {
        return error(400, "InvalidRequest", "Descriptor is not hex");
    }
    auto image = p::decode_host_image(*descriptor);
    if (!image) {
        return error(400, "InvalidRequest",
                     std::string("Descriptor is not a HostImage: ") + p::to_string(image.error()));
    }
    p::BootImage want{.key_id = 1, .server_id = *server, .assignment_version = 1, .image = *image};
    if (profile_v != nullptr && profile_v->is_string()) {
        const auto profile = unhex(profile_v->get_string());
        if (!profile || profile->size() != p::ImageDigest{}.size()) {
            return error(400, "InvalidRequest", "ProfileSha256 is 32 bytes of hex");
        }
        p::ImageDigest d{};
        std::ranges::copy(*profile, d.begin());
        want.profile_sha256 = d;
    }
    if (auto f = p::encode_boot_image(want); !f) {
        return error(400, "InvalidRequest",
                     std::string("the assignment breaks helm's rules: ") + p::to_string(f.error()));
    }
    auto rec = frame_target(ctx, *server);
    if (!rec) {
        return std::move(rec.error());
    }
    const auto frame_key = boot_image_frame_key(*image);
    const auto stored = stored_boot_image(*rec, frame_key);
    if (stored && stored->image == want.image && stored->profile_sha256 == want.profile_sha256) {
        return versioned_answer("Version", stored->assignment_version, false);
    }
    const auto key = ctx._signer != nullptr && ctx._signing_key ? ctx._signing_key()
                                                                : std::optional<signing_key>{};
    if (!key) {
        return error(503, "Unavailable", "no signing key: the assignment was not stored");
    }
    want.key_id = key->_key_id;
    want.assignment_version = stored ? stored->assignment_version + 1 : 1;
    auto frame = p::encode_boot_image(want);
    if (!frame) {
        return error(
            400, "InvalidRequest",
            std::string("the assignment breaks helm's rules: ") + p::to_string(frame.error()));
    }
    if (auto e = store_signed_frame(ctx, *server, *key, frame_key, p::RecordType::boot_image,
                                    want.assignment_version, std::move(*frame), "assignment")) {
        return std::move(*e);
    }
    return versioned_answer("Version", want.assignment_version, true);
}

[[nodiscard]] inline auto boot_image_json(const ak::proto::BootImage& b) -> boost::json::object {
    boost::json::object o;
    o["Version"] = b.assignment_version;
    o["Kind"] = static_cast<std::uint8_t>(b.image.kind);
    o["ImageVersion"] = b.image.image_version;
    o["Digest"] = hex(b.image.digest);
    if (b.profile_sha256) {
        o["ProfileSha256"] = hex(*b.profile_sha256);
    } else {
        o["ProfileSha256"] = nullptr;
    }
    return o;
}

[[nodiscard]] inline auto status(const helm_relay_context& ctx, const boost::json::object& o)
    -> helm_relay_response {
    const auto server = server_at(o);
    const auto* prefix_v = o.if_contains("OriginPrefix");
    if (!server || (prefix_v != nullptr && !prefix_v->is_string())) {
        return error(400, "InvalidRequest", "Status needs Server and a string OriginPrefix");
    }
    const std::string prefix = prefix_v == nullptr ? "" : std::string(prefix_v->get_string());
    const auto rec = ctx._read(*server);
    if (!rec) {
        return error(404, "UnknownServer", "no server with that id is registered");
    }
    boost::json::object out;
    out["Server"] = rec->_server_id;
    out["State"] = state_name(rec->_status);
    out["Connected"] = rec->_connected;
    out["BootId"] = rec->_boot_id;
    out["LastSeenMs"] = rec->_last_seen_ms;
    boost::json::array pending;
    for (const auto& [seq, c] : rec->_commands) {
        if (!c._origin.starts_with(prefix)) {
            continue;
        }
        boost::json::object j;
        j["Seq"] = seq;
        j["Origin"] = c._origin;
        j["Command"] = c._type;
        j["Signed"] = !c._envelope.empty();
        pending.push_back(std::move(j));
    }
    out["Pending"] = std::move(pending);
    boost::json::array outcomes;
    for (const auto& r : rec->_outcomes) {
        if (!r._origin.starts_with(prefix)) {
            continue;
        }
        boost::json::object j;
        j["Seq"] = r._seq;
        j["Origin"] = r._origin;
        j["Command"] = r._type;
        j["Status"] = r._status;
        j["Payload"] = hex(r._payload);
        outcomes.push_back(std::move(j));
    }
    out["Outcomes"] = std::move(outcomes);
    if (const auto id = hardware_identity_of(*rec)) {
        out["Identity"] = identity_json(*id);
    } else {
        out["Identity"] = nullptr;
    }
    boost::json::array vms;
    for (const auto& vm : service_vm_states_of(*rec)) {
        boost::json::object j;
        j["Service"] = ak::proto::to_string(vm.service);
        j["State"] = vm_state_name(vm.state);
        j["Restarts"] = vm.restarts;
        j["Drives"] = vm.drives;
        j["Split"] = vm.split;
        j["Cpus"] = vm.cpus;
        j["MemoryMib"] = vm.memory_mib;
        j["Network"] = text(vm.network);
        vms.push_back(std::move(j));
    }
    out["ServiceVms"] = std::move(vms);
    boost::json::array sanitized;
    for (const auto& d : sanitized_drives_of(*rec)) {
        boost::json::object j;
        j["Service"] = ak::proto::to_string(d.service);
        j["Result"] = sanitize_name(d.result);
        j["Action"] = d.action;
        j["Serial"] = text(d.serial);
        sanitized.push_back(std::move(j));
    }
    out["Sanitized"] = std::move(sanitized);
    if (const auto policy = stored_power_policy(*rec)) {
        out["PowerPolicy"] = power_policy_json(*policy);
    } else {
        out["PowerPolicy"] = nullptr;
    }
    if (const auto layout = stored_service_vm_layout(*rec)) {
        boost::json::object j;
        j["Generation"] = layout->generation;
        j["Layout"] = layout->layout;
        out["ServiceVmLayout"] = std::move(j);
    } else {
        out["ServiceVmLayout"] = nullptr;
    }
    boost::json::array images;
    for (const auto& [key, f] : rec->_frames) {
        if (!key.starts_with(k_boot_image_frame_prefix)) {
            continue;
        }
        if (auto b = ak::proto::decode_boot_image(f._payload)) {
            images.push_back(boot_image_json(*b));
        }
    }
    out["BootImages"] = std::move(images);
    return {._body = boost::json::serialize(out)};
}

}  // namespace helm_relay_detail

/// Serves one relay request (the body of `POST /kythira-ec2/v1/helm`).
[[nodiscard]] inline auto accept_helm_relay(std::string_view body, const helm_relay_context& ctx)
    -> helm_relay_response {
    namespace d = helm_relay_detail;
    boost::system::error_code ec;
    const auto v = boost::json::parse(body, ec);
    if (ec || !v.is_object()) {
        return d::error(400, "InvalidRequest", "the body is not a JSON object");
    }
    const auto& o = v.get_object();
    const auto op = d::string_at(o, "Op");
    if (!op) {
        return d::error(400, "InvalidRequest", "Op is missing");
    }
    if (*op == "Power") {
        return d::power(ctx, o);
    }
    if (*op == "ServiceVm") {
#if KYTHIRA_ANTIKYTHERA_CARDLESS_HOSTS
        return d::service_vm(ctx, o);
#else
        return d::error(409, "NotEnabled", "ServiceVm: " + std::string(k_cardless_hosts_off));
#endif
    }
    if (*op == "PowerPolicy") {
        return d::power_policy(ctx, o);
    }
    if (*op == "ServiceVmLayout") {
        return d::service_vm_layout(ctx, o);
    }
    if (*op == "BootImage") {
        return d::boot_image(ctx, o);
    }
    if (*op == "Status") {
        return d::status(ctx, o);
    }
    return d::error(400, "InvalidRequest",
                    "Op is one of Power, ServiceVm, PowerPolicy, ServiceVmLayout, BootImage, "
                    "Status");
}

}  // namespace kythira::ec2
