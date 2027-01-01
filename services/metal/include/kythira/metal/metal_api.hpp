// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file metal_api.hpp
/// @brief The admin API: every call of Requirement 2.2 against the host
///        registry, authenticated with SigV4 and authorized with `metal:`
///        actions (.kiro/specs/metal-host-lifecycle/ task 3, Requirements
///        2.1-2.5).
///
/// Transport-free, like the HSM's admin API: the gateway's HTTPS listener
/// hands each request to `metal_api::handle` and writes back the status
/// and body. The registry is reached through `registry_access`, which the
/// node backs with its Raft group and the tests with a local state machine.
///
/// - **Authentication and authorization.** The request's SigV4 signature
///   names the caller (`aws_request_authorizer`: static keys, Kythira IAM
///   or both); the caller needs `metal:<Operation>` on the host's ARN, or
///   on `*` for the operations that name no host (`metal_actions.hpp`).
/// - **Client tokens** (Requirement 2.3). A mutating call may carry
///   `ClientToken` (at most 64 characters); a retry with it answers the
///   first result. The registry keeps the token (registry.hpp), scoped to
///   the caller: what it stores is the SHA-256 of the caller's ARN and the
///   token, so two callers' tokens never meet.
/// - **BMC credentials** (Requirement 2.5). `Power.Credentials` is sealed
///   with KMS (`credential_sealer`) before anything is proposed, so the
///   Raft log and the registry hold ciphertext only. No answer carries
///   them (a host shows `HasCredentials`), and nothing here logs a request
///   body. Without a sealer, a request carrying credentials is refused.
/// - **Lifecycle calls.** `CordonHost`, `UncordonHost`, `DeclareHostLost`
///   and `RetireHost` are transitions the operator makes directly.
///   `ProvisionHost`, `ReprovisionHost`, `DrainHost` and `DeprovisionHost`
///   set the host's goal, which the workflow engine (task 4) drives the
///   host towards; the call answers once the goal is committed.
///
/// Answers are AWS-JSON style: 200 with a JSON object, or
/// `{"__type": <code>, "message": ...}` with 400 (malformed, a rule
/// broken), 403 (signature or policy), 404 (no such host, image, boot node
/// or operation), 409 (wrong state, stale version, identity or name in
/// use), 429 (the unclaimed table is full), or 503 (the registry could not
/// commit: the change may still have happened; retry with the same token).

#include <kythira/metal/build_options.hpp>
#include <kythira/metal/enrollment_json.hpp>
#include <kythira/metal/metal_actions.hpp>
#include <kythira/metal/registry.hpp>

#include <raft/aws_request_authorizer.hpp>
#include <raft/module_interfaces.hpp>
#include <raft/sigv4_verifier.hpp>

#include <boost/json.hpp>

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstdint>
#include <functional>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace kythira::metal {

// ---- what the API runs on ----------------------------------------------------

/// The registry as the API reaches it.
class registry_access {
public:
    registry_access() = default;
    registry_access(const registry_access&) = delete;
    auto operator=(const registry_access&) -> registry_access& = delete;
    registry_access(registry_access&&) = delete;
    auto operator=(registry_access&&) -> registry_access& = delete;
    virtual ~registry_access() = default;

    /// Proposes `command` and waits for it to commit. Nothing when it did
    /// not commit in time (it may still commit later).
    [[nodiscard]] virtual auto propose(const registry_command& command)
        -> std::optional<registry_result> = 0;
    /// Calls `f` with a registry that has applied every committed entry
    /// this caller has seen; false when none is reachable.
    [[nodiscard]] virtual auto read(const std::function<void(const registry_state_machine<>&)>& f)
        -> bool = 0;
};

/// A registry in this process: the tests', and a single node's.
class local_registry final : public registry_access {
public:
    [[nodiscard]] auto propose(const registry_command& command)
        -> std::optional<registry_result> override {
        const std::scoped_lock lock(_mutex);
        return decode_result(_sm.apply(encode_command(command), ++_index));
    }
    [[nodiscard]] auto read(const std::function<void(const registry_state_machine<>&)>& f)
        -> bool override {
        const std::scoped_lock lock(_mutex);
        f(_sm);
        return true;
    }

private:
    std::mutex _mutex;
    registry_state_machine<> _sm;
    std::uint64_t _index = 0;
};

/// Seals BMC credentials before they are committed (Requirement 2.5).
class credential_sealer {
public:
    credential_sealer() = default;
    credential_sealer(const credential_sealer&) = delete;
    auto operator=(const credential_sealer&) -> credential_sealer& = delete;
    credential_sealer(credential_sealer&&) = delete;
    auto operator=(credential_sealer&&) -> credential_sealer& = delete;
    virtual ~credential_sealer() = default;

    /// The ciphertext of `plaintext`, sealed for `who`; or why not.
    [[nodiscard]] virtual auto seal(const aws_auth::principal_context& who,
                                    std::string_view plaintext) -> tpm2::decoded<bytes> = 0;
};

/// The encryption context every BMC credential is sealed under, so a key
/// policy can allow the metal module and nothing else to unseal it.
inline constexpr std::string_view bmc_encryption_context_key = "kythira:metal:purpose";
inline constexpr std::string_view bmc_encryption_context_value = "bmc-credentials";

/// `credential_sealer` over KMS `Encrypt` with one key (the co-located
/// KMS's in-process client or `kms_https_endpoint`), as the operator who
/// registered the host, through the service `metal`.
class kms_credential_sealer final : public credential_sealer {
public:
    kms_credential_sealer(service_node::kms_endpoint& kms, std::string key_id)
        : _kms(kms), _key_id(std::move(key_id)) {}

    [[nodiscard]] auto seal(const aws_auth::principal_context& who, std::string_view plaintext)
        -> tpm2::decoded<bytes> override {
        using result = tpm2::decoded<bytes>;
        const tpm2::byte_view raw(reinterpret_cast<const std::uint8_t*>(plaintext.data()),
                                  plaintext.size());
        boost::json::object body{
            {"KeyId", _key_id},
            {"Plaintext", base64_encode(raw)},
            {"EncryptionContext",
             boost::json::object{{bmc_encryption_context_key, bmc_encryption_context_value}}}};
        service_node::kms_request req{.operation = "Encrypt",
                                      .body = boost::json::serialize(body),
                                      .principal = who,
                                      .via_service = std::string(api_service),
                                      .source_ip = {}};
        const auto res = _kms.call(service_node::caller{.module = std::string(api_service),
                                                        .principal = who.arn,
                                                        .account = who.account,
                                                        .source_request_id = {}},
                                   req);
        if (res.status != 200) {
            return result::fail("KMS refused to seal the BMC credentials (HTTP " +
                                std::to_string(res.status) + ")");
        }
        boost::system::error_code ec;
        auto v = boost::json::parse(res.body, ec);
        if (ec || !v.is_object() || !v.as_object().contains("CiphertextBlob") ||
            !v.as_object().at("CiphertextBlob").is_string()) {
            return result::fail("KMS answered Encrypt without a ciphertext");
        }
        return base64_decode(v.as_object().at("CiphertextBlob").as_string());
    }

private:
    service_node::kms_endpoint& _kms;
    std::string _key_id;
};

// ---- the API -------------------------------------------------------------------

struct api_request {
    std::string method;
    std::string path;
    std::string query;
    std::vector<std::pair<std::string, std::string>> headers;
    std::string body;
};

struct api_response {
    int status = 200;
    std::string body;
};

/// One member of the registry group as DescribeRegistryMembers shows it.
struct registry_member_view {
    std::string node_id;
    bool voter = true;
    /// The leader's match index for it; nothing for the leader itself.
    std::optional<std::uint64_t> match_index;
};

/// The registry group's members (Requirement 14, task 14a): the data
/// layer moves from a seed's members onto an AZ's own, and back, one
/// member at a time. Only a data member has one; it acts only while it
/// leads (a follower's API redirects to the leader first).
class registry_membership {
public:
    struct view {
        std::vector<registry_member_view> members;
        std::string leader;
        std::uint64_t commit_index = 0;
        /// A configuration change is still committing.
        bool changing = false;
    };
    /// Why a change did not finish: the HTTP status (409 for a request
    /// the group refuses, 503 for one to retry) and a message.
    struct failure {
        unsigned status = 503;
        std::string message;
    };

    registry_membership() = default;
    registry_membership(const registry_membership&) = delete;
    registry_membership& operator=(const registry_membership&) = delete;
    registry_membership(registry_membership&&) = delete;
    registry_membership& operator=(registry_membership&&) = delete;
    virtual ~registry_membership() = default;

    /// Nothing when this member does not lead.
    [[nodiscard]] virtual auto describe() -> std::optional<view> = 0;
    /// Makes `node_id` a voter: a learner first, promoted once it has
    /// caught up. Done when it already votes.
    [[nodiscard]] virtual auto add_voter(std::string_view node_id) -> std::optional<failure> = 0;
    /// Takes `node_id` out of the group. Done when it is not a member; a
    /// leader asked to remove itself hands leadership on first, and the
    /// caller retries against the new leader.
    [[nodiscard]] virtual auto remove_voter(std::string_view node_id) -> std::optional<failure> = 0;
};

struct metal_api_config {
    std::string partition = "aws";
    std::string region = "us-east-1";
    /// The longest client token taken.
    std::size_t max_client_token = 64;
};

namespace api_detail {

namespace json = boost::json;

[[nodiscard]] inline auto hex(const bytes& b) -> std::string {
    static constexpr std::string_view digits = "0123456789abcdef";
    std::string out;
    out.reserve(b.size() * 2);
    for (const auto c : b) {
        out.push_back(digits[c >> 4U]);
        out.push_back(digits[c & 0xFU]);
    }
    return out;
}

[[nodiscard]] inline auto unhex(std::string_view s) -> std::optional<bytes> {
    if (s.size() % 2 != 0) {
        return std::nullopt;
    }
    auto nibble = [](char c) -> int {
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
    bytes out;
    out.reserve(s.size() / 2);
    for (std::size_t i = 0; i < s.size(); i += 2) {
        const int hi = nibble(s[i]);
        const int lo = nibble(s[i + 1]);
        if (hi < 0 || lo < 0) {
            return std::nullopt;
        }
        out.push_back(static_cast<std::uint8_t>((hi << 4) | lo));
    }
    return out;
}

template<typename E, std::size_t N>
[[nodiscard]] auto parse_enum(std::string_view s, const std::array<E, N>& values)
    -> std::optional<E> {
    for (const auto v : values) {
        if (to_string(v) == s) {
            return v;
        }
    }
    return std::nullopt;
}

inline constexpr std::array<host_class, 2> classes = {host_class::storage, host_class::diskless};
inline constexpr std::array<host_role, 3> roles = {host_role::khold, host_role::s3_storage,
                                                   host_role::vm_host};
inline constexpr std::array<host_kind, 2> kinds = {host_kind::linux_host, host_kind::antikythera};
inline constexpr std::array<power_driver, 5> drivers = {power_driver::helm, power_driver::redfish,
                                                        power_driver::ipmi, power_driver::manual,
                                                        power_driver::simulated};

[[nodiscard]] inline auto event_kind_name(event_kind k) -> std::string_view {
    switch (k) {
        case event_kind::registered:
            return "registered";
        case event_kind::updated:
            return "updated";
        case event_kind::transition:
            return "transition";
        case event_kind::certificate:
            return "certificate";
        case event_kind::goal:
            return "goal";
        case event_kind::enrollment_window:
            return "enrollment_window";
        case event_kind::step:
            return "step";
    }
    return "unknown";
}

[[nodiscard]] inline auto seconds(std::int64_t ms) -> double {
    return static_cast<double>(ms) / 1000.0;
}

/// A service layout as the API shows it and takes it.
[[nodiscard]] inline auto layout_json(const service_layout& l) -> json::object {
    json::array vms;
    for (const auto& vm : l.vms) {
        json::array drives;
        for (const auto& d : vm.drives) {
            drives.emplace_back(d);
        }
        vms.emplace_back(json::object{{"Service", to_string(vm.service)},
                                      {"Drives", std::move(drives)},
                                      {"Cpus", vm.cpus},
                                      {"MemoryMiB", vm.memory_mib},
                                      {"NetworkFunction", vm.net}});
    }
    return {{"ServiceVms", std::move(vms)}, {"Mixed", l.mixed}};
}

/// A rack as the API shows it, with how many live hosts name it.
[[nodiscard]] inline auto rack_json(const rack_record& rk, std::size_t hosts) -> json::object {
    json::object o{{"RackId", rk.id},
                   {"Version", rk.version},
                   {"Hosts", hosts},
                   {"CreatedAt", static_cast<double>(rk.created_ms) / 1000.0}};
    if (!rk.spine.empty()) {
        o["Spine"] = rk.spine;
    }
    if (!rk.power_domain.empty()) {
        o["PowerDomain"] = rk.power_domain;
    }
    return o;
}

/// A host as the API shows it: never its BMC credentials. `rack` is the
/// record its rack names, when it names one: the host then shows its
/// failure domains (Requirement 1.7), which EC2, khold and S3 place by.
/// Whether a manual host's power step waits on the operator: the boot
/// node posted the task and nobody has confirmed it (Requirement 5.5).
[[nodiscard]] inline auto manual_task_open(const host_record& h) -> bool {
    return h.power.driver == power_driver::manual && needs_power(h.step.kind) &&
           h.step.status == step_status::running && !h.step.powered;
}

/// A host's place in the power-on order and what its BMC holds
/// (az-cold-start task 2), worked out by the registry for `host_json`.
struct power_on_view {
    std::string power_domain;
    std::optional<std::uint32_t> slot;
    power_on_policy policy;
    std::optional<std::string> fault;
};

[[nodiscard]] inline auto power_on_policy_json(const power_on_policy& p) -> json::object {
    return {{"Restore", to_string(p.restore)}, {"DelaySeconds", p.delay_s}};
}

/// `PowerOn`: the operator's settings, the slot and policy they give, and
/// the BMC's last report with whether it holds that policy (Requirement
/// 5.7). `Fault` is the first thing that keeps the host from coming back
/// as the policy says.
[[nodiscard]] inline auto power_on_json(const host_record& h, const power_on_view& v)
    -> json::object {
    json::object o{{"Tier", h.power_on.tier},
                   {"PowerDomain", v.power_domain},
                   {"InrushWatts", h.power_on.inrush_w},
                   {"Policy", power_on_policy_json(v.policy)}};
    if (!h.power_on.power_domain.empty()) {
        o["OwnPowerDomain"] = true;
    }
    if (v.slot) {
        o["Slot"] = *v.slot;
    }
    std::optional<std::string> fault = v.fault;
    if (h.power_policy) {
        const auto& r = *h.power_policy;
        json::object b{{"Policy", power_on_policy_json(r.policy)},
                       {"CheckedAtMs", r.at_ms},
                       {"InSync", r.policy == v.policy && !r.fault()}};
        if (r.state) {
            if (r.state->restore) {
                b["Restore"] = to_string(*r.state->restore);
            }
            if (r.state->delay_s) {
                b["DelaySeconds"] = *r.state->delay_s;
            } else {
                b["DelaySeconds"] = nullptr;  // the BMC has no delay
            }
        }
        if (!r.error.empty()) {
            b["Error"] = r.error;
        }
        if (!fault) {
            if (auto f = r.fault()) {
                fault = f;
            } else if (r.policy != v.policy) {
                fault = "the BMC holds an older policy; the boot node pushes the new one";
            }
        }
        o["Bmc"] = std::move(b);
    }
    if (fault) {
        o["Fault"] = *fault;
    }
    return o;
}

[[nodiscard]] inline auto host_json(const host_record& h, std::string_view arn,
                                    const rack_record* rack = nullptr,
                                    const power_on_view* power_on = nullptr) -> json::object {
    json::array macs;
    for (const auto& m : h.identity.macs) {
        macs.emplace_back(m);
    }
    json::object identity{{"Macs", std::move(macs)}};
    if (!h.identity.ek_hash.empty()) {
        identity["EkHash"] = hex(h.identity.ek_hash);
    }
    if (!h.identity.serial.empty()) {
        identity["Serial"] = h.identity.serial;
    }
    json::object power{{"Driver", to_string(h.power.driver)},
                       {"HasCredentials", !h.power.credentials.empty()}};
    if (!h.power.address.empty()) {
        power["Address"] = h.power.address;
    }
    if (!h.power.certificate_pin.empty()) {
        power["CertificatePin"] = hex(h.power.certificate_pin);
    }
    json::object o{{"HostId", h.host_id},
                   {"Arn", arn},
                   {"Version", h.version},
                   {"Class", to_string(h.cls)},
                   {"Role", to_string(h.role)},
                   {"Kind", to_string(h.kind)},
                   {"State", to_string(h.state)},
                   {"Goal", to_string(h.goal)},
                   {"Identity", std::move(identity)},
                   {"Power", std::move(power)},
                   {"CreatedAt", seconds(h.created_ms)}};
    if (h.state == host_state::failed) {
        o["FailedFrom"] = to_string(h.failed_from);
        o["FailureReason"] = h.failure_reason;
    }
    if (h.image_id != 0) {
        o["ImageId"] = h.image_id;
    }
    if (!h.boot_node.empty()) {
        o["BootNode"] = h.boot_node;
    }
    if (!h.certificate_serial.empty()) {
        o["CertificateSerial"] = h.certificate_serial;
    }
    if (!h.certificate_issuer.empty()) {
        o["CertificateIssuer"] = hex(h.certificate_issuer);
    }
    if (!h.service_credentials.empty()) {
        json::array creds;
        for (const auto& [service, cred] : h.service_credentials) {
            json::object e{{"Service", to_string(service)}};
            if (!cred.certificate_serial.empty()) {
                e["CertificateSerial"] = cred.certificate_serial;
            }
            if (cred.enrollment) {
                e["Enrolling"] = !cred.enrollment->renewal;
                e["Renewing"] = cred.enrollment->renewal;
            }
            creds.push_back(std::move(e));
        }
        o["ServiceVmCertificates"] = std::move(creds);
    }
    if (!h.pinned_pcrs.empty()) {
        json::object pcrs;
        for (const auto& [i, v] : h.pinned_pcrs) {
            pcrs[std::to_string(i)] = hex(v);
        }
        o["PinnedPcrs"] = std::move(pcrs);
    }
    if (h.window_expires_ms != 0) {
        o["EnrollmentWindowExpiresAt"] = seconds(h.window_expires_ms);
        o["EnrollmentWindowConfirmFingerprint"] = h.window_confirm;
        if (!h.window_fingerprint.empty()) {
            o["EnrollmentWindowFingerprint"] = h.window_fingerprint;
        }
    }
    if (!h.layout.empty()) {
        o["Layout"] = layout_json(h.layout);
    }
    if (h.pending_layout) {
        // Staged by UpdateHostLayout after enrollment; runs from the next
        // boot (task 19).
        o["PendingLayout"] = layout_json(*h.pending_layout);
    }
    if (h.pending_role) {
        // Task 13: the role the host boots after its drain and wipe.
        json::object pr{{"Role", to_string(h.pending_role->role)},
                        {"Kind", to_string(h.pending_role->kind)},
                        {"ImageId", h.pending_role->image_id}};
        if (!h.pending_role->layout.empty()) {
            pr["Layout"] = layout_json(h.pending_role->layout);
        }
        o["PendingRole"] = std::move(pr);
    }
    if (h.topology) {
        o["Topology"] = json::object{{"NumaNodes", h.topology->nodes.size()},
                                     {"IommuStrict", h.topology->iommu_strict}};
    }
    if (manual_task_open(h)) {
        // Requirement 5.5: what the operator is asked to do, and the step
        // ConfirmPowerTask names.
        o["PowerTask"] = json::object{{"Seq", h.step.seq}, {"Task", h.step.detail}};
    }
    if (h.storage_link_mbps != 0) {
        o["StorageLinkMbps"] = h.storage_link_mbps;
    }
    // Task 21 (Requirements 6.7-6.9): where helm keeps an antikythera
    // host's keys, what its enrollment proved, and the operator's flag.
    if (h.custody != key_custody::none) {
        o["KeyCustody"] = to_string(h.custody);
    }
    if (h.trust_level != trust::none) {
        o["Trust"] = to_string(h.trust_level);
    }
    if (h.allow_hosted_software) {
        o["AllowHostedSoftware"] = true;
    }
    // Task 16: the PCR 15 the host attested in this boot (its AKPV frame),
    // which its service VMs are held to.
    if (!h.provisioning_pcr.empty()) {
        o["ProvisioningPcr"] = hex(h.provisioning_pcr);
    }
    // Task 16c-2: what the host's helm last reported, and where it
    // disagrees with the record.
    if (h.helm) {
        boost::json::object helm;
        helm["Profile"] = h.helm->profile;
        helm["KeyCustody"] = to_string(h.helm->custody);
        helm["ServiceVms"] = h.helm->service_vms;
        helm["Split"] = h.helm->split;
        boost::json::array vms;
        for (const auto& vm : h.helm->vms) {
            vms.push_back({{"Service", to_string(vm.service)},
                           {"State", to_string(vm.state)},
                           {"Restarts", vm.restarts}});
        }
        helm["ServiceVmStates"] = std::move(vms);
        helm["ChangedMs"] = h.helm->changed_ms;
        boost::json::array faults;
        for (auto& f : helm_faults(h)) {
            faults.emplace_back(std::move(f));
        }
        helm["Faults"] = std::move(faults);
        o["Helm"] = std::move(helm);
    }
    if (h.checks) {
        // The last self-check report (task 9), so an operator sees what a
        // failed check saw.
        json::array drives;
        for (const auto& d : h.checks->drives) {
            drives.push_back(json::object{{"Serial", d.serial},
                                          {"Healthy", d.healthy},
                                          {"IommuGroup", d.iommu_group},
                                          {"Alone", d.alone}});
        }
        json::array links;
        for (const auto& l : h.checks->links) {
            links.push_back(
                json::object{{"Name", l.name}, {"Mbps", l.mbps}, {"Storage", l.storage}});
        }
        o["Checks"] = json::object{{"MemoryBytes", h.checks->memory_bytes},
                                   {"Cpus", h.checks->cpus},
                                   {"Iommu", h.checks->iommu},
                                   {"SecureBoot", h.checks->secure_boot},
                                   {"Drives", std::move(drives)},
                                   {"Links", std::move(links)}};
    }
    if (!h.revoked_serials.empty()) {
        // Every certificate revoked for the host (task 12): the CA's
        // revocation list is the union over hosts.
        json::array revoked;
        for (const auto& serial : h.revoked_serials) {
            revoked.emplace_back(serial);
        }
        o["RevokedCertificateSerials"] = std::move(revoked);
    }
    if (h.wipe) {
        // What the wipe image did (task 12, Requirement 11.2); never the
        // token. A drive that did not sanitize is listed for physical
        // destruction (11.5).
        json::array drives;
        for (const auto& d : h.wipe->drives) {
            drives.push_back(json::object{{"Serial", d.serial},
                                          {"KeyDestroyed", d.key_destroyed},
                                          {"Method", to_string(d.method)},
                                          {"Sanitized", d.sanitized},
                                          {"Detail", d.detail}});
        }
        json::array destroy;
        for (auto& serial : drives_to_destroy(*h.wipe)) {
            destroy.emplace_back(std::move(serial));
        }
        o["Wipe"] = json::object{{"TpmCleared", h.wipe->tpm_cleared},
                                 {"Drives", std::move(drives)},
                                 {"NeedsPhysicalDestruction", std::move(destroy)}};
    }
    if (h.state == host_state::retired) {
        // Requirement 11.6: a host retired without a wipe (from `lost`)
        // says its media were not wiped.
        o["MediaWiped"] = h.wipe.has_value() && h.wipe->tpm_cleared;
    }
    if (h.drain_force) {
        o["DrainForce"] = true;
    }
    if (h.drain_window_ms != 0) {
        o["DrainDeadlineMinutes"] = h.drain_window_ms / 60'000;
    }
    if (!h.rack.empty()) {
        o["Rack"] = h.rack;
        json::object fd{{"Rack", h.rack}};
        if (rack != nullptr && !rack->spine.empty()) {
            fd["Spine"] = rack->spine;
        }
        if (rack != nullptr && !rack->power_domain.empty()) {
            fd["PowerDomain"] = rack->power_domain;
        }
        o["FailureDomain"] = std::move(fd);
    }
    if (power_on != nullptr) {
        o["PowerOn"] = power_on_json(h, *power_on);
    }
    return o;
}

[[nodiscard]] inline auto power_domain_json(const power_domain_record& d, std::size_t hosts,
                                            std::uint32_t slots) -> json::object {
    return {{"PowerDomainId", d.id},
            {"BudgetWatts", d.budget_w},
            {"HostsPerSlot",
             d.hosts_per_slot != 0 ? d.hosts_per_slot : default_power_on_timing.hosts_per_slot},
            {"Hosts", hosts},
            {"Slots", slots},
            {"Version", d.version},
            {"CreatedAtMs", d.created_ms}};
}

[[nodiscard]] inline auto error_body(std::string_view code, std::string_view message)
    -> std::string {
    return json::serialize(json::object{{"__type", code}, {"message", message}});
}

}  // namespace api_detail

template<aws_auth::aws_request_authorizer Authorizer> class metal_api {
public:
    /// `sealer` may be null: the API then refuses BMC credentials.
    metal_api(Authorizer& auth, registry_access& registry, credential_sealer* sealer,
              metal_api_config config = {})
        : _auth(auth), _registry(registry), _sealer(sealer), _config(std::move(config)) {}

    /// The registry group's members on a data member; without them the
    /// membership calls are refused (a front end apart has none).
    auto set_membership(registry_membership* membership) -> void { _membership = membership; }

    [[nodiscard]] auto handle(const api_request& req) -> api_response {
        if (req.path != "/") {
            return error(404, "UnknownOperationException", "no such path");
        }
        if (req.method != "POST") {
            return error(405, "MethodNotAllowedException", "the API takes POST");
        }
        const auto target = header(req, "x-amz-target");
        if (!target.starts_with(api_target_prefix)) {
            return error(400, "UnknownOperationException",
                         "X-Amz-Target must name a KythiraMetal_20261127 operation");
        }
        const auto info = find_operation(target.substr(api_target_prefix.size()));
        if (!info) {
            return error(400, "UnknownOperationException",
                         "no operation " + std::string(target.substr(api_target_prefix.size())));
        }
        sigv4::service_rules rules;
        rules.service = std::string(api_service);
        rules.protocol = sigv4::error_protocol::json;
        rules.regions = {_config.region};
        const auto who = _auth.authenticate(sigv4::request{req.method, req.path, req.query,
                                                           req.headers, std::string_view(req.body)},
                                            rules);
        if (!who) {
            return error(who.error().http_status, who.error().code, who.error().message);
        }
        auto body = req.body.empty() ? std::string("{}") : req.body;
        auto parsed = detail::parse_object(body);
        if (!parsed) {
            return error(400, "SerializationException", parsed.error());
        }
        call c{.who = *who, .info = *info, .in = detail::fields(parsed.value(), "")};
        return dispatch(c);
    }

private:
    struct call {
        aws_auth::principal_context who;
        api_operation_info info;
        detail::fields in;
        std::string token;
    };

    [[nodiscard]] static auto header(const api_request& req, std::string_view name)
        -> std::string_view {
        for (const auto& [k, v] : req.headers) {
            if (k.size() == name.size() &&
                std::equal(k.begin(), k.end(), name.begin(), [](char a, char b) {
                    return static_cast<char>(std::tolower(static_cast<unsigned char>(a))) == b;
                })) {
                return v;
            }
        }
        return {};
    }

    [[nodiscard]] static auto error(int status, std::string_view code, std::string_view message)
        -> api_response {
        return {status, api_detail::error_body(code, message)};
    }
    [[nodiscard]] static auto ok(const boost::json::object& o) -> api_response {
        return {200, boost::json::serialize(o)};
    }
    [[nodiscard]] static auto invalid(std::string_view message) -> api_response {
        return error(400, "ValidationException", message);
    }

    [[nodiscard]] auto arn(const call& c, std::uint64_t host_id) const -> std::string {
        return host_arn(_config.partition, _config.region, c.who.account, host_id);
    }

    /// Authorizes `c` on `resource`; nothing when allowed.
    [[nodiscard]] auto deny(const call& c, const std::string& resource)
        -> std::optional<api_response> {
        aws_auth::authz_request r;
        r.action = std::string(api_service) + ":" + std::string(c.info.name);
        r.resource = resource;
        r.region = _config.region;
        const auto d = _auth.authorize(c.who, r);
        if (!d.allowed) {
            return error(403, "AccessDeniedException",
                         "User: " + c.who.arn + " is not authorized to perform: " + r.action +
                             " on resource: " + resource);
        }
        return std::nullopt;
    }

    /// Reads `ClientToken` and scopes it to the caller; nothing when it is
    /// well formed.
    [[nodiscard]] auto take_token(call& c) -> std::optional<api_response> {
        const auto token = c.in.string("ClientToken", false);
        if (token.empty()) {
            return std::nullopt;
        }
        if (token.size() > _config.max_client_token) {
            return invalid("ClientToken is longer than " +
                           std::to_string(_config.max_client_token) + " characters");
        }
        const std::string scoped = c.who.arn + "\n" + token;
        c.token = api_detail::hex(tpm2::digest(
            tpm2::alg::sha256,
            tpm2::byte_view(reinterpret_cast<const std::uint8_t*>(scoped.data()), scoped.size())));
        return std::nullopt;
    }

    /// Proposes `op` and maps the registry's answer; `on_ok` builds the
    /// body.
    template<typename OnOk>
    [[nodiscard]] auto commit(const call& c, registry_operation op, std::string_view token_suffix,
                              OnOk&& on_ok) -> api_response {
        const auto now = std::chrono::duration_cast<std::chrono::milliseconds>(
                             std::chrono::system_clock::now().time_since_epoch())
                             .count();
        registry_command cmd{
            .now_ms = now,
            .client_token =
                c.token.empty() ? std::string() : c.token.substr(0, 60) + std::string(token_suffix),
            .actor = c.who.arn,
            .op = std::move(op)};
        const auto r = _registry.propose(cmd);
        if (!r) {
            return error(503, "ServiceUnavailableException",
                         "the registry did not commit in time; the change may still take "
                         "effect, retry with the same ClientToken");
        }
        return answer(*r, std::forward<OnOk>(on_ok));
    }

    template<typename OnOk>
    [[nodiscard]] static auto answer(const registry_result& r, OnOk&& on_ok) -> api_response {
        switch (r.status) {
            case registry_status::ok:
                return ok(on_ok(r));
            case registry_status::invalid_parameter:
                return invalid(r.detail);
            case registry_status::not_found:
                return error(404, "ResourceNotFoundException", r.detail);
            case registry_status::wrong_state:
            case registry_status::transition_not_allowed:
                return error(409, "IncorrectStateException", r.detail);
            case registry_status::version_mismatch:
                return error(409, "ConflictException", r.detail);
            case registry_status::identity_in_use:
                return error(409, "IdentityInUseException", r.detail);
            case registry_status::image_exists:
                return error(409, "ImageExistsException", r.detail);
            case registry_status::in_use:
                return error(409, "ResourceInUseException", r.detail);
            case registry_status::token_mismatch:
                return error(400, "IdempotentParameterMismatchException", r.detail);
            case registry_status::full:
                return error(429, "LimitExceededException", r.detail);
            case registry_status::exists:
                return error(409, "ResourceExistsException", r.detail);
            case registry_status::forbidden:
                return error(403, "AccessDeniedException", r.detail);
            case registry_status::invalid:
                break;
        }
        return error(500, "InternalFailure", r.detail);
    }

    [[nodiscard]] static auto host_answer(const registry_result& r) -> boost::json::object {
        return {{"HostId", r.id}, {"Version", r.version}, {"State", to_string(r.state)}};
    }

    /// The host as the registry has it now; nothing when unknown or the
    /// registry is unreachable (`failure` says which).
    [[nodiscard]] auto current(std::uint64_t id, api_response& failure)
        -> std::optional<host_record> {
        std::optional<host_record> out;
        if (!_registry.read([&](const registry_state_machine<>& sm) {
                if (const auto* h = sm.host(id)) {
                    out = *h;
                }
            })) {
            failure = error(503, "ServiceUnavailableException", "the registry is unreachable");
            return std::nullopt;
        }
        if (!out) {
            failure = error(404, "ResourceNotFoundException", "no host " + std::to_string(id));
        }
        return out;
    }

    // ---- request pieces ---------------------------------------------------

    [[nodiscard]] static auto parse_identity(detail::fields& in, host_identity& out)
        -> std::string {
        const auto* o = in.object("Identity");
        if (o == nullptr) {
            return "Identity must be an object with Macs";
        }
        detail::fields f(*o, "Identity.");
        const auto ek = f.string("EkHash", false);
        if (!ek.empty()) {
            auto b = api_detail::unhex(ek);
            if (!b || b->size() != 32) {
                return "Identity.EkHash is not a SHA-256 in hex";
            }
            out.ek_hash = std::move(*b);
        }
        if (const auto* macs = f.array("Macs")) {
            for (const auto& m : *macs) {
                if (!m.is_string()) {
                    return "Identity.Macs holds a non-string";
                }
                auto c = canonical_mac(m.as_string());
                if (!c) {
                    return "Identity.Macs: " + std::string(m.as_string()) + " is not a MAC address";
                }
                out.macs.push_back(std::move(*c));
            }
        }
        out.serial = f.string("Serial", false);
        return f.finish();
    }

    /// `Power`, sealing any credentials; `keep` is the current credential
    /// ciphertext, kept when the request names none.
    [[nodiscard]] auto parse_power(const call& c, const boost::json::object& o, power_settings& out,
                                   const bytes& keep) -> std::string {
        detail::fields f(o, "Power.");
        const auto driver = api_detail::parse_enum(f.string("Driver"), api_detail::drivers);
        if (!driver) {
            return f.finish().empty() ? "Power.Driver is not helm, redfish, ipmi, manual or "
                                        "simulated"
                                      : f.finish();
        }
        out.driver = *driver;
        out.address = f.string("Address", false);
        const auto pin = f.string("CertificatePin", false);
        if (!pin.empty()) {
            auto b = api_detail::unhex(pin);
            if (!b || b->size() != 32) {
                return "Power.CertificatePin is not a SHA-256 in hex";
            }
            out.certificate_pin = std::move(*b);
        }
        out.credentials = keep;
        if (f.has("Credentials")) {
            const auto* cred = f.object("Credentials");
            if (cred == nullptr) {
                return f.finish();
            }
            detail::fields cf(*cred, "Power.Credentials.");
            const auto user = cf.string("Username");
            const auto pass = cf.string("Password");
            if (auto e = cf.finish(); !e.empty()) {
                return e;
            }
            if (_sealer == nullptr) {
                return "BMC credentials need a KMS key for sealing, and none is configured";
            }
            const auto plaintext =
                boost::json::serialize(boost::json::object{{"Username", user}, {"Password", pass}});
            auto sealed = _sealer->seal(c.who, plaintext);
            if (!sealed) {
                return sealed.error();
            }
            out.credentials = std::move(sealed).value();
        }
        return f.finish();
    }

    [[nodiscard]] static auto parse_placement(detail::fields& in, host_class& cls, host_role& role,
                                              host_kind& kind, bool required) -> std::string {
        const auto c = in.string("Class", required);
        const auto r = in.string("Role", required);
        const auto k = in.string("Kind", false);
        if (!c.empty()) {
            auto v = api_detail::parse_enum(c, api_detail::classes);
            if (!v) {
                return "Class is not storage or diskless";
            }
            cls = *v;
        }
        if (!r.empty()) {
            auto v = api_detail::parse_enum(r, api_detail::roles);
            if (!v) {
                return "Role is not khold, s3_storage or vm_host";
            }
            role = *v;
            if (k.empty()) {
                // The kind follows from the role unless named.
                kind = role == host_role::vm_host ? host_kind::antikythera : host_kind::linux_host;
            }
        }
        if (!k.empty()) {
            auto v = api_detail::parse_enum(k, api_detail::kinds);
            if (!v) {
                return "Kind is not linux or antikythera";
            }
            kind = *v;
        }
        return {};
    }

    // ---- operations -------------------------------------------------------

    [[nodiscard]] auto dispatch(call& c) -> api_response {
        if (c.info.mutating) {
            if (auto e = take_token(c)) {
                return *e;
            }
        }
        if (!c.info.on_host) {
            if (auto d = deny(c, "*")) {
                return *d;
            }
        }
        switch (c.info.op) {
            case api_operation::register_host:
                return register_host(c);
            case api_operation::update_host:
                return update_host(c);
            case api_operation::describe_hosts:
                return describe_hosts(c);
            case api_operation::describe_host_events:
                return describe_host_events(c);
            case api_operation::open_enrollment_window:
                return open_window(c);
            case api_operation::provision_host:
                return provision(c);
            case api_operation::reprovision_host:
                return reprovision(c);
            case api_operation::cordon_host:
                return transition(c, host_state::in_service, host_state::cordoned);
            case api_operation::uncordon_host:
                return transition(c, host_state::cordoned, host_state::in_service);
            case api_operation::drain_host:
                return set_goal(c, host_goal::drained);
            case api_operation::deprovision_host:
                return set_goal(c, host_goal::retired);
            case api_operation::declare_host_lost:
                return declare_lost(c);
            case api_operation::retire_host:
                return transition(c, host_state::lost, host_state::retired);
            case api_operation::put_image:
                return put_image(c);
            case api_operation::delete_image:
                return simple(
                    c, [&] { return delete_image_command{.image_id = c.in.u64("ImageId")}; },
                    [](const registry_result& r) {
                        return boost::json::object{{"ImageId", r.id}};
                    });
            case api_operation::describe_images:
                return describe_images(c);
            case api_operation::put_boot_node:
                return put_boot_node(c);
            case api_operation::remove_boot_node:
                return simple(
                    c, [&] { return remove_boot_node_command{.id = c.in.string("BootNodeId")}; },
                    [](const registry_result&) { return boost::json::object{}; });
            case api_operation::describe_boot_nodes:
                return describe_boot_nodes(c);
            case api_operation::describe_unclaimed_hosts:
                return describe_unclaimed(c);
            case api_operation::discard_unclaimed_host:
                return discard_unclaimed(c);
            case api_operation::register_rack:
                return register_rack(c);
            case api_operation::update_rack:
                return update_rack(c);
            case api_operation::describe_racks:
                return describe_racks(c);
            case api_operation::add_registry_member:
            case api_operation::remove_registry_member:
                return change_member(c, c.info.op == api_operation::add_registry_member);
            case api_operation::describe_registry_members:
                return describe_members(c);
            case api_operation::verify_region_cutover:
                return verify_region_cutover(c);
            case api_operation::update_host_layout:
                return update_host_layout(c);
            case api_operation::confirm_power_task:
                return confirm_power_task(c);
            case api_operation::confirm_enrollment_window:
                return confirm_window(c);
            case api_operation::set_host_power_on:
                return set_host_power_on(c);
            case api_operation::put_power_domain:
                return put_power_domain(c);
            case api_operation::describe_power_domains:
                return describe_power_domains(c);
            case api_operation::begin_recovery:
                return begin_recovery(c);
            case api_operation::end_recovery:
                return end_recovery(c);
            case api_operation::describe_recovery:
                return describe_recovery(c);
        }
        return error(400, "UnknownOperationException", "unknown operation");
    }

    /// Reads the fields with `make`, checks them, and commits.
    template<typename Make, typename OnOk>
    [[nodiscard]] auto simple(call& c, Make&& make, OnOk&& on_ok) -> api_response {
        auto op = make();
        if (auto e = c.in.finish(); !e.empty()) {
            return invalid(e);
        }
        return commit(c, std::move(op), "", std::forward<OnOk>(on_ok));
    }

    /// The host a host operation names, after authorizing it.
    [[nodiscard]] auto host_id(call& c, std::optional<api_response>& failure) -> std::uint64_t {
        const auto id = c.in.u64("HostId");
        if (id == 0) {
            failure = invalid(c.in.finish().empty() ? "HostId must be positive" : c.in.finish());
            return 0;
        }
        failure = deny(c, arn(c, id));
        return id;
    }

    [[nodiscard]] auto register_host(call& c) -> api_response {
        register_host_command op;
        if (auto e = parse_placement(c.in, op.cls, op.role, op.kind, true); !e.empty()) {
            return invalid(e);
        }
        if (auto e = parse_identity(c.in, op.identity); !e.empty()) {
            return invalid(e);
        }
        if (c.in.has("Power")) {
            const auto* p = c.in.object("Power");
            if (p == nullptr) {
                return invalid("Power must be an object");
            }
            if (auto e = parse_power(c, *p, op.power, {}); !e.empty()) {
                return invalid(e);
            }
        }
        op.image_id = c.in.has("ImageId") ? c.in.u64("ImageId") : 0;
        op.boot_node = c.in.string("BootNode", false);
        op.rack = c.in.string("Rack", false);
        if (c.in.has("Layout")) {
            if (auto e = parse_layout(c.in, op.layout); !e.empty()) {
                return invalid(e);
            }
        }
        if (c.in.has("KeyCustody")) {
            const auto k = parse_key_custody(c.in.string("KeyCustody"));
            if (!k) {
                return invalid("KeyCustody is not none, tpm or software");
            }
            if (*k != key_custody::none && !cardless_hosts_built) {
                return invalid("KeyCustody " + std::string(to_string(*k)) + ": " +
                               std::string(cardless_hosts_off));
            }
            op.custody = *k;
        }
        if (auto e = c.in.finish(); !e.empty()) {
            return invalid(e);
        }
        return commit(c, std::move(op), "", [&](const registry_result& r) {
            auto o = host_answer(r);
            o["Arn"] = arn(c, r.id);
            return o;
        });
    }

    [[nodiscard]] auto update_host(call& c) -> api_response {
        std::optional<api_response> failure;
        const auto id = host_id(c, failure);
        if (failure) {
            return *failure;
        }
        api_response missing;
        const auto cur = current(id, missing);
        if (!cur) {
            return missing;
        }
        update_host_command op{.host_id = id};
        op.expected_version = c.in.has("ExpectedVersion") ? c.in.u64("ExpectedVersion") : 0;
        if (c.in.has("Class") || c.in.has("Role") || c.in.has("Kind")) {
            host_placement p{.cls = cur->cls, .role = cur->role, .kind = cur->kind};
            if (auto e = parse_placement(c.in, p.cls, p.role, p.kind, false); !e.empty()) {
                return invalid(e);
            }
            op.placement = p;
        }
        if (c.in.has("Identity")) {
            host_identity ident;
            if (auto e = parse_identity(c.in, ident); !e.empty()) {
                return invalid(e);
            }
            op.identity = std::move(ident);
        }
        if (c.in.has("Power")) {
            const auto* p = c.in.object("Power");
            if (p == nullptr) {
                return invalid("Power must be an object");
            }
            power_settings ps;
            if (auto e = parse_power(c, *p, ps, cur->power.credentials); !e.empty()) {
                return invalid(e);
            }
            op.power = std::move(ps);
        }
        if (c.in.has("ImageId")) {
            op.image_id = c.in.u64("ImageId");
        }
        if (c.in.has("BootNode")) {
            op.boot_node = c.in.string("BootNode");
        }
        if (c.in.has("Rack")) {
            op.rack = c.in.string("Rack");
        }
        if (c.in.has("StorageLinkMbps")) {
            const auto v = c.in.u64("StorageLinkMbps");
            if (v > check_limits::max_mbps) {
                return invalid("StorageLinkMbps is past 1.6 Tb/s");
            }
            op.storage_link_mbps = static_cast<std::uint32_t>(v);
        }
        if (c.in.has("KeyCustody")) {
            const auto k = parse_key_custody(c.in.string("KeyCustody"));
            if (!k) {
                return invalid("KeyCustody is not none, tpm or software");
            }
            if (*k != key_custody::none && !cardless_hosts_built) {
                return invalid("KeyCustody " + std::string(to_string(*k)) + ": " +
                               std::string(cardless_hosts_off));
            }
            op.custody = k;
        }
        if (c.in.has("AllowHostedSoftware")) {
            op.allow_hosted_software = c.in.boolean("AllowHostedSoftware", false);
            if (*op.allow_hosted_software && !cardless_hosts_built) {
                return invalid("AllowHostedSoftware: " + std::string(cardless_hosts_off));
            }
        }
        if (auto e = c.in.finish(); !e.empty()) {
            return invalid(e);
        }
        return commit(c, std::move(op), "", host_answer);
    }

    [[nodiscard]] auto describe_hosts(call& c) -> api_response {
        std::set<std::uint64_t> ids;
        if (c.in.has("HostIds")) {
            if (const auto* a = c.in.array("HostIds")) {
                for (const auto& v : *a) {
                    if (!v.is_uint64() && !(v.is_int64() && v.as_int64() > 0)) {
                        return invalid("HostIds holds something other than a host id");
                    }
                    ids.insert(v.is_uint64() ? v.as_uint64()
                                             : static_cast<std::uint64_t>(v.as_int64()));
                }
            }
        }
        std::set<host_state> states;
        if (c.in.has("States")) {
            if (const auto* a = c.in.array("States")) {
                for (const auto& v : *a) {
                    std::optional<host_state> s;
                    if (v.is_string()) {
                        s = api_detail::parse_enum(v.as_string(), all_host_states());
                    }
                    if (!s) {
                        return invalid("States holds something other than a host state");
                    }
                    states.insert(*s);
                }
            }
        }
        const bool include_retired = c.in.boolean("IncludeRetired", false);
        if (auto e = c.in.finish(); !e.empty()) {
            return invalid(e);
        }
        boost::json::array hosts;
        if (!_registry.read([&](const registry_state_machine<>& sm) {
                for (const auto& [id, h] : sm.hosts()) {
                    if (!ids.empty() && !ids.contains(id)) {
                        continue;
                    }
                    if (!states.empty() && !states.contains(h.state)) {
                        continue;
                    }
                    if (!include_retired && states.empty() && ids.empty() &&
                        h.state == host_state::retired) {
                        continue;  // tombstones only when asked for
                    }
                    const api_detail::power_on_view power{
                        .power_domain = sm.effective_power_domain(h),
                        .slot = sm.power_on_slot(id),
                        .policy = sm.power_on_policy_for(h),
                        .fault = sm.power_on_fault(h)};
                    hosts.emplace_back(
                        api_detail::host_json(h, arn(c, id), sm.rack(h.rack), &power));
                }
            })) {
            return error(503, "ServiceUnavailableException", "the registry is unreachable");
        }
        return ok({{"Hosts", std::move(hosts)}});
    }

    [[nodiscard]] auto describe_host_events(call& c) -> api_response {
        std::optional<api_response> failure;
        const auto id = host_id(c, failure);
        if (failure) {
            return *failure;
        }
        if (auto e = c.in.finish(); !e.empty()) {
            return invalid(e);
        }
        api_response missing;
        const auto cur = current(id, missing);
        if (!cur) {
            return missing;
        }
        boost::json::array events;
        for (const auto& e : cur->events) {
            events.push_back(boost::json::object{{"Seq", e.seq},
                                                 {"Time", api_detail::seconds(e.time_ms)},
                                                 {"Kind", api_detail::event_kind_name(e.kind)},
                                                 {"From", to_string(e.from)},
                                                 {"To", to_string(e.to)},
                                                 {"Actor", e.actor},
                                                 {"Detail", e.detail}});
        }
        return ok({{"HostId", id}, {"Events", std::move(events)}});
    }

    [[nodiscard]] auto open_window(call& c) -> api_response {
        std::optional<api_response> failure;
        const auto id = host_id(c, failure);
        if (failure) {
            return *failure;
        }
        const auto minutes = c.in.u64("Minutes");
        // Requirement 6.2: on unless the operator turns it off.
        const auto confirm = !c.in.has("ConfirmFingerprint") || c.in.boolean("ConfirmFingerprint");
        if (auto e = c.in.finish(); !e.empty()) {
            return invalid(e);
        }
        if (minutes == 0 || minutes > 60) {
            return invalid("Minutes must be 1 to 60");
        }
        return commit(
            c,
            open_window_command{.host_id = id,
                                .duration_ms = static_cast<std::int64_t>(minutes) * 60'000,
                                .confirm_fingerprint = confirm},
            "", host_answer);
    }

    /// `ConfirmEnrollmentWindow` (Requirement 6.2, task 21b): `Fingerprint`
    /// as the host's console shows it.
    [[nodiscard]] auto confirm_window(call& c) -> api_response {
        std::optional<api_response> failure;
        const auto id = host_id(c, failure);
        if (failure) {
            return *failure;
        }
        auto fingerprint = c.in.string("Fingerprint");
        if (auto e = c.in.finish(); !e.empty()) {
            return invalid(e);
        }
        std::ranges::transform(fingerprint, fingerprint.begin(), [](unsigned char ch) {
            return static_cast<char>(std::tolower(ch));
        });
        return commit(c,
                      confirm_window_command{.host_id = id, .fingerprint = std::move(fingerprint)},
                      "", host_answer);
    }

    /// `Force` and `DeadlineMinutes` on a call that drains (task 11,
    /// Requirements 10.2 and 10.5); nothing when well formed.
    [[nodiscard]] static auto drain_options(call& c, set_goal_command& g)
        -> std::optional<api_response> {
        g.force = c.in.boolean("Force", false);
        if (c.in.has("DeadlineMinutes")) {
            const auto minutes = c.in.u64("DeadlineMinutes");
            if (minutes == 0 ||
                minutes > static_cast<std::uint64_t>(max_drain_window_ms / 60'000)) {
                return invalid("DeadlineMinutes is 1 to 43200 (30 days)");
            }
            g.drain_window_ms = static_cast<std::int64_t>(minutes) * 60'000;
        }
        return std::nullopt;
    }

    [[nodiscard]] auto set_goal(call& c, host_goal goal) -> api_response {
        std::optional<api_response> failure;
        const auto id = host_id(c, failure);
        if (failure) {
            return *failure;
        }
        set_goal_command g{.host_id = id, .goal = goal};
        g.expected_version = c.in.has("ExpectedVersion") ? c.in.u64("ExpectedVersion") : 0;
        if (goal == host_goal::drained || goal == host_goal::retired) {
            if (auto e = drain_options(c, g)) {
                return *e;
            }
        }
        if (auto e = c.in.finish(); !e.empty()) {
            return invalid(e);
        }
        return commit(c, g, "", host_answer);
    }

    /// Requirement 12. With the role kept, an optional new image first,
    /// then the goal: two entries, each under its own derivative of the
    /// token, so a retry repeats neither. With `Role` (and `Kind`, and for
    /// a `vm_host` an optional `Layout`), one entry: the goal carries the
    /// role change and its `ImageId` (required when the host has an image),
    /// applied after the drain and the wipe (task 13).
    [[nodiscard]] auto reprovision(call& c) -> api_response {
        std::optional<api_response> failure;
        const auto id = host_id(c, failure);
        if (failure) {
            return *failure;
        }
        std::optional<std::uint64_t> image;
        if (c.in.has("ImageId")) {
            image = c.in.u64("ImageId");
        }
        set_goal_command g{.host_id = id, .goal = host_goal::reprovision};
        if (auto e = drain_options(c, g)) {
            return *e;
        }
        if (c.in.has("Class")) {
            return invalid("Class is the hardware's: a reprovision keeps it");
        }
        if (c.in.has("Role") || c.in.has("Kind") || c.in.has("Layout")) {
            api_response missing;
            const auto cur = current(id, missing);
            if (!cur) {
                return missing;
            }
            if (!c.in.has("Role")) {
                return invalid("Kind and Layout come with a new Role");
            }
            host_class cls = cur->cls;
            role_change rc{.role = cur->role, .kind = cur->kind, .image_id = 0, .layout = {}};
            if (auto e = parse_placement(c.in, cls, rc.role, rc.kind, false); !e.empty()) {
                return invalid(e);
            }
            if (c.in.has("Layout")) {
                if (auto e = parse_layout(c.in, rc.layout); !e.empty()) {
                    return invalid(e);
                }
            }
            rc.image_id = image.value_or(0);
            image.reset();
            g.role = std::move(rc);
        }
        if (auto e = c.in.finish(); !e.empty()) {
            return invalid(e);
        }
        if (image) {
            update_host_command u{.host_id = id};
            u.image_id = image;
            auto r = commit(c, std::move(u), ":i", host_answer);
            if (r.status != 200) {
                return r;
            }
        }
        return commit(c, g, ":g", host_answer);
    }

    [[nodiscard]] auto transition(call& c, host_state from, host_state to) -> api_response {
        std::optional<api_response> failure;
        const auto id = host_id(c, failure);
        if (failure) {
            return *failure;
        }
        const auto reason = c.in.string("Reason", false);
        if (auto e = c.in.finish(); !e.empty()) {
            return invalid(e);
        }
        return commit(c,
                      transition_command{.host_id = id, .from = from, .to = to, .reason = reason},
                      "", host_answer);
    }

    /// Requirement 5.5: the operator did what a manual host's power step
    /// asked. Only for the task the host shows now (`Seq`, when given,
    /// must be its step), and only once the boot node has posted it.
    [[nodiscard]] auto confirm_power_task(call& c) -> api_response {
        std::optional<api_response> failure;
        const auto id = host_id(c, failure);
        if (failure) {
            return *failure;
        }
        const auto seq = c.in.has("Seq") ? std::optional(c.in.u64("Seq")) : std::nullopt;
        if (auto e = c.in.finish(); !e.empty()) {
            return invalid(e);
        }
        api_response missing;
        const auto cur = current(id, missing);
        if (!cur) {
            return missing;
        }
        if (cur->power.driver != power_driver::manual) {
            return error(409, "IncorrectStateException",
                         "host " + std::to_string(id) + " has a " +
                             std::string(to_string(cur->power.driver)) +
                             " driver, which powers it without an operator");
        }
        if (!api_detail::manual_task_open(*cur)) {
            return error(409, "IncorrectStateException",
                         "host " + std::to_string(id) + " has no power task waiting");
        }
        if (seq && *seq != cur->step.seq) {
            return error(409, "IncorrectStateException",
                         "the host's power task is step " + std::to_string(cur->step.seq));
        }
        return commit(c,
                      step_power_command{.host_id = id,
                                         .seq = cur->step.seq,
                                         .phase = power_phase::done,
                                         .detail = "confirmed by " + c.who.arn},
                      "", host_answer);
    }

    /// From wherever the host is now, named with the version read, so a
    /// host that moved meanwhile answers 409 rather than being declared lost
    /// from a state the operator did not see.
    [[nodiscard]] auto declare_lost(call& c) -> api_response {
        std::optional<api_response> failure;
        const auto id = host_id(c, failure);
        if (failure) {
            return *failure;
        }
        const auto reason = c.in.string("Reason");
        if (auto e = c.in.finish(); !e.empty()) {
            return invalid(e);
        }
        if (reason.empty()) {
            return invalid("Reason must say why the host is lost");
        }
        api_response missing;
        const auto cur = current(id, missing);
        if (!cur) {
            return missing;
        }
        return commit(c,
                      transition_command{.host_id = id,
                                         .from = cur->state,
                                         .to = host_state::lost,
                                         .expected_version = cur->version,
                                         .reason = reason},
                      "", host_answer);
    }

    [[nodiscard]] auto put_image(call& c) -> api_response {
        put_image_command op;
        op.name = c.in.string("Name");
        const auto role = api_detail::parse_enum(c.in.string("Role"), api_detail::roles);
        const auto kind_name = c.in.string("Kind", false);
        op.s3_bucket = c.in.string("S3Bucket");
        op.s3_key = c.in.string("S3Key");
        auto digest = api_detail::unhex(c.in.string("Digest"));
        auto pcr11 = api_detail::unhex(c.in.string("Pcr11"));
        const auto pcr13_hex = c.in.string("Pcr13", false);
        const auto descriptor_hex = c.in.string("Descriptor", false);
        const auto profile_hex = c.in.string("ProfileSha256", false);
        const auto storage_vm_hex = c.in.string("StorageVmDescriptor", false);
        if (auto e = c.in.finish(); !e.empty()) {
            return invalid(e);
        }
        if (!role) {
            return invalid("Role is not khold, s3_storage or vm_host");
        }
        op.role = *role;
        op.kind = op.role == host_role::vm_host ? host_kind::antikythera : host_kind::linux_host;
        if (!kind_name.empty()) {
            auto k = api_detail::parse_enum(kind_name, api_detail::kinds);
            if (!k) {
                return invalid("Kind is not linux or antikythera");
            }
            op.kind = *k;
        }
        if (!digest || !pcr11) {
            return invalid("Digest and Pcr11 are SHA-256 values in hex");
        }
        op.digest = std::move(*digest);
        op.pcr11 = std::move(*pcr11);
        if (!pcr13_hex.empty()) {
            auto pcr13 = api_detail::unhex(pcr13_hex);
            if (!pcr13 || pcr13->size() != 32) {
                return invalid("Pcr13 is a SHA-256 PCR value in hex");
            }
            op.pcr13 = std::move(*pcr13);
        }
        if (!descriptor_hex.empty()) {
            auto descriptor = api_detail::unhex(descriptor_hex);
            if (!descriptor) {
                return invalid("Descriptor is antikythera's signed HostImage in hex");
            }
            op.descriptor = std::move(*descriptor);
        }
        if (!profile_hex.empty()) {
            auto profile = api_detail::unhex(profile_hex);
            if (!profile || profile->size() != 32) {
                return invalid("ProfileSha256 is a SHA-256 in hex");
            }
            op.profile_sha256 = std::move(*profile);
        }
        if (!storage_vm_hex.empty()) {
            auto storage_vm = api_detail::unhex(storage_vm_hex);
            if (!storage_vm) {
                return invalid("StorageVmDescriptor is antikythera's signed HostImage in hex");
            }
            op.storage_vm_descriptor = std::move(*storage_vm);
        }
        return commit(c, std::move(op), "", [](const registry_result& r) {
            return boost::json::object{{"ImageId", r.id}, {"Existing", r.existing}};
        });
    }

    [[nodiscard]] auto describe_images(call& c) -> api_response {
        if (auto e = c.in.finish(); !e.empty()) {
            return invalid(e);
        }
        boost::json::array out;
        if (!_registry.read([&](const registry_state_machine<>& sm) {
                for (const auto& [id, i] : sm.images()) {
                    boost::json::object o{{"ImageId", id},
                                          {"Name", i.name},
                                          {"Role", to_string(i.role)},
                                          {"Kind", to_string(i.kind)},
                                          {"S3Bucket", i.s3_bucket},
                                          {"S3Key", i.s3_key},
                                          {"Digest", api_detail::hex(i.digest)},
                                          {"Pcr11", api_detail::hex(i.pcr11)},
                                          {"CreatedAt", api_detail::seconds(i.created_ms)}};
                    if (!i.pcr13.empty()) {
                        o["Pcr13"] = api_detail::hex(i.pcr13);
                    }
                    if (!i.descriptor.empty()) {
                        o["Descriptor"] = api_detail::hex(i.descriptor);
                    }
                    if (!i.profile_sha256.empty()) {
                        o["ProfileSha256"] = api_detail::hex(i.profile_sha256);
                    }
                    if (!i.storage_vm_descriptor.empty()) {
                        o["StorageVmDescriptor"] = api_detail::hex(i.storage_vm_descriptor);
                    }
                    out.push_back(std::move(o));
                }
            })) {
            return error(503, "ServiceUnavailableException", "the registry is unreachable");
        }
        return ok({{"Images", std::move(out)}});
    }

    [[nodiscard]] auto put_boot_node(call& c) -> api_response {
        put_boot_node_command op;
        op.id = c.in.string("BootNodeId");
        auto fp = api_detail::unhex(c.in.string("CertificateFingerprint"));
        op.address = c.in.string("Address", false);
        if (auto e = c.in.finish(); !e.empty()) {
            return invalid(e);
        }
        if (!fp) {
            return invalid("CertificateFingerprint is a SHA-256 in hex");
        }
        op.certificate_fingerprint = std::move(*fp);
        return commit(c, std::move(op), "", [](const registry_result& r) {
            return boost::json::object{{"Version", r.version}, {"Existing", r.existing}};
        });
    }

    [[nodiscard]] auto describe_boot_nodes(call& c) -> api_response {
        if (auto e = c.in.finish(); !e.empty()) {
            return invalid(e);
        }
        boost::json::array out;
        if (!_registry.read([&](const registry_state_machine<>& sm) {
                for (const auto& [id, b] : sm.boot_nodes()) {
                    std::size_t assigned = 0;
                    for (const auto& [hid, h] : sm.hosts()) {
                        assigned += h.state != host_state::retired && h.boot_node == id ? 1 : 0;
                    }
                    out.push_back(boost::json::object{
                        {"BootNodeId", id},
                        {"CertificateFingerprint", api_detail::hex(b.certificate_fingerprint)},
                        {"Address", b.address},
                        {"Version", b.version},
                        {"AssignedHosts", assigned},
                        {"RegisteredAt", api_detail::seconds(b.registered_ms)},
                        {"LastSeenAt", api_detail::seconds(b.last_seen_ms)}});
                }
            })) {
            return error(503, "ServiceUnavailableException", "the registry is unreachable");
        }
        return ok({{"BootNodes", std::move(out)}});
    }

    [[nodiscard]] auto describe_unclaimed(call& c) -> api_response {
        if (auto e = c.in.finish(); !e.empty()) {
            return invalid(e);
        }
        boost::json::array out;
        if (!_registry.read([&](const registry_state_machine<>& sm) {
                for (const auto& [mac, u] : sm.unclaimed()) {
                    boost::json::array macs;
                    for (const auto& m : u.macs) {
                        macs.emplace_back(m);
                    }
                    boost::json::object o{{"Mac", mac},
                                          {"Macs", std::move(macs)},
                                          {"Serial", u.serial},
                                          {"BootNode", u.boot_node},
                                          {"Reports", u.reports},
                                          {"FirstSeenAt", api_detail::seconds(u.first_ms)},
                                          {"LastSeenAt", api_detail::seconds(u.last_ms)}};
                    if (!u.ek_hash.empty()) {
                        o["EkHash"] = api_detail::hex(u.ek_hash);
                    }
                    out.emplace_back(std::move(o));
                }
            })) {
            return error(503, "ServiceUnavailableException", "the registry is unreachable");
        }
        return ok({{"Reports", std::move(out)}});
    }

    [[nodiscard]] auto discard_unclaimed(call& c) -> api_response {
        const auto mac = canonical_mac(c.in.string("Mac"));
        if (auto e = c.in.finish(); !e.empty()) {
            return invalid(e);
        }
        if (!mac) {
            return invalid("Mac is not a MAC address");
        }
        return commit(c, discard_unclaimed_command{.mac = *mac}, "",
                      [](const registry_result&) { return boost::json::object{}; });
    }

    /// `Layout`: `{"ServiceVms": [{"Service", "Drives", "Cpus", "MemoryMiB",
    /// "NetworkFunction"}], "Mixed"}`. The registry checks the rules; this
    /// checks the shape.
    [[nodiscard]] static auto parse_layout(detail::fields& in, service_layout& out) -> std::string {
        const auto* o = in.object("Layout");
        if (o == nullptr) {
            return "Layout must be an object with ServiceVms";
        }
        detail::fields f(*o, "Layout.");
        out = {};
        out.mixed = f.boolean("Mixed", false);
        if (const auto* vms = f.array("ServiceVms")) {
            if (!vms->empty() && !cardless_hosts_built) {
                // hull runs service VMs only beside helm on a cardless host.
                return "Layout.ServiceVms: " + std::string(cardless_hosts_off);
            }
            if (vms->size() > layout_limits::vms) {
                return "a host runs at most one service VM per service";
            }
            for (const auto& v : *vms) {
                if (!v.is_object()) {
                    return "Layout.ServiceVms holds a non-object";
                }
                detail::fields vf(v.as_object(), "Layout.ServiceVms[].");
                service_vm vm;
                const auto service = parse_service_kind(vf.string("Service"));
                if (const auto* drives = vf.array("Drives")) {
                    if (drives->size() > layout_limits::drives) {
                        return "a service VM names at most " +
                               std::to_string(layout_limits::drives) + " drives";
                    }
                    for (const auto& d : *drives) {
                        if (!d.is_string()) {
                            return "Layout.ServiceVms[].Drives holds a non-string";
                        }
                        vm.drives.emplace_back(d.as_string());
                    }
                }
                vm.cpus = vf.string("Cpus");
                vm.memory_mib = vf.u64("MemoryMiB");
                vm.net = vf.string("NetworkFunction");
                if (auto e = vf.finish(); !e.empty()) {
                    return e;
                }
                if (!service) {
                    return "Layout.ServiceVms[].Service is not khold or s3_storage";
                }
                vm.service = *service;
                out.vms.push_back(std::move(vm));
            }
        }
        return f.finish();
    }

    [[nodiscard]] auto update_host_layout(call& c) -> api_response {
        std::optional<api_response> failure;
        const auto id = host_id(c, failure);
        if (failure) {
            return *failure;
        }
        update_host_command op{.host_id = id};
        op.expected_version = c.in.has("ExpectedVersion") ? c.in.u64("ExpectedVersion") : 0;
        service_layout layout;
        if (auto e = parse_layout(c.in, layout); !e.empty()) {
            return invalid(e);
        }
        op.layout = std::move(layout);
        if (auto e = c.in.finish(); !e.empty()) {
            return invalid(e);
        }
        return commit(c, std::move(op), "", host_answer);
    }

    /// ProvisionHost with an optional layout: the layout first, then the
    /// goal, each under its own derivative of the token, as ReprovisionHost.
    [[nodiscard]] auto provision(call& c) -> api_response {
        if (!c.in.has("Layout")) {
            return set_goal(c, host_goal::in_service);
        }
        std::optional<api_response> failure;
        const auto id = host_id(c, failure);
        if (failure) {
            return *failure;
        }
        // Setting the layout is UpdateHostLayout's right too.
        aws_auth::authz_request r;
        r.action = std::string(api_service) + ":UpdateHostLayout";
        r.resource = arn(c, id);
        r.region = _config.region;
        if (!_auth.authorize(c.who, r).allowed) {
            return error(403, "AccessDeniedException",
                         "User: " + c.who.arn + " is not authorized to perform: " + r.action +
                             " on resource: " + r.resource);
        }
        service_layout layout;
        if (auto e = parse_layout(c.in, layout); !e.empty()) {
            return invalid(e);
        }
        const auto expected = c.in.has("ExpectedVersion") ? c.in.u64("ExpectedVersion") : 0;
        if (auto e = c.in.finish(); !e.empty()) {
            return invalid(e);
        }
        update_host_command u{.host_id = id, .expected_version = expected};
        u.layout = std::move(layout);
        auto res = commit(c, std::move(u), ":l", host_answer);
        if (res.status != 200) {
            return res;
        }
        return commit(c, set_goal_command{.host_id = id, .goal = host_goal::in_service}, ":g",
                      host_answer);
    }

    /// SetHostPowerOn (az-cold-start task 2): `Tier` 0-3, `PowerDomain`
    /// (empty: the rack's), `InrushWatts`; an absent field is left alone.
    [[nodiscard]] auto set_host_power_on(call& c) -> api_response {
        std::optional<api_response> failure;
        const auto id = host_id(c, failure);
        if (failure) {
            return *failure;
        }
        set_power_on_command op{.host_id = id};
        op.expected_version = c.in.has("ExpectedVersion") ? c.in.u64("ExpectedVersion") : 0;
        if (c.in.has("Tier")) {
            const auto t = c.in.u64("Tier");
            if (t > max_power_on_tier) {
                return invalid("Tier is 0 to 3");
            }
            op.tier = static_cast<std::uint8_t>(t);
        }
        if (c.in.has("PowerDomain")) {
            op.power_domain = c.in.string("PowerDomain");
        }
        if (c.in.has("InrushWatts")) {
            const auto w = c.in.u64("InrushWatts");
            if (w > max_inrush_w) {
                return invalid("InrushWatts is at most 1000000");
            }
            op.inrush_w = static_cast<std::uint32_t>(w);
        }
        if (auto e = c.in.finish(); !e.empty()) {
            return invalid(e);
        }
        return commit(c, std::move(op), "", host_answer);
    }

    /// PutPowerDomain (task 2, Requirement 5.5): `BudgetWatts` (0 for
    /// none) and `HostsPerSlot` (0 for the default 4).
    [[nodiscard]] auto put_power_domain(call& c) -> api_response {
        put_power_domain_command op;
        op.id = c.in.string("PowerDomainId");
        op.expected_version = c.in.has("ExpectedVersion") ? c.in.u64("ExpectedVersion") : 0;
        const auto budget = c.in.has("BudgetWatts") ? c.in.u64("BudgetWatts") : 0;
        const auto per_slot = c.in.has("HostsPerSlot") ? c.in.u64("HostsPerSlot") : 0;
        if (auto e = c.in.finish(); !e.empty()) {
            return invalid(e);
        }
        if (budget > 0xFFFF'FFFFULL) {
            return invalid("BudgetWatts is at most 4294967295");
        }
        if (per_slot > max_hosts_per_slot) {
            return invalid("HostsPerSlot is at most 1024");
        }
        op.budget_w = static_cast<std::uint32_t>(budget);
        op.hosts_per_slot = static_cast<std::uint32_t>(per_slot);
        auto pid = op.id;
        return commit(c, std::move(op), "", [&](const registry_result& r) {
            return boost::json::object{
                {"PowerDomainId", pid}, {"Version", r.version}, {"Existing", r.existing}};
        });
    }

    /// DescribePowerDomains: every record, and every domain hosts name
    /// without one (no budget, the default slot size), with its host and
    /// slot counts.
    [[nodiscard]] auto describe_power_domains(call& c) -> api_response {
        if (auto e = c.in.finish(); !e.empty()) {
            return invalid(e);
        }
        boost::json::array out;
        if (!_registry.read([&](const registry_state_machine<>& sm) {
                std::map<std::string, std::pair<std::size_t, std::uint32_t>> use;
                for (const auto& [id, rec] : sm.power_domains()) {
                    use[id];
                }
                for (const auto& [id, h] : sm.hosts()) {
                    const auto slot = sm.power_on_slot(id);
                    if (!slot) {
                        continue;
                    }
                    auto& u = use[sm.effective_power_domain(h)];
                    ++u.first;
                    u.second = std::max(u.second, *slot + 1);
                }
                for (const auto& [id, u] : use) {
                    const auto* rec = sm.power_domain(id);
                    const power_domain_record none{.id = id};
                    out.emplace_back(api_detail::power_domain_json(rec != nullptr ? *rec : none,
                                                                   u.first, u.second));
                }
            })) {
            return error(503, "ServiceUnavailableException", "the registry is unreachable");
        }
        return ok({{"PowerDomains", std::move(out)}});
    }

    /// BeginRecovery (az-cold-start task 12, Requirement 7.1): a drill.
    /// `DurationSeconds` (default 1800, at most 86400) is how long it
    /// lasts at most. Nothing while recovery mode holds.
    [[nodiscard]] auto begin_recovery(call& c) -> api_response {
        const auto seconds = c.in.has("DurationSeconds") ? c.in.u64("DurationSeconds") : 1800;
        if (auto e = c.in.finish(); !e.empty()) {
            return invalid(e);
        }
        if (seconds == 0 || seconds > static_cast<std::uint64_t>(max_recovery_ms / 1000)) {
            return invalid("DurationSeconds is 1 to 86400");
        }
        return commit(
            c,
            begin_recovery_command{.entry = raft::recovery_entry::operator_drill,
                                   .max_duration_ms = static_cast<std::int64_t>(seconds) * 1000},
            "", [&](const registry_result& r) {
                return boost::json::object{{"Version", r.version}, {"Existing", r.existing}};
            });
    }

    /// EndRecovery (Requirement 7.4): ends it now; the in-service hosts
    /// that have not reported since it began are recorded as still silent.
    [[nodiscard]] auto end_recovery(call& c) -> api_response {
        if (auto e = c.in.finish(); !e.empty()) {
            return invalid(e);
        }
        end_recovery_command op{.exit = raft::recovery_exit::operator_ended};
        if (!_registry.read([&](const registry_state_machine<>& sm) {
                for (const auto& [id, h] : sm.hosts()) {
                    if (h.state == host_state::in_service &&
                        !host_reported_since(h, sm.recovery().began_ms)) {
                        op.still_silent.push_back(id);
                    }
                }
            })) {
            return error(503, "ServiceUnavailableException", "the registry is unreachable");
        }
        return commit(c, std::move(op), "", [&](const registry_result& r) {
            return boost::json::object{{"Version", r.version}, {"Existing", r.existing}};
        });
    }

    /// DescribeRecovery (Requirement 7.5): whether recovery mode holds,
    /// why, how many in-service hosts have reported, and how the last one
    /// ended with the hosts still silent then, those that wait for an
    /// enrollment window (Requirement 9.3) apart.
    [[nodiscard]] auto describe_recovery(call& c) -> api_response {
        if (auto e = c.in.finish(); !e.empty()) {
            return invalid(e);
        }
        boost::json::object out;
        if (!_registry.read([&](const registry_state_machine<>& sm) {
                const auto& rv = sm.recovery();
                std::size_t in_service = 0;
                std::size_t reported = 0;
                for (const auto& [id, h] : sm.hosts()) {
                    if (h.state == host_state::in_service) {
                        ++in_service;
                        reported += rv.active && host_reported_since(h, rv.began_ms) ? 1 : 0;
                    }
                }
                auto ids = [](const std::vector<std::uint64_t>& v) {
                    boost::json::array a;
                    for (const auto id : v) {
                        a.emplace_back(id);
                    }
                    return a;
                };
                out = {{"Active", rv.active}, {"InService", in_service}, {"Version", rv.version}};
                if (rv.active) {
                    out["Entry"] = raft::to_string(rv.entry);
                    out["BeganAt"] = api_detail::seconds(rv.began_ms);
                    out["EndsBy"] = api_detail::seconds(rv.ends_by_ms);
                    out["Reported"] = reported;
                }
                if (rv.exit) {
                    out["LastExit"] = raft::to_string(*rv.exit);
                    out["EndedAt"] = api_detail::seconds(rv.ended_ms);
                    out["StillSilent"] = ids(rv.still_silent);
                    out["AwaitingEnrollmentWindow"] = ids(rv.window_hosts);
                }
            })) {
            return error(503, "ServiceUnavailableException", "the registry is unreachable");
        }
        return ok(out);
    }

    [[nodiscard]] auto register_rack(call& c) -> api_response {
        register_rack_command op;
        op.id = c.in.string("RackId");
        op.spine = c.in.string("Spine", false);
        op.power_domain = c.in.string("PowerDomain", false);
        if (auto e = c.in.finish(); !e.empty()) {
            return invalid(e);
        }
        auto id = op.id;
        return commit(c, std::move(op), "", [&](const registry_result& r) {
            return boost::json::object{
                {"RackId", id}, {"Version", r.version}, {"Existing", r.existing}};
        });
    }

    [[nodiscard]] auto update_rack(call& c) -> api_response {
        update_rack_command op;
        op.id = c.in.string("RackId");
        op.expected_version = c.in.has("ExpectedVersion") ? c.in.u64("ExpectedVersion") : 0;
        if (c.in.has("Spine")) {
            op.spine = c.in.string("Spine");
        }
        if (c.in.has("PowerDomain")) {
            op.power_domain = c.in.string("PowerDomain");
        }
        if (auto e = c.in.finish(); !e.empty()) {
            return invalid(e);
        }
        auto id = op.id;
        return commit(c, std::move(op), "", [&](const registry_result& r) {
            return boost::json::object{{"RackId", id}, {"Version", r.version}};
        });
    }

    /// VerifyRegionCutover (task 14a-2, Requirement 14.3): before a
    /// region's link is cut, every host it keeps must be enrolled and
    /// renewing against the region's own CA, whose public key's SHA-256 is
    /// `IssuerKeySha256`. Answers `Ready` and each host that is not: one
    /// with no certificate, or one from another CA (or none recorded).
    /// Retired and lost hosts are not counted.
    [[nodiscard]] auto verify_region_cutover(call& c) -> api_response {
        const auto want_hex = c.in.string("IssuerKeySha256");
        if (auto e = c.in.finish(); !e.empty()) {
            return invalid(e);
        }
        const auto want = api_detail::unhex(want_hex);
        if (!want || want->size() != 32) {
            return invalid("IssuerKeySha256 is not 64 hex digits");
        }
        boost::json::array hosts;
        std::size_t counted = 0;
        if (!_registry.read([&](const registry_state_machine<>& sm) {
                for (const auto& [id, h] : sm.hosts()) {
                    if (h.state == host_state::retired || h.state == host_state::lost) {
                        continue;
                    }
                    ++counted;
                    std::string why;
                    if (h.certificate_serial.empty()) {
                        why = "not enrolled";
                    } else if (h.certificate_issuer != *want) {
                        why = h.certificate_issuer.empty()
                                  ? "certificate issuer not recorded; renew first"
                                  : "certificate from another CA";
                    } else {
                        continue;
                    }
                    boost::json::object o{
                        {"HostId", id}, {"State", to_string(h.state)}, {"Reason", why}};
                    if (!h.certificate_issuer.empty()) {
                        o["CertificateIssuer"] = api_detail::hex(h.certificate_issuer);
                    }
                    hosts.emplace_back(std::move(o));
                }
            })) {
            return error(503, "ServiceUnavailableException", "the registry is unreachable");
        }
        const bool ready = hosts.empty();
        return ok(
            {{"Ready", ready}, {"HostsCounted", counted}, {"HostsNotReady", std::move(hosts)}});
    }

    [[nodiscard]] auto describe_racks(call& c) -> api_response {
        std::set<std::string> ids;
        if (c.in.has("RackIds")) {
            if (const auto* a = c.in.array("RackIds")) {
                for (const auto& v : *a) {
                    if (!v.is_string()) {
                        return invalid("RackIds holds something other than a rack id");
                    }
                    ids.emplace(v.as_string());
                }
            }
        }
        if (auto e = c.in.finish(); !e.empty()) {
            return invalid(e);
        }
        boost::json::array out;
        if (!_registry.read([&](const registry_state_machine<>& sm) {
                for (const auto& [id, rk] : sm.racks()) {
                    if (!ids.empty() && !ids.contains(id)) {
                        continue;
                    }
                    std::size_t hosts = 0;
                    for (const auto& [hid, h] : sm.hosts()) {
                        hosts += h.state != host_state::retired && h.rack == id ? 1 : 0;
                    }
                    out.emplace_back(api_detail::rack_json(rk, hosts));
                }
            })) {
            return error(503, "ServiceUnavailableException", "the registry is unreachable");
        }
        return ok({{"Racks", std::move(out)}});
    }

    // ---- the registry group's members (task 14a) ---------------------------

    [[nodiscard]] auto no_membership() -> api_response {
        return error(400, "ValidationException",
                     "the registry's members change only through a data member's API, not a "
                     "front end apart from data");
    }

    [[nodiscard]] auto change_member(call& c, bool add) -> api_response {
        const auto id = c.in.string("NodeId");
        if (auto e = c.in.finish(); !e.empty()) {
            return invalid(e);
        }
        if (id.empty() || id.size() > 64) {
            return invalid("NodeId is a member's KYTHIRA_NODE_ID");
        }
        if (_membership == nullptr) {
            return no_membership();
        }
        const auto f = add ? _membership->add_voter(id) : _membership->remove_voter(id);
        if (f) {
            return error(f->status,
                         f->status == 409 ? "ConflictException" : "ServiceUnavailableException",
                         f->message);
        }
        return describe_members(c);
    }

    [[nodiscard]] auto describe_members(call& c) -> api_response {
        if (auto e = c.in.finish(); !e.empty()) {
            return invalid(e);
        }
        if (_membership == nullptr) {
            return no_membership();
        }
        const auto v = _membership->describe();
        if (!v) {
            return error(503, "ServiceUnavailableException",
                         "this member no longer leads the registry; retry");
        }
        boost::json::array members;
        for (const auto& m : v->members) {
            boost::json::object o{{"NodeId", m.node_id}, {"Voter", m.voter}};
            if (m.match_index) {
                o["MatchIndex"] = *m.match_index;
            }
            members.push_back(std::move(o));
        }
        return ok({{"Members", std::move(members)},
                   {"Leader", v->leader},
                   {"CommitIndex", v->commit_index},
                   {"Changing", v->changing}});
    }

    Authorizer& _auth;
    registry_access& _registry;
    credential_sealer* _sealer;
    metal_api_config _config;
    registry_membership* _membership = nullptr;
};

}  // namespace kythira::metal
