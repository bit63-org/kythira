// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file boot_uplink_wire.hpp
/// @brief A boot node apart from the data layer: the uplink over mutual
///        TLS, the encrypted last-copy cache and the S3 image cache
///        (.kiro/specs/metal-host-lifecycle/ task 5b, Requirements 4.4,
///        4.5, 14.5 and 15.2).
///
/// The boot layer is stateless and sits on the hosts' LAN; it dials out to
/// the data layer (Requirement 4.5), so the LAN needs no inbound port. Two
/// calls, each over mutual TLS with the boot node's certificate, whose
/// public key's SHA-256 the operator registered (`PutBootNode`):
///
/// | Call | Body | Answer |
/// |---|---|---|
/// | `GET /kythira-metal/v1/boot/snapshot` | none | the boot snapshot's bytes
/// (`encode_boot_snapshot`) | | `POST /kythira-metal/v1/boot/discovery` | a discovery report
/// (discovery.hpp) | `{"Outcome", "HostId", "Detail"}`; 503 when it did not commit |
/// | `GET /kythira-metal/v1/boot/power-steps` | none | `{"Steps": [...]}`, the
/// caller's hosts with a power step to act on (`encode_power_steps`) |
/// | `POST /kythira-metal/v1/boot/power` | `{"HostId", "Seq", "Phase",
/// "Detail"}` | the registry result's bytes (`encode_result`); 503 when it
/// did not commit |
/// | `GET /kythira-metal/v1/boot/power-policies` | none | `{"Policies":
/// [...]}`, the BMC calls the caller owes its hosts' power-on policies
/// (`encode_power_policies`, az-cold-start task 2b) |
/// | `POST /kythira-metal/v1/boot/power-policy` | `{"HostId", "Restore",
/// "DelaySeconds", "Held", "Error"}` | the registry result's bytes; 503
/// when it did not commit |
/// | `POST /kythira-metal/v1/boot/checks` | a host's signed self-check
/// report (host_checks_wire.hpp) | `{"Outcome", "Detail"}`; 403 for a
/// report that does not verify or a host not the caller's |
/// | `POST /kythira-metal/v1/boot/enroll/begin`, `/finish` | a host's
/// enrollment step (enrollment_json.hpp, task 8b) | the challenge or the
/// certificate, or `{"error", "message"}`; 403 for a host not the caller's,
/// 501 where the data layer has no CA |
///
/// The last two carry the boot agent's power steps (workflow.hpp), so a
/// boot node apart from the data layer drives its hosts' power itself
/// (Requirement 15.2). A power report is accepted only for a host of the
/// caller's: one boot node cannot finish another's step.
///
/// The data layer knows the caller only by its certificate: a key no boot
/// node was registered with gets 403, and the snapshot is always the
/// caller's own, so one boot node never sees another's hosts. A snapshot
/// fetch records the boot node as seen, at most once a minute, so a boot
/// node polling every few seconds costs the Raft log nothing.
///
/// **The last copy** (Requirement 14.5). Every snapshot a boot node takes is
/// written to disk sealed with AES-256-GCM under a key of the boot node's
/// own (a file only it reads), with its id as associated data, and read
/// back at start, so a boot node restarted while the data layer is down
/// still answers the hosts in service and changes nothing. The snapshot
/// holds what provisioning files say (including the wipe token of a host
/// being wiped), which is why it is not left on disk in the clear.
///
/// **The image cache** (Requirement 4.4). Image bytes come from Kythira S3
/// and are kept on the boot node by digest: a miss fetches the object,
/// checks its SHA-256 against the image record, and only then moves it
/// into the store, so a wrong or truncated object is never served.

#include <kythira/metal/boot_layer.hpp>
#include <kythira/metal/discovery.hpp>
#include <kythira/metal/enrollment_json.hpp>
#include <kythira/metal/registry.hpp>
#include <kythira/metal/workflow.hpp>

#include <openssl/evp.h>
#include <openssl/rand.h>

#include <boost/json.hpp>

#include <cstdint>
#include <exception>
#include <filesystem>
#include <fstream>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace kythira::metal {

inline constexpr std::string_view boot_snapshot_path = "/kythira-metal/v1/boot/snapshot";
inline constexpr std::string_view boot_discovery_path = "/kythira-metal/v1/boot/discovery";
inline constexpr std::string_view boot_power_steps_path = "/kythira-metal/v1/boot/power-steps";
inline constexpr std::string_view boot_power_path = "/kythira-metal/v1/boot/power";
inline constexpr std::string_view boot_power_policies_path =
    "/kythira-metal/v1/boot/power-policies";
inline constexpr std::string_view boot_power_policy_path = "/kythira-metal/v1/boot/power-policy";
inline constexpr std::string_view boot_checks_path = "/kythira-metal/v1/boot/checks";
/// A wipe image's report, relayed (task 12b).
inline constexpr std::string_view boot_wipe_path = "/kythira-metal/v1/boot/wipe";
/// A host's enrollment steps, relayed (task 8b).
inline constexpr std::string_view boot_enroll_begin_path = "/kythira-metal/v1/boot/enroll/begin";
inline constexpr std::string_view boot_enroll_finish_path = "/kythira-metal/v1/boot/enroll/finish";
/// A host's enrollment through a window, relayed (task 21b).
inline constexpr std::string_view boot_enroll_window_path = "/kythira-metal/v1/boot/enroll/window";
/// The most power steps, and the largest body, one answer carries.
inline constexpr std::size_t max_power_steps = 4096;
inline constexpr std::size_t max_power_steps_body = std::size_t{48} << 20U;

// ---- discovery answers -------------------------------------------------------------

[[nodiscard]] inline auto encode_discovery_answer(const discovery_answer& a) -> std::string {
    return boost::json::serialize(boost::json::object{
        {"Outcome", to_string(a.outcome)}, {"HostId", a.host_id}, {"Detail", a.detail}});
}

[[nodiscard]] inline auto decode_discovery_answer(std::string_view body)
    -> tpm2::decoded<discovery_answer> {
    using result = tpm2::decoded<discovery_answer>;
    auto o = detail::parse_object(body);
    if (!o) {
        return result::fail(o.error());
    }
    detail::fields f(*o, "");
    discovery_answer a;
    const auto outcome = f.string("Outcome");
    a.host_id = f.u64("HostId");
    a.detail = f.string("Detail", false);
    if (auto e = f.finish(); !e.empty()) {
        return result::fail(e);
    }
    for (const auto o2 : {discovery_outcome::unclaimed, discovery_outcome::discovered,
                          discovery_outcome::known, discovery_outcome::not_assigned,
                          discovery_outcome::mismatch, discovery_outcome::refused}) {
        if (to_string(o2) == outcome) {
            a.outcome = o2;
            return a;
        }
    }
    return result::fail("Outcome is not a discovery outcome");
}

// ---- power steps -------------------------------------------------------------------

/// The hosts with a power step, as a boot agent needs them: the step, the
/// state entry it belongs to and the power settings, nothing else.
[[nodiscard]] inline auto encode_power_steps(const std::vector<host_record>& hosts) -> std::string {
    boost::json::array steps;
    for (const auto& h : hosts) {
        steps.push_back(
            boost::json::object{{"HostId", h.host_id},
                                {"State", static_cast<std::uint64_t>(h.state)},
                                {"StateEntered", h.state_entered},
                                {"Seq", h.step.seq},
                                {"Kind", static_cast<std::uint64_t>(h.step.kind)},
                                {"Status", static_cast<std::uint64_t>(h.step.status)},
                                {"Driver", static_cast<std::uint64_t>(h.power.driver)},
                                {"Address", h.power.address},
                                {"Credentials", base64_encode(h.power.credentials)},
                                {"CertificatePin", base64_encode(h.power.certificate_pin)},
                                {"BootNode", h.boot_node}});
    }
    return boost::json::serialize(boost::json::object{{"Steps", std::move(steps)}});
}

/// The power steps of `encode_power_steps`, strictly: every one must still
/// want power (`wants_power`), so an answer cannot make a boot node act on
/// a step that is done.
[[nodiscard]] inline auto decode_power_steps(std::string_view body)
    -> tpm2::decoded<std::vector<host_record>> {
    using result = tpm2::decoded<std::vector<host_record>>;
    if (body.size() > max_power_steps_body) {
        return result::fail("the power steps are too large");
    }
    boost::system::error_code ec;
    auto v = boost::json::parse(body, ec);
    if (ec || !v.is_object()) {
        return result::fail("the power steps are not a JSON object");
    }
    detail::fields top(v.as_object(), "");
    const auto* list = top.array("Steps");
    if (auto e = top.finish(); !e.empty()) {
        return result::fail(e);
    }
    if (list->size() > max_power_steps) {
        return result::fail("too many power steps");
    }
    const auto small = [](std::uint64_t n, std::uint8_t first, std::uint8_t last) {
        return n >= first && n <= last;
    };
    std::vector<host_record> out;
    for (std::size_t i = 0; i < list->size(); ++i) {
        const auto& item = (*list)[i];
        if (!item.is_object()) {
            return result::fail("Steps[" + std::to_string(i) + "] is not an object");
        }
        detail::fields f(item.as_object(), "Steps[" + std::to_string(i) + "].");
        host_record h;
        h.host_id = f.u64("HostId");
        const auto state = f.u64("State");
        h.state_entered = f.u64("StateEntered");
        h.step.seq = f.u64("Seq");
        const auto kind = f.u64("Kind");
        const auto status = f.u64("Status");
        const auto driver = f.u64("Driver");
        h.power.address = f.string("Address", false);
        h.power.credentials = f.b64("Credentials", false);
        h.power.certificate_pin = f.b64("CertificatePin", false);
        h.boot_node = f.string("BootNode");
        if (auto e = f.finish(); !e.empty()) {
            return result::fail(e);
        }
        if (!small(state, first_host_state, last_host_state) || !small(kind, 1, last_step_kind) ||
            !small(status, static_cast<std::uint8_t>(step_status::pending),
                   static_cast<std::uint8_t>(step_status::failed)) ||
            !small(driver, static_cast<std::uint8_t>(power_driver::helm),
                   static_cast<std::uint8_t>(power_driver::simulated))) {
            return result::fail("Steps[" + std::to_string(i) + "] has a value out of range");
        }
        if (h.power.address.size() > registry_limits::text ||
            h.power.credentials.size() > registry_limits::credentials ||
            h.power.certificate_pin.size() > registry_limits::hash ||
            h.boot_node.size() > registry_limits::name) {
            return result::fail("Steps[" + std::to_string(i) + "] has a field too long");
        }
        h.state = static_cast<host_state>(state);
        h.step.kind = static_cast<step_kind>(kind);
        h.step.status = static_cast<step_status>(status);
        h.step.state = h.state;
        h.step.state_entered = h.state_entered;
        h.power.driver = static_cast<power_driver>(driver);
        if (!wants_power(h)) {
            return result::fail("Steps[" + std::to_string(i) + "] does not want power");
        }
        out.push_back(std::move(h));
    }
    return out;
}

[[nodiscard]] inline auto encode_power_report(const step_power_command& c) -> std::string {
    return boost::json::serialize(
        boost::json::object{{"HostId", c.host_id},
                            {"Seq", c.seq},
                            {"Phase", static_cast<std::uint64_t>(c.phase)},
                            {"Detail", c.detail}});
}

[[nodiscard]] inline auto decode_power_report(std::string_view body)
    -> tpm2::decoded<step_power_command> {
    using result = tpm2::decoded<step_power_command>;
    auto o = detail::parse_object(body);
    if (!o) {
        return result::fail(o.error());
    }
    detail::fields f(*o, "");
    step_power_command c;
    c.host_id = f.u64("HostId");
    c.seq = f.u64("Seq");
    const auto phase = f.u64("Phase");
    c.detail = f.string("Detail", false);
    if (auto e = f.finish(); !e.empty()) {
        return result::fail(e);
    }
    if (phase < static_cast<std::uint8_t>(power_phase::started) ||
        phase > static_cast<std::uint8_t>(power_phase::failed)) {
        return result::fail("Phase is not a power phase");
    }
    if (c.detail.size() > registry_limits::reason) {
        return result::fail("Detail is too long");
    }
    c.phase = static_cast<power_phase>(phase);
    return c;
}

// ---- power-on policies (az-cold-start task 2b) -------------------------------------

namespace uplink_detail {

[[nodiscard]] inline auto restore_named(std::string_view n) -> std::optional<power_restore> {
    for (const auto r :
         {power_restore::always_on, power_restore::always_off, power_restore::last_state}) {
        if (to_string(r) == n) {
            return r;
        }
    }
    return std::nullopt;
}

}  // namespace uplink_detail

/// The BMC calls a boot node owes, as its agent needs them: the host's
/// id, state and power settings, the policy, and whether to set it or
/// only read it.
[[nodiscard]] inline auto encode_power_policies(const std::vector<power_policy_task>& tasks)
    -> std::string {
    boost::json::array out;
    for (const auto& t : tasks) {
        const auto& h = t.host;
        out.push_back(
            boost::json::object{{"HostId", h.host_id},
                                {"State", static_cast<std::uint64_t>(h.state)},
                                {"Driver", static_cast<std::uint64_t>(h.power.driver)},
                                {"Address", h.power.address},
                                {"Credentials", base64_encode(h.power.credentials)},
                                {"CertificatePin", base64_encode(h.power.certificate_pin)},
                                {"BootNode", h.boot_node},
                                {"Tier", h.power_on.tier},
                                {"Restore", to_string(t.want.restore)},
                                {"DelaySeconds", t.want.delay_s},
                                {"Apply", t.apply}});
    }
    return boost::json::serialize(boost::json::object{{"Policies", std::move(out)}});
}

/// The tasks of `encode_power_policies`, strictly: at most
/// `power_policies_per_pass`, every field present and in range, and no
/// task for the manual driver, which has nothing to call.
[[nodiscard]] inline auto decode_power_policies(std::string_view body)
    -> tpm2::decoded<std::vector<power_policy_task>> {
    using result = tpm2::decoded<std::vector<power_policy_task>>;
    if (body.size() > max_power_steps_body) {
        return result::fail("the power policies are too large");
    }
    auto o = detail::parse_object(body);
    if (!o) {
        return result::fail(o.error());
    }
    detail::fields top(*o, "");
    const auto* list = top.array("Policies");
    if (auto e = top.finish(); !e.empty()) {
        return result::fail(e);
    }
    if (list->size() > power_policies_per_pass) {
        return result::fail("too many power policies");
    }
    std::vector<power_policy_task> out;
    for (std::size_t i = 0; i < list->size(); ++i) {
        const auto& item = (*list)[i];
        const auto at = "Policies[" + std::to_string(i) + "]";
        if (!item.is_object()) {
            return result::fail(at + " is not an object");
        }
        detail::fields f(item.as_object(), at + ".");
        power_policy_task t;
        t.host.host_id = f.u64("HostId");
        const auto state = f.u64("State");
        const auto driver = f.u64("Driver");
        t.host.power.address = f.string("Address", false);
        t.host.power.credentials = f.b64("Credentials", false);
        t.host.power.certificate_pin = f.b64("CertificatePin", false);
        t.host.boot_node = f.string("BootNode");
        const auto tier = f.u64("Tier");
        const auto restore = uplink_detail::restore_named(f.string("Restore"));
        const auto delay = f.u64("DelaySeconds");
        t.apply = f.boolean("Apply");
        if (auto e = f.finish(); !e.empty()) {
            return result::fail(e);
        }
        if (state < first_host_state || state > last_host_state ||
            driver < static_cast<std::uint8_t>(power_driver::helm) ||
            driver > static_cast<std::uint8_t>(power_driver::simulated) || !restore ||
            delay > 0xFFFF'FFFFULL || tier > max_power_on_tier) {
            return result::fail(at + " has a value out of range");
        }
        if (t.host.power.address.size() > registry_limits::text ||
            t.host.power.credentials.size() > registry_limits::credentials ||
            t.host.power.certificate_pin.size() > registry_limits::hash ||
            t.host.boot_node.size() > registry_limits::name) {
            return result::fail(at + " has a field too long");
        }
        t.host.state = static_cast<host_state>(state);
        t.host.power.driver = static_cast<power_driver>(driver);
        t.host.power_on.tier = static_cast<std::uint8_t>(tier);
        if (t.host.power.driver == power_driver::manual) {
            return result::fail(at + " names the manual driver, which keeps no policy");
        }
        t.want = {.restore = *restore, .delay_s = static_cast<std::uint32_t>(delay)};
        out.push_back(std::move(t));
    }
    return out;
}

[[nodiscard]] inline auto encode_power_policy_report(const report_power_policy_command& c)
    -> std::string {
    boost::json::object o{{"HostId", c.host_id},
                          {"Restore", to_string(c.policy.restore)},
                          {"DelaySeconds", c.policy.delay_s},
                          {"Error", c.error}};
    if (c.state) {
        boost::json::object held;
        if (c.state->restore) {
            held["Restore"] = to_string(*c.state->restore);
        }
        if (c.state->delay_s) {
            held["DelaySeconds"] = *c.state->delay_s;
        }
        o["Held"] = std::move(held);
    }
    return boost::json::serialize(o);
}

[[nodiscard]] inline auto decode_power_policy_report(std::string_view body)
    -> tpm2::decoded<report_power_policy_command> {
    using result = tpm2::decoded<report_power_policy_command>;
    auto o = detail::parse_object(body);
    if (!o) {
        return result::fail(o.error());
    }
    detail::fields f(*o, "");
    report_power_policy_command c;
    c.host_id = f.u64("HostId");
    const auto restore = uplink_detail::restore_named(f.string("Restore"));
    const auto delay = f.u64("DelaySeconds");
    c.error = f.string("Error", false);
    const auto* held = f.has("Held") ? f.object("Held") : nullptr;
    if (auto e = f.finish(); !e.empty()) {
        return result::fail(e);
    }
    if (!restore || delay > 0xFFFF'FFFFULL) {
        return result::fail("the policy is out of range");
    }
    c.policy = {.restore = *restore, .delay_s = static_cast<std::uint32_t>(delay)};
    if (held != nullptr) {
        detail::fields h(*held, "Held.");
        power_policy_state st;
        if (h.has("Restore")) {
            st.restore = uplink_detail::restore_named(h.string("Restore"));
            if (!st.restore) {
                return result::fail("Held.Restore is not a power-restore setting");
            }
        }
        if (h.has("DelaySeconds")) {
            const auto d = h.u64("DelaySeconds");
            if (d > 0xFFFF'FFFFULL) {
                return result::fail("Held.DelaySeconds is out of range");
            }
            st.delay_s = static_cast<std::uint32_t>(d);
        }
        if (auto e = h.finish(); !e.empty()) {
            return result::fail(e);
        }
        c.state = st;
    }
    if (c.error.size() > registry_limits::reason) {
        return result::fail("Error is too long");
    }
    if (c.error.empty() == !c.state) {
        return result::fail("a report carries what the BMC holds or the error, not both");
    }
    return c;
}

// ---- the data layer's side ---------------------------------------------------------

/// The boot node whose registered certificate fingerprint is `fingerprint`.
[[nodiscard]] inline auto boot_node_for_peer(const registry_state_machine<>& sm,
                                             const bytes& fingerprint)
    -> std::optional<std::string> {
    if (fingerprint.size() != 32) {
        return std::nullopt;
    }
    for (const auto& [id, b] : sm.boot_nodes()) {
        if (b.certificate_fingerprint == fingerprint) {
            return id;
        }
    }
    return std::nullopt;
}

struct boot_uplink_response {
    unsigned status = 200;
    std::string content_type;
    std::string body;
};

/// Serves one uplink call from a boot node whose client certificate's
/// public key hashes to `peer_fingerprint`.
[[nodiscard]] inline auto serve_boot_uplink(registry_access& registry, std::string_view method,
                                            std::string_view path, std::string_view body,
                                            const bytes& peer_fingerprint, std::int64_t now_ms,
                                            const checks_verifier* checks = nullptr,
                                            const enrollment_handler* enroll = nullptr)
    -> boot_uplink_response {
    const auto json_error = [](unsigned status, std::string_view message) {
        return boot_uplink_response{
            .status = status,
            .content_type = "application/json",
            .body = boost::json::serialize(boost::json::object{{"message", message}})};
    };
    std::optional<std::string> node;
    std::int64_t last_seen = 0;
    std::optional<tpm2::decoded<boot_snapshot>> snapshot;
    const bool wants_snapshot = method == "GET" && path == boot_snapshot_path;
    if (!registry.read([&](const registry_state_machine<>& sm) {
            node = boot_node_for_peer(sm, peer_fingerprint);
            if (node) {
                last_seen = sm.boot_node(*node)->last_seen_ms;
                if (wants_snapshot) {
                    snapshot.emplace(build_boot_snapshot(sm, *node));
                }
            }
        })) {
        return json_error(503, "the registry is unreachable");
    }
    if (!node) {
        return json_error(403, "no boot node is registered with this certificate");
    }
    if (wants_snapshot) {
        if (!*snapshot) {
            return json_error(500, snapshot->error());
        }
        if (now_ms - last_seen >= boot_seen_interval_ms) {
            (void)registry.propose({.now_ms = now_ms,
                                    .actor = "boot-node/" + *node,
                                    .op = boot_node_seen_command{.id = *node}});
        }
        const auto bytes = encode_boot_snapshot(snapshot->value());
        return {.status = 200,
                .content_type = "application/octet-stream",
                .body = std::string(reinterpret_cast<const char*>(bytes.data()), bytes.size())};
    }
    if (method == "GET" && path == boot_power_steps_path) {
        auto steps = registry_power_link(registry).power_steps(*node);
        if (!steps) {
            return json_error(503, "the registry is unreachable");
        }
        return {
            .status = 200, .content_type = "application/json", .body = encode_power_steps(*steps)};
    }
    if (method == "POST" && path == boot_power_path) {
        auto report = decode_power_report(body);
        if (!report) {
            return json_error(400, report.error());
        }
        std::optional<std::string> owner;
        if (!registry.read([&](const registry_state_machine<>& sm) {
                if (const auto* h = sm.host(report.value().host_id)) {
                    owner = h->boot_node;
                }
            })) {
            return json_error(503, "the registry is unreachable");
        }
        if (!owner) {
            return json_error(404, "no such host");
        }
        if (*owner != *node) {
            return json_error(403, "the host is not this boot node's");
        }
        auto r = registry_power_link(registry).report_power(now_ms, *node, report.value());
        if (!r) {
            return json_error(503, "the report did not commit; send it again");
        }
        const auto bytes = encode_result(*r);
        return {.status = 200,
                .content_type = "application/octet-stream",
                .body = std::string(reinterpret_cast<const char*>(bytes.data()), bytes.size())};
    }
    if (method == "GET" && path == boot_power_policies_path) {
        auto tasks =
            registry_power_link(registry).power_policies(*node, now_ms, power_policies_per_pass);
        if (!tasks) {
            return json_error(503, "the registry is unreachable");
        }
        return {.status = 200,
                .content_type = "application/json",
                .body = encode_power_policies(*tasks)};
    }
    if (method == "POST" && path == boot_power_policy_path) {
        auto report = decode_power_policy_report(body);
        if (!report) {
            return json_error(400, report.error());
        }
        std::optional<std::string> owner;
        if (!registry.read([&](const registry_state_machine<>& sm) {
                if (const auto* h = sm.host(report.value().host_id)) {
                    owner = h->boot_node;
                }
            })) {
            return json_error(503, "the registry is unreachable");
        }
        if (!owner) {
            return json_error(404, "no such host");
        }
        if (*owner != *node) {
            return json_error(403, "the host is not this boot node's");
        }
        auto r = registry_power_link(registry).report_power_policy(now_ms, *node, report.value());
        if (!r) {
            return json_error(503, "the report did not commit; send it again");
        }
        const auto bytes = encode_result(*r);
        return {.status = 200,
                .content_type = "application/octet-stream",
                .body = std::string(reinterpret_cast<const char*>(bytes.data()), bytes.size())};
    }
    if (method == "POST" && path == boot_discovery_path) {
        auto report = decode_discovery_report(body);
        if (!report) {
            return json_error(400, report.error());
        }
        auto answer = accept_discovery(registry, *node, report.value(), now_ms);
        if (!answer) {
            return json_error(503, "the report did not commit; send it again");
        }
        return {.status = 200,
                .content_type = "application/json",
                .body = encode_discovery_answer(*answer)};
    }
    if (method == "POST" && path == boot_checks_path) {
        if (checks == nullptr) {
            return json_error(501, "this data layer has no CA for host certificates");
        }
        const auto a = accept_checks(registry, *checks, body, node, now_ms);
        return {.status = a.status,
                .content_type = "application/json",
                .body = encode_checks_answer(a)};
    }
    if (method == "POST" && path == boot_wipe_path) {
        const auto a = accept_wipe(registry, body, node, now_ms);
        return {.status = a.status,
                .content_type = "application/json",
                .body = encode_checks_answer(a)};
    }
    if (method == "POST" && (path == boot_enroll_begin_path || path == boot_enroll_finish_path ||
                             path == boot_enroll_window_path)) {
        if (enroll == nullptr || !*enroll) {
            return json_error(501, "this data layer has no CA to issue host certificates with");
        }
        if (body.size() > max_enrollment_body) {
            return json_error(413, "the request is larger than 64 KiB");
        }
        const std::string_view step = path == boot_enroll_begin_path    ? "begin"
                                      : path == boot_enroll_finish_path ? "finish"
                                                                        : "window";
        auto a = (*enroll)(step, body, node, now_ms);
        if (!a) {
            return json_error(503, "the registry is unreachable; send the request again");
        }
        return {
            .status = a->first, .content_type = "application/json", .body = std::move(a->second)};
    }
    return json_error(404, "no such boot uplink call");
}

// ---- the boot node's side ----------------------------------------------------------

/// One request over the boot node's mutual-TLS client: the method, the
/// path and the body; the status and body, or nothing when the exchange
/// failed.
using boot_uplink_transport = std::function<std::optional<std::pair<unsigned, std::string>>(
    std::string_view method, std::string_view path, std::string body)>;

/// The uplink of a boot node apart from the data layer, and its boot
/// agent's power steps.
class remote_uplink final : public boot_uplink, public power_step_link {
public:
    explicit remote_uplink(boot_uplink_transport transport) : _transport(std::move(transport)) {}

    [[nodiscard]] auto snapshot() -> tpm2::decoded<boot_snapshot> override {
        using result = tpm2::decoded<boot_snapshot>;
        const auto r = _transport("GET", boot_snapshot_path, {});
        if (!r) {
            return result::fail("the data layer is unreachable");
        }
        if (r->first != 200) {
            return result::fail("the data layer answered HTTP " + std::to_string(r->first));
        }
        return decode_boot_snapshot(
            std::span(reinterpret_cast<const std::byte*>(r->second.data()), r->second.size()));
    }

    [[nodiscard]] auto discovery(const discovery_report& report)
        -> std::optional<discovery_answer> override {
        const auto r = _transport("POST", boot_discovery_path, encode_discovery_report(report));
        if (!r || r->first != 200) {
            return std::nullopt;
        }
        auto a = decode_discovery_answer(r->second);
        if (!a) {
            return std::nullopt;
        }
        return std::move(a).value();
    }

    [[nodiscard]] auto checks(std::string_view body)
        -> std::optional<std::pair<unsigned, std::string>> override {
        auto r = _transport("POST", boot_checks_path, std::string(body));
        if (!r || r->first == 503) {
            return std::nullopt;
        }
        return r;
    }

    [[nodiscard]] auto wipe(std::string_view body)
        -> std::optional<std::pair<unsigned, std::string>> override {
        auto r = _transport("POST", boot_wipe_path, std::string(body));
        if (!r || r->first == 503) {
            return std::nullopt;
        }
        return r;
    }

    [[nodiscard]] auto enroll(std::string_view step, std::string_view body)
        -> std::optional<std::pair<unsigned, std::string>> override {
        if (step != "begin" && step != "finish" && step != "window") {
            return std::pair{404U, encode_error_reply("bad_request", "no such enrollment step")};
        }
        const auto path = step == "begin"    ? boot_enroll_begin_path
                          : step == "finish" ? boot_enroll_finish_path
                                             : boot_enroll_window_path;
        auto r = _transport("POST", std::string(path), std::string(body));
        if (!r || r->first == 503) {
            return std::nullopt;
        }
        return r;
    }

    /// The caller's own power steps: the data layer knows the boot node by
    /// its certificate, so `boot_node` only filters what came back.
    [[nodiscard]] auto power_steps(const std::string& boot_node)
        -> std::optional<std::vector<host_record>> override {
        const auto r = _transport("GET", boot_power_steps_path, {});
        if (!r || r->first != 200) {
            return std::nullopt;
        }
        auto steps = decode_power_steps(r->second);
        if (!steps) {
            return std::nullopt;
        }
        auto out = std::move(steps).value();
        std::erase_if(out, [&](const host_record& h) { return h.boot_node != boot_node; });
        return out;
    }

    [[nodiscard]] auto report_power(std::int64_t /*now_ms*/, const std::string& /*boot_node*/,
                                    const step_power_command& report)
        -> std::optional<registry_result> override {
        const auto r = _transport("POST", boot_power_path, encode_power_report(report));
        if (!r || r->first != 200) {
            return std::nullopt;
        }
        try {
            return decode_result(
                std::span(reinterpret_cast<const std::byte*>(r->second.data()), r->second.size()));
        } catch (const std::exception&) {
            return std::nullopt;
        }
    }

    [[nodiscard]] auto power_policies(const std::string& boot_node, std::int64_t /*now_ms*/,
                                      std::size_t max)
        -> std::optional<std::vector<power_policy_task>> override {
        const auto r = _transport("GET", boot_power_policies_path, {});
        if (!r || r->first != 200) {
            return std::nullopt;
        }
        auto tasks = decode_power_policies(r->second);
        if (!tasks) {
            return std::nullopt;
        }
        auto out = std::move(tasks).value();
        std::erase_if(out,
                      [&](const power_policy_task& t) { return t.host.boot_node != boot_node; });
        if (out.size() > max) {
            out.resize(max);
        }
        return out;
    }

    [[nodiscard]] auto report_power_policy(std::int64_t /*now_ms*/,
                                           const std::string& /*boot_node*/,
                                           const report_power_policy_command& report)
        -> std::optional<registry_result> override {
        const auto r =
            _transport("POST", boot_power_policy_path, encode_power_policy_report(report));
        if (!r || r->first != 200) {
            return std::nullopt;
        }
        try {
            return decode_result(
                std::span(reinterpret_cast<const std::byte*>(r->second.data()), r->second.size()));
        } catch (const std::exception&) {
            return std::nullopt;
        }
    }

private:
    boot_uplink_transport _transport;
};

// ---- the encrypted last copy -------------------------------------------------------

namespace boot_cache_detail {

inline constexpr std::string_view magic = "KMBC1";
inline constexpr std::size_t nonce_bytes = 12;
inline constexpr std::size_t tag_bytes = 16;

struct cipher_free {
    void operator()(EVP_CIPHER_CTX* c) const noexcept { EVP_CIPHER_CTX_free(c); }
};

/// AES-256-GCM of `in` under `key` with `aad`; encrypts when `seal`, else
/// decrypts and checks the tag (nothing when it does not verify).
[[nodiscard]] inline auto gcm(bool seal, const bytes& key, const bytes& nonce, std::string_view aad,
                              const std::uint8_t* in, std::size_t n, bytes& tag)
    -> std::optional<bytes> {
    std::unique_ptr<EVP_CIPHER_CTX, cipher_free> ctx(EVP_CIPHER_CTX_new());
    int len = 0;
    bytes out(n + 16);
    if (!ctx ||
        EVP_CipherInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr, seal ? 1 : 0) !=
            1 ||
        EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN, static_cast<int>(nonce.size()),
                            nullptr) != 1 ||
        EVP_CipherInit_ex(ctx.get(), nullptr, nullptr, key.data(), nonce.data(), -1) != 1 ||
        EVP_CipherUpdate(ctx.get(), nullptr, &len,
                         reinterpret_cast<const unsigned char*>(aad.data()),
                         static_cast<int>(aad.size())) != 1 ||
        EVP_CipherUpdate(ctx.get(), out.data(), &len, in, static_cast<int>(n)) != 1) {
        return std::nullopt;
    }
    auto total = static_cast<std::size_t>(len);
    if (!seal && EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_TAG, static_cast<int>(tag.size()),
                                     tag.data()) != 1) {
        return std::nullopt;
    }
    if (EVP_CipherFinal_ex(ctx.get(), out.data() + total, &len) != 1) {
        return std::nullopt;
    }
    total += static_cast<std::size_t>(len);
    if (seal) {
        tag.resize(tag_bytes);
        if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_GET_TAG, static_cast<int>(tag_bytes),
                                tag.data()) != 1) {
            return std::nullopt;
        }
    }
    out.resize(total);
    return out;
}

}  // namespace boot_cache_detail

/// The boot node's last copy of its snapshot, sealed on disk.
class boot_snapshot_cache {
public:
    /// `key` is 32 bytes the boot node alone reads; `boot_node_id` binds a
    /// copy to the node that wrote it.
    boot_snapshot_cache(std::filesystem::path file, bytes key, std::string boot_node_id)
        : _file(std::move(file)), _key(std::move(key)), _id(std::move(boot_node_id)) {}

    /// Why this cache cannot be used, or nothing.
    [[nodiscard]] auto fault() const -> std::optional<std::string> {
        if (_key.size() != 32) {
            return "the boot cache key must be 32 bytes";
        }
        return std::nullopt;
    }

    /// Seals `s` and replaces the file atomically. False on any failure;
    /// the previous copy is left as it was.
    [[nodiscard]] auto save(const boot_snapshot& s) const -> bool {
        namespace bc = boot_cache_detail;
        if (fault()) {
            return false;
        }
        const auto plain = encode_boot_snapshot(s);
        bytes nonce(bc::nonce_bytes);
        if (RAND_bytes(nonce.data(), static_cast<int>(nonce.size())) != 1) {
            return false;
        }
        bytes tag;
        auto sealed =
            bc::gcm(true, _key, nonce, _id, reinterpret_cast<const std::uint8_t*>(plain.data()),
                    plain.size(), tag);
        if (!sealed) {
            return false;
        }
        std::string out(bc::magic);
        out.append(reinterpret_cast<const char*>(nonce.data()), nonce.size());
        out.append(reinterpret_cast<const char*>(tag.data()), tag.size());
        out.append(reinterpret_cast<const char*>(sealed->data()), sealed->size());
        auto tmp = _file;
        tmp += ".tmp";
        {
            std::ofstream f(tmp, std::ios::binary | std::ios::trunc);
            if (!f.write(out.data(), static_cast<std::streamsize>(out.size())) || !f.flush()) {
                return false;
            }
        }
        std::error_code ec;
        std::filesystem::rename(tmp, _file, ec);
        return !ec;
    }

    /// The last copy, or why there is none (absent, written under another
    /// key or by another boot node, or damaged).
    [[nodiscard]] auto load() const -> tpm2::decoded<boot_snapshot> {
        namespace bc = boot_cache_detail;
        using result = tpm2::decoded<boot_snapshot>;
        if (auto f = fault()) {
            return result::fail(*f);
        }
        std::ifstream f(_file, std::ios::binary);
        if (!f) {
            return result::fail("no last copy");
        }
        const std::string in((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
        const auto head = bc::magic.size() + bc::nonce_bytes + bc::tag_bytes;
        if (in.size() < head || std::string_view(in).substr(0, bc::magic.size()) != bc::magic) {
            return result::fail("the last copy is not a sealed boot snapshot");
        }
        const auto* p = reinterpret_cast<const std::uint8_t*>(in.data()) + bc::magic.size();
        const bytes nonce(p, p + bc::nonce_bytes);
        bytes tag(p + bc::nonce_bytes, p + bc::nonce_bytes + bc::tag_bytes);
        auto plain = bc::gcm(false, _key, nonce, _id, p + bc::nonce_bytes + bc::tag_bytes,
                             in.size() - head, tag);
        if (!plain) {
            return result::fail(
                "the last copy does not open: another key, another boot node, "
                "or damage");
        }
        return decode_boot_snapshot(
            std::span(reinterpret_cast<const std::byte*>(plain->data()), plain->size()));
    }

private:
    std::filesystem::path _file;
    bytes _key;
    std::string _id;
};

// ---- the S3 image cache ------------------------------------------------------------

/// Fetches one S3 object to `to`; nothing on success, else why not.
using s3_object_fetch = std::function<std::optional<std::string>(
    const std::string& bucket, const std::string& key, const std::filesystem::path& to)>;

/// Images cached on disk by digest, fetched from S3 on a miss and moved
/// into the cache only once their SHA-256 matches the image record.
class s3_image_cache final : public image_store {
public:
    s3_image_cache(std::filesystem::path dir, s3_object_fetch fetch)
        : _dir(std::move(dir)), _store(_dir), _fetch(std::move(fetch)) {}

    [[nodiscard]] auto find(const boot_image_ref& image)
        -> std::optional<std::filesystem::path> override {
        if (auto p = _store.find(image)) {
            return p;
        }
        if (image.digest.size() != 32 || image.s3_bucket.empty() || image.s3_key.empty()) {
            return std::nullopt;
        }
        const std::scoped_lock lock(_fetching);
        if (auto p = _store.find(image)) {
            return p;  // another request fetched it meanwhile
        }
        const auto name = api_detail::hex(image.digest);
        auto tmp = _dir / (name + ".part");
        if (auto e = _fetch(image.s3_bucket, image.s3_key, tmp)) {
            _last_error = *e;
            std::error_code ec;
            std::filesystem::remove(tmp, ec);
            return std::nullopt;
        }
        std::error_code ec;
        std::filesystem::rename(tmp, _dir / (name + ".efi"), ec);
        if (ec) {
            _last_error = ec.message();
            return std::nullopt;
        }
        auto p = _store.find(image);
        if (!p) {
            // Not the bytes the record names: never served, and gone.
            _last_error = "s3://" + image.s3_bucket + "/" + image.s3_key +
                          " does not match the image's digest";
            std::filesystem::remove(_dir / (name + ".efi"), ec);
        }
        return p;
    }

    [[nodiscard]] auto last_error() const -> std::string {
        const std::scoped_lock lock(_fetching);
        return _last_error;
    }

private:
    std::filesystem::path _dir;
    directory_image_store _store;
    s3_object_fetch _fetch;
    mutable std::mutex _fetching;
    std::string _last_error;
};

}  // namespace kythira::metal
