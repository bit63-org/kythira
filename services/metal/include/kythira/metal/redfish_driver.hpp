// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file redfish_driver.hpp
/// @brief The `redfish` power driver and the BMC credentials every BMC
///        driver logs in with (.kiro/specs/metal-host-lifecycle/ task 10,
///        Requirements 5.1, 5.2, 5.7 and 2.5).
///
/// The driver runs on the host's boot node (design "Power drivers run on
/// the boot node") and speaks DMTF Redfish to the BMC over HTTPS, the
/// BMC's certificate pinned by its SHA-256 at registration (most BMCs ship
/// self-signed ones). The transport carries that pin; the driver only
/// shapes requests and reads answers:
///
/// | Call | Request |
/// |---|---|
/// | find the system | `GET /redfish/v1/Systems`, its only member (kept) |
/// | read power state | `GET <system>`: `PowerState` |
/// | power on, off, cycle | `POST` the system's `#ComputerSystem.Reset` target: `On`, `ForceOff`,
/// and `PowerCycle` where the BMC allows it, else `ForceRestart` | | next boot | `PATCH <system>`
/// `Boot`: `Pxe` once in UEFI mode, or `Hdd` once | | inventory | `GET <system>`: `SerialNumber`,
/// `TrustedModules`; `GET` its `SecureBoot`: `SecureBootEnable` |
/// | power-on policy (az-cold-start task 3) | `PATCH <system>` `PowerRestorePolicy` (`AlwaysOn`,
/// `AlwaysOff`, `LastState`) and `PowerOnDelaySeconds` where the system shows it, then `GET
/// <system>` to read back what the BMC holds |
///
/// Every call is one exchange with no retry (Requirement 5.7: the engine
/// reads the state before it acts again), and a BMC that does not answer
/// is the driver's error. A system collection with more than one member is
/// a BMC fronting several machines (a chassis manager), which one host
/// record cannot name: the driver refuses it rather than guess.
///
/// **Credentials** (Requirement 2.5). The registry holds them sealed with
/// KMS under the `kythira:metal:purpose=bmc-credentials` context; the boot
/// node unseals them when it builds a host's driver and keeps them only in
/// that driver. Their plaintext is `{"Username", "Password"}`.

#include <kythira/metal/enrollment_json.hpp>
#include <kythira/metal/metal_api.hpp>
#include <kythira/metal/workflow.hpp>

#include <boost/json.hpp>

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace kythira::metal {

// ---- credentials --------------------------------------------------------------------

/// A BMC login.
struct bmc_login {
    std::string username;
    std::string password;

    friend auto operator==(const bmc_login&, const bmc_login&) -> bool = default;
};

/// The login in a credentials plaintext (`{"Username", "Password"}`).
[[nodiscard]] inline auto decode_bmc_login(std::string_view plaintext) -> tpm2::decoded<bmc_login> {
    using result = tpm2::decoded<bmc_login>;
    auto o = detail::parse_object(plaintext);
    if (!o) {
        return result::fail("BMC credentials: " + o.error());
    }
    detail::fields f(*o, "BMC credentials: ");
    bmc_login l{.username = f.string("Username"), .password = f.string("Password")};
    if (auto e = f.finish(); !e.empty()) {
        return result::fail(e);
    }
    if (l.username.empty()) {
        return result::fail("BMC credentials: Username is empty");
    }
    return l;
}

/// Unseals a host's BMC credentials (`power_settings::credentials`).
class credential_unsealer {
public:
    credential_unsealer() = default;
    credential_unsealer(const credential_unsealer&) = delete;
    auto operator=(const credential_unsealer&) -> credential_unsealer& = delete;
    credential_unsealer(credential_unsealer&&) = delete;
    auto operator=(credential_unsealer&&) -> credential_unsealer& = delete;
    virtual ~credential_unsealer() = default;

    [[nodiscard]] virtual auto unseal(const bytes& sealed) -> tpm2::decoded<bmc_login> = 0;
};

/// `credential_unsealer` over KMS `Decrypt`, as `who` (the metal module's
/// own principal, which the key policy lets decrypt under the BMC
/// context and nothing else).
class kms_credential_unsealer final : public credential_unsealer {
public:
    kms_credential_unsealer(service_node::kms_endpoint& kms, aws_auth::principal_context who)
        : _kms(kms), _who(std::move(who)) {}

    [[nodiscard]] auto unseal(const bytes& sealed) -> tpm2::decoded<bmc_login> override {
        using result = tpm2::decoded<bmc_login>;
        if (sealed.empty()) {
            return result::fail("the host has no BMC credentials");
        }
        boost::json::object body{
            {"CiphertextBlob", base64_encode(sealed)},
            {"EncryptionContext",
             boost::json::object{{bmc_encryption_context_key, bmc_encryption_context_value}}}};
        service_node::kms_request req{.operation = "Decrypt",
                                      .body = boost::json::serialize(body),
                                      .principal = _who,
                                      .via_service = std::string(api_service),
                                      .source_ip = {}};
        const auto res = _kms.call(service_node::caller{.module = std::string(api_service),
                                                        .principal = _who.arn,
                                                        .account = _who.account,
                                                        .source_request_id = {}},
                                   req);
        if (res.status != 200) {
            return result::fail("KMS refused to unseal the BMC credentials (HTTP " +
                                std::to_string(res.status) + ")");
        }
        boost::system::error_code ec;
        auto v = boost::json::parse(res.body, ec);
        if (ec || !v.is_object() || !v.as_object().contains("Plaintext") ||
            !v.as_object().at("Plaintext").is_string()) {
            return result::fail("KMS answered Decrypt without a plaintext");
        }
        auto plain = base64_decode(v.as_object().at("Plaintext").as_string());
        if (!plain) {
            return result::fail("KMS answered Decrypt with bad base64");
        }
        return decode_bmc_login(
            std::string_view(reinterpret_cast<const char*>(plain->data()), plain->size()));
    }

private:
    service_node::kms_endpoint& _kms;
    aws_auth::principal_context _who;
};

// ---- Redfish ------------------------------------------------------------------------

/// One HTTPS exchange with the BMC, the certificate pin checked by the
/// transport: method, path, a JSON body (empty for none) and the login;
/// the status and body, or nothing when the BMC did not answer in time.
/// Status 0 is the transport's own refusal (a certificate that is not the
/// pinned one), its reason in the body.
using redfish_transport = std::function<std::optional<std::pair<unsigned, std::string>>(
    std::string_view method, std::string_view path, std::string_view body, const bmc_login& login)>;

/// What a BMC tells about its machine (Requirement 5.2), where it exposes
/// it; nothing for a field it does not.
struct redfish_inventory {
    std::optional<std::string> serial;
    std::optional<bool> tpm_present;
    std::optional<bool> secure_boot;

    friend auto operator==(const redfish_inventory&, const redfish_inventory&) -> bool = default;
};

namespace redfish_detail {

namespace json = boost::json;

/// The Redfish error's message, or the status alone.
inline auto error_of(std::string_view what, unsigned status, std::string_view body) -> std::string {
    if (status == 0) {
        return "Redfish " + std::string(what) + ": " + std::string(body);
    }
    std::string out = "Redfish " + std::string(what) + ": HTTP " + std::to_string(status);
    boost::system::error_code ec;
    auto v = json::parse(body, ec);
    if (ec || !v.is_object()) {
        return out;
    }
    const auto* err = v.as_object().if_contains("error");
    if (err == nullptr || !err->is_object()) {
        return out;
    }
    const auto& e = err->as_object();
    if (const auto* info = e.if_contains("@Message.ExtendedInfo");
        info != nullptr && info->is_array() && !info->as_array().empty() &&
        info->as_array().front().is_object()) {
        if (const auto* m = info->as_array().front().as_object().if_contains("Message");
            m != nullptr && m->is_string()) {
            return out + ": " + std::string(m->as_string());
        }
    }
    if (const auto* m = e.if_contains("message"); m != nullptr && m->is_string()) {
        return out + ": " + std::string(m->as_string());
    }
    return out;
}

inline auto object_of(std::string_view body) -> std::optional<json::object> {
    boost::system::error_code ec;
    json::parse_options opts;
    opts.max_depth = 32;
    auto v = json::parse(body, ec, {}, opts);
    if (ec || !v.is_object()) {
        return std::nullopt;
    }
    return std::move(v.as_object());
}

inline auto string_at(const json::object& o, std::string_view key) -> std::optional<std::string> {
    if (const auto* v = o.if_contains(key); v != nullptr && v->is_string()) {
        return std::string(v->as_string());
    }
    return std::nullopt;
}

inline auto odata_id(const json::value& v) -> std::optional<std::string> {
    if (!v.is_object()) {
        return std::nullopt;
    }
    return string_at(v.as_object(), "@odata.id");
}

/// A path the BMC gave, kept only when it is one of its own Redfish paths.
inline auto redfish_path(std::optional<std::string> p) -> std::optional<std::string> {
    if (!p || !p->starts_with("/redfish/v1/") || p->size() > 512 ||
        p->find_first_of("?#\r\n ") != std::string::npos) {
        return std::nullopt;
    }
    return p;
}

}  // namespace redfish_detail

/// The `redfish` driver for one host.
class redfish_driver final : public host_power {
public:
    redfish_driver(redfish_transport transport, bmc_login login)
        : _transport(std::move(transport)), _login(std::move(login)) {}

    [[nodiscard]] auto read_state() -> tpm2::decoded<power_state> override {
        using result = tpm2::decoded<power_state>;
        auto sys = system();
        if (!sys) {
            return result::fail(sys.error());
        }
        const auto state = redfish_detail::string_at(sys.value(), "PowerState");
        if (!state) {
            return result::fail("Redfish: the system reports no PowerState");
        }
        // A machine on its way up is on; on its way down, off: the engine
        // reads again before it acts.
        if (*state == "On" || *state == "PoweringOn") {
            return power_state::on;
        }
        if (*state == "Off" || *state == "PoweringOff") {
            return power_state::off;
        }
        return result::fail("Redfish: PowerState " + *state + " is not On or Off");
    }

    [[nodiscard]] auto power_on() -> std::optional<std::string> override { return reset("On"); }
    [[nodiscard]] auto power_off() -> std::optional<std::string> override {
        return reset("ForceOff");
    }
    [[nodiscard]] auto power_cycle() -> std::optional<std::string> override {
        if (auto e = find_reset()) {
            return e;
        }
        const bool cycle =
            _allowed.empty() || std::ranges::find(_allowed, "PowerCycle") != _allowed.end();
        return reset(cycle ? "PowerCycle" : "ForceRestart");
    }

    [[nodiscard]] auto set_next_boot(boot_source source) -> std::optional<std::string> override {
        if (auto e = find_system()) {
            return e;
        }
        const boost::json::object boot =
            source == boot_source::network_once
                ? boost::json::object{{"BootSourceOverrideEnabled", "Once"},
                                      {"BootSourceOverrideTarget", "Pxe"},
                                      {"BootSourceOverrideMode", "UEFI"}}
                : boost::json::object{{"BootSourceOverrideEnabled", "Once"},
                                      {"BootSourceOverrideTarget", "Hdd"}};
        const auto body = boost::json::serialize(boost::json::object{{"Boot", boot}});
        return expect_ok("boot override", call("PATCH", *_system, body));
    }

    /// The serial number, TPM presence and Secure Boot state, where the BMC
    /// exposes them (Requirement 5.2).
    [[nodiscard]] auto inventory() -> tpm2::decoded<redfish_inventory> {
        namespace rd = redfish_detail;
        using result = tpm2::decoded<redfish_inventory>;
        auto sys = system();
        if (!sys) {
            return result::fail(sys.error());
        }
        redfish_inventory out;
        out.serial = rd::string_at(sys.value(), "SerialNumber");
        if (const auto* tm = sys.value().if_contains("TrustedModules");
            tm != nullptr && tm->is_array()) {
            out.tpm_present = false;
            for (const auto& m : tm->as_array()) {
                if (!m.is_object()) {
                    continue;
                }
                const auto kind = rd::string_at(m.as_object(), "InterfaceType");
                std::optional<std::string> state;
                if (const auto* st = m.as_object().if_contains("Status");
                    st != nullptr && st->is_object()) {
                    state = rd::string_at(st->as_object(), "State");
                }
                if (kind && kind->starts_with("TPM2") && state == "Enabled") {
                    out.tpm_present = true;
                }
            }
        }
        if (const auto* sb = sys.value().if_contains("SecureBoot")) {
            if (auto path = rd::redfish_path(rd::odata_id(*sb))) {
                const auto r = call("GET", *path, {});
                if (!r) {
                    return result::fail("Redfish: the BMC did not answer");
                }
                if (r->first != 200) {
                    return result::fail(rd::error_of("SecureBoot", r->first, r->second));
                }
                if (auto o = rd::object_of(r->second)) {
                    if (const auto* e = o->if_contains("SecureBootEnable");
                        e != nullptr && e->is_bool()) {
                        out.secure_boot = e->as_bool();
                    }
                }
            }
        }
        return out;
    }

    /// az-cold-start task 3 (Requirements 5.2-5.3). `PowerRestorePolicy`
    /// dates from `ComputerSystem` v1.6 and `PowerOnDelaySeconds` from
    /// v1.13; many BMCs show the first and not the second. The delay is
    /// sent only when the system shows the property (a BMC refuses a
    /// PATCH naming one it lacks), and only with `AlwaysOn` or
    /// `LastState`: with `AlwaysOff` nothing powers on by itself, so the
    /// delay is left as the BMC has it.
    [[nodiscard]] auto apply_power_policy(const power_on_policy& policy)
        -> tpm2::decoded<power_policy_state> override {
        using result = tpm2::decoded<power_policy_state>;
        auto sys = system();
        if (!sys) {
            return result::fail(sys.error());
        }
        if (!sys.value().contains("PowerRestorePolicy")) {
            return result::fail("Redfish: the system has no PowerRestorePolicy");
        }
        boost::json::object body{{"PowerRestorePolicy", redfish_restore(policy.restore)}};
        if (policy.restore != power_restore::always_off &&
            sys.value().contains("PowerOnDelaySeconds")) {
            body["PowerOnDelaySeconds"] = policy.delay_s;
        }
        if (auto e = expect_ok("power-on policy",
                               call("PATCH", *_system, boost::json::serialize(body)))) {
            return result::fail(*e);
        }
        return read_power_policy();
    }

    [[nodiscard]] auto read_power_policy() -> tpm2::decoded<power_policy_state> override {
        using result = tpm2::decoded<power_policy_state>;
        auto sys = system();
        if (!sys) {
            return result::fail(sys.error());
        }
        power_policy_state out;
        if (const auto p = redfish_detail::string_at(sys.value(), "PowerRestorePolicy")) {
            if (*p == "AlwaysOn") {
                out.restore = power_restore::always_on;
            } else if (*p == "AlwaysOff") {
                out.restore = power_restore::always_off;
            } else if (*p == "LastState") {
                out.restore = power_restore::last_state;
            } else {
                return result::fail("Redfish: PowerRestorePolicy " + *p +
                                    " is not one Redfish names");
            }
        }
        if (const auto* d = sys.value().if_contains("PowerOnDelaySeconds");
            d != nullptr && !d->is_null()) {
            // A number, possibly fractional; anything that is not a
            // whole number of seconds from 0 to a day is not a delay we
            // set, so it is shown rounded and the check flags it.
            double v = -1;
            if (d->is_int64()) {
                v = static_cast<double>(d->as_int64());
            } else if (d->is_uint64()) {
                v = static_cast<double>(d->as_uint64());
            } else if (d->is_double()) {
                v = d->as_double();
            }
            if (std::isnan(v) || v < 0 || v > max_power_on_delay_s) {
                return result::fail("Redfish: PowerOnDelaySeconds is not a delay");
            }
            out.delay_s = static_cast<std::uint32_t>(std::lround(v));
        }
        return out;
    }

    /// The longest delay the driver reads as one (a day).
    static constexpr double max_power_on_delay_s = 86'400;

private:
    static auto redfish_restore(power_restore r) -> std::string_view {
        switch (r) {
            case power_restore::always_on:
                return "AlwaysOn";
            case power_restore::always_off:
                return "AlwaysOff";
            case power_restore::last_state:
                return "LastState";
        }
        return "AlwaysOn";
    }

    auto call(std::string_view method, std::string_view path, std::string_view body)
        -> std::optional<std::pair<unsigned, std::string>> {
        return _transport(method, path, body, _login);
    }

    static auto expect_ok(std::string_view what,
                          const std::optional<std::pair<unsigned, std::string>>& r)
        -> std::optional<std::string> {
        if (!r) {
            return "Redfish " + std::string(what) + ": the BMC did not answer";
        }
        if (r->first != 200 && r->first != 202 && r->first != 204) {
            return redfish_detail::error_of(what, r->first, r->second);
        }
        return std::nullopt;
    }

    /// The one system the BMC manages, found once.
    auto find_system() -> std::optional<std::string> {
        namespace rd = redfish_detail;
        if (_system) {
            return std::nullopt;
        }
        const auto r = call("GET", "/redfish/v1/Systems", {});
        if (!r) {
            return "Redfish: the BMC did not answer";
        }
        if (r->first != 200) {
            return rd::error_of("Systems", r->first, r->second);
        }
        const auto o = rd::object_of(r->second);
        const auto* members = o ? o->if_contains("Members") : nullptr;
        if (members == nullptr || !members->is_array()) {
            return "Redfish: the Systems collection has no Members";
        }
        if (members->as_array().size() != 1) {
            return "Redfish: the BMC manages " + std::to_string(members->as_array().size()) +
                   " systems; a host's BMC manages one";
        }
        auto path = rd::redfish_path(rd::odata_id(members->as_array().front()));
        if (!path) {
            return "Redfish: the system's @odata.id is not a Redfish path";
        }
        _system = std::move(path);
        return std::nullopt;
    }

    auto system() -> tpm2::decoded<boost::json::object> {
        using result = tpm2::decoded<boost::json::object>;
        if (auto e = find_system()) {
            return result::fail(*e);
        }
        const auto r = call("GET", *_system, {});
        if (!r) {
            return result::fail("Redfish: the BMC did not answer");
        }
        if (r->first != 200) {
            return result::fail(redfish_detail::error_of("system", r->first, r->second));
        }
        auto o = redfish_detail::object_of(r->second);
        if (!o) {
            return result::fail("Redfish: the system is not a JSON object");
        }
        return std::move(*o);
    }

    /// The reset action's target and its allowed values, found once.
    auto find_reset() -> std::optional<std::string> {
        namespace rd = redfish_detail;
        if (_reset) {
            return std::nullopt;
        }
        auto sys = system();
        if (!sys) {
            return sys.error();
        }
        const auto* actions = sys.value().if_contains("Actions");
        const auto* reset = actions != nullptr && actions->is_object()
                                ? actions->as_object().if_contains("#ComputerSystem.Reset")
                                : nullptr;
        if (reset == nullptr || !reset->is_object()) {
            return "Redfish: the system has no ComputerSystem.Reset action";
        }
        auto target = rd::redfish_path(rd::string_at(reset->as_object(), "target"));
        if (!target) {
            return "Redfish: the reset action's target is not a Redfish path";
        }
        if (const auto* allowed =
                reset->as_object().if_contains("ResetType@Redfish.AllowableValues");
            allowed != nullptr && allowed->is_array()) {
            for (const auto& v : allowed->as_array()) {
                if (v.is_string()) {
                    _allowed.emplace_back(v.as_string());
                }
            }
        }
        _reset = std::move(target);
        return std::nullopt;
    }

    auto reset(std::string_view type) -> std::optional<std::string> {
        if (auto e = find_reset()) {
            return e;
        }
        if (!_allowed.empty() && std::ranges::find(_allowed, type) == _allowed.end()) {
            return "Redfish: the BMC does not allow ResetType " + std::string(type);
        }
        const auto body = boost::json::serialize(boost::json::object{{"ResetType", type}});
        return expect_ok("reset " + std::string(type), call("POST", *_reset, body));
    }

    redfish_transport _transport;
    bmc_login _login;
    std::optional<std::string> _system;
    std::optional<std::string> _reset;
    std::vector<std::string> _allowed;
};

}  // namespace kythira::metal
