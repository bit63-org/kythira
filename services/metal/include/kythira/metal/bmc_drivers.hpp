// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file bmc_drivers.hpp
/// @brief The boot node's BMC drivers, one per host, built from the host's
///        power settings (.kiro/specs/metal-host-lifecycle/ task 10d).
///
/// The boot agent asks for a host's driver on every pass; `bmc_drivers`
/// builds a `redfish` or `ipmi` driver the first time, unsealing the
/// host's BMC login with KMS then, and keeps it until the host's power
/// settings change (`UpdateHost`), so the login is unsealed once per
/// setting rather than once per step. A login that does not unseal, or an
/// address that is not a BMC's, is a driver whose every call fails with
/// that reason, so the step fails saying why; it is tried again on the
/// next lookup, so a KMS that was briefly away does not stick.

#include <kythira/metal/ipmi_driver.hpp>
#include <kythira/metal/redfish_driver.hpp>
#include <kythira/metal/registry.hpp>
#include <kythira/metal/workflow.hpp>

#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <utility>

namespace kythira::metal {

/// A driver that cannot act, and says why.
class failing_driver final : public host_power {
public:
    explicit failing_driver(std::string why) : _why(std::move(why)) {}

    [[nodiscard]] auto read_state() -> tpm2::decoded<power_state> override {
        return tpm2::decoded<power_state>::fail(_why);
    }
    [[nodiscard]] auto power_on() -> std::optional<std::string> override { return _why; }
    [[nodiscard]] auto power_off() -> std::optional<std::string> override { return _why; }
    [[nodiscard]] auto power_cycle() -> std::optional<std::string> override { return _why; }
    [[nodiscard]] auto set_next_boot(boot_source /*source*/)
        -> std::optional<std::string> override {
        return _why;
    }
    [[nodiscard]] auto apply_power_policy(const power_on_policy& /*policy*/)
        -> tpm2::decoded<power_policy_state> override {
        return tpm2::decoded<power_policy_state>::fail(_why);
    }
    [[nodiscard]] auto read_power_policy() -> tpm2::decoded<power_policy_state> override {
        return tpm2::decoded<power_policy_state>::fail(_why);
    }

private:
    std::string _why;
};

class bmc_drivers {
public:
    /// The unsealer, or null when this node has none (looked up at each
    /// build, so one that becomes available later is used).
    using unsealer_lookup = std::function<credential_unsealer*()>;
    /// The pinned HTTPS transport for a Redfish host's address and pin.
    using transport_factory =
        std::function<tpm2::decoded<redfish_transport>(const power_settings&)>;

    bmc_drivers(unsealer_lookup unsealer, transport_factory redfish, ipmi_settings ipmi = {},
                ipmi_runner ipmi_runner = {})
        : _unsealer(std::move(unsealer)),
          _redfish(std::move(redfish)),
          _ipmi(std::move(ipmi)),
          _ipmi_runner(std::move(ipmi_runner)) {}

    /// The driver for `h`, or null when its driver is not a BMC's.
    [[nodiscard]] auto lookup(const host_record& h) -> host_power* {
        if (h.power.driver != power_driver::redfish && h.power.driver != power_driver::ipmi) {
            return nullptr;
        }
        auto it = _by_host.find(h.host_id);
        if (it != _by_host.end() && it->second.power == h.power && !it->second.failing) {
            return it->second.driver.get();
        }
        auto e = build(h.power);
        auto& slot = _by_host[h.host_id];
        slot = std::move(e);
        return slot.driver.get();
    }

    /// How many logins were unsealed (for tests: once per setting).
    [[nodiscard]] auto unseals() const -> std::size_t { return _unseals; }

    /// A host gone from this node's steps keeps nothing here.
    auto forget(std::uint64_t host_id) -> void { _by_host.erase(host_id); }

private:
    struct entry {
        power_settings power;
        std::unique_ptr<host_power> driver;
        bool failing = false;
    };

    auto fail(const power_settings& p, std::string why) -> entry {
        return {.power = p,
                .driver = std::make_unique<failing_driver>(std::move(why)),
                .failing = true};
    }

    auto build(const power_settings& p) -> entry {
        const std::string kind(to_string(p.driver));
        auto* u = _unsealer ? _unsealer() : nullptr;
        if (u == nullptr) {
            return fail(p, kind + ": this boot node has no KMS to unseal BMC credentials with");
        }
        ++_unseals;
        auto login = u->unseal(p.credentials);
        if (!login) {
            return fail(p, kind + ": " + login.error());
        }
        if (p.driver == power_driver::redfish) {
            auto t =
                _redfish ? _redfish(p) : tpm2::decoded<redfish_transport>::fail("no HTTPS client");
            if (!t) {
                return fail(p, "redfish: " + t.error());
            }
            return {.power = p,
                    .driver = std::make_unique<redfish_driver>(std::move(t).value(),
                                                               std::move(login).value()),
                    .failing = false};
        }
        if (auto e = ipmi_driver::address_fault(p.address)) {
            return fail(p, "ipmi: " + *e);
        }
        return {.power = p,
                .driver = std::make_unique<ipmi_driver>(p.address, std::move(login).value(), _ipmi,
                                                        _ipmi_runner),
                .failing = false};
    }

    unsealer_lookup _unsealer;
    transport_factory _redfish;
    ipmi_settings _ipmi;
    ipmi_runner _ipmi_runner;
    std::map<std::uint64_t, entry> _by_host;
    std::size_t _unseals = 0;
};

}  // namespace kythira::metal
