// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file simulated_hosts.hpp
/// @brief The `simulated` power driver and simulated hosts
///        (.kiro/specs/metal-host-lifecycle/ task 4, Requirements 5.6 and
///        16.1, 16.3).
///
/// A `simulated_fleet` holds virtual machines with a power state and a
/// next-boot source; `simulated_driver` is the `host_power` over one of
/// them, with injectable failures. `simulated_environment` plays what the
/// real system's other components do when a simulated host boots from the
/// network, so workflows run end to end without hardware:
///
/// - the discovery image (task 6): a `registered` host reports through
///   its boot node, and `accept_discovery` (task 5) moves it to
///   `discovered`;
/// - enrollment (task 8): a `booting` host enrolls, moving through
///   `enrolling` to `checking` with a certificate serial and firmware PCRs,
///   and a host left in `enrolling` (its finish lost) tries again;
/// - checks (task 9), the owning service (task 11) and the wipe image
///   (task 12): their steps are reported done once the host can do them.
///
/// Every simulated action counts, so tests can assert that no power action
/// was repeated for a step.

#include <kythira/metal/discovery.hpp>
#include <kythira/metal/registry.hpp>
#include <kythira/metal/workflow.hpp>

#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace kythira::metal {

struct simulated_machine {
    power_state power = power_state::off;
    boot_source next_boot = boot_source::local;
    /// Boots from the network, in order; each is handled once by the
    /// environment.
    std::uint64_t network_boots = 0;
    std::uint64_t handled_boots = 0;
    /// Power-on and power-cycle actions, the ones a step must not repeat.
    std::uint64_t power_actions = 0;
};

/// The operations a test can make fail: "read_state", "power_on",
/// "power_off", "power_cycle", "set_next_boot".
using simulated_fault =
    std::function<std::optional<std::string>(std::uint64_t host_id, std::string_view operation)>;

class simulated_fleet {
public:
    auto add(std::uint64_t host_id) -> simulated_machine& { return _machines[host_id]; }
    [[nodiscard]] auto machine(std::uint64_t host_id) -> simulated_machine* {
        auto it = _machines.find(host_id);
        return it == _machines.end() ? nullptr : &it->second;
    }
    [[nodiscard]] auto machines() -> std::map<std::uint64_t, simulated_machine>& {
        return _machines;
    }
    auto set_fault(simulated_fault f) -> void { _fault = std::move(f); }
    [[nodiscard]] auto fault(std::uint64_t host_id, std::string_view op)
        -> std::optional<std::string> {
        return _fault ? _fault(host_id, op) : std::nullopt;
    }

private:
    std::map<std::uint64_t, simulated_machine> _machines;
    simulated_fault _fault;
};

/// The `simulated` power driver over one machine of a fleet.
class simulated_driver final : public host_power {
public:
    simulated_driver(simulated_fleet& fleet, std::uint64_t host_id)
        : _fleet(fleet), _host_id(host_id) {}

    [[nodiscard]] auto read_state() -> tpm2::decoded<power_state> override {
        using result = tpm2::decoded<power_state>;
        if (auto e = _fleet.fault(_host_id, "read_state")) {
            return result::fail(*e);
        }
        return machine().power;
    }
    [[nodiscard]] auto power_on() -> std::optional<std::string> override {
        if (auto e = _fleet.fault(_host_id, "power_on")) {
            return e;
        }
        auto& m = machine();
        if (m.power == power_state::on) {
            return std::nullopt;  // as a BMC: already on
        }
        m.power = power_state::on;
        boot(m);
        return std::nullopt;
    }
    [[nodiscard]] auto power_off() -> std::optional<std::string> override {
        if (auto e = _fleet.fault(_host_id, "power_off")) {
            return e;
        }
        machine().power = power_state::off;
        return std::nullopt;
    }
    [[nodiscard]] auto power_cycle() -> std::optional<std::string> override {
        if (auto e = _fleet.fault(_host_id, "power_cycle")) {
            return e;
        }
        auto& m = machine();
        if (m.power == power_state::off) {
            return "power cycle refused: the host is off";
        }
        boot(m);
        return std::nullopt;
    }
    [[nodiscard]] auto set_next_boot(boot_source source) -> std::optional<std::string> override {
        if (auto e = _fleet.fault(_host_id, "set_next_boot")) {
            return e;
        }
        machine().next_boot = source;
        return std::nullopt;
    }

private:
    auto machine() -> simulated_machine& { return _fleet.add(_host_id); }
    static auto boot(simulated_machine& m) -> void {
        ++m.power_actions;
        if (m.next_boot == boot_source::network_once) {
            ++m.network_boots;
            m.next_boot = boot_source::local;
        }
    }

    simulated_fleet& _fleet;
    std::uint64_t _host_id;
};

/// Drivers for every host of a fleet, made on first use: a `boot_agent`'s
/// lookup for hosts on the `simulated` driver.
class simulated_drivers {
public:
    explicit simulated_drivers(simulated_fleet& fleet) : _fleet(fleet) {}

    [[nodiscard]] auto lookup() -> boot_agent::driver_lookup {
        return [this](const host_record& h) -> host_power* {
            if (h.power.driver != power_driver::simulated) {
                return nullptr;
            }
            auto& d = _drivers[h.host_id];
            if (!d) {
                d = std::make_unique<simulated_driver>(_fleet, h.host_id);
            }
            return d.get();
        };
    }

private:
    simulated_fleet& _fleet;
    std::map<std::uint64_t, std::unique_ptr<simulated_driver>> _drivers;
};

/// Plays the boot layer, enrollment, checks, the owning services and the
/// wipe image for simulated hosts.
class simulated_environment {
public:
    simulated_environment(simulated_fleet& fleet, registry_access& registry)
        : _fleet(fleet), _registry(registry) {}

    /// Whether checks pass (a test may fail them); by default they do.
    std::function<bool(std::uint64_t host_id)> checks_pass = [](std::uint64_t) { return true; };

    /// One pass at `now_ms`; the number of commands proposed.
    auto tick(std::int64_t now_ms) -> std::size_t {
        std::vector<host_record> hosts;
        if (!_registry.read([&](const registry_state_machine<>& sm) {
                for (const auto& [id, h] : sm.hosts()) {
                    hosts.push_back(h);
                }
            })) {
            return 0;
        }
        std::size_t proposed = 0;
        for (const auto& h : hosts) {
            auto* m = _fleet.machine(h.host_id);
            const bool current = h.step.seq != 0 && h.step.state_entered == h.state_entered;
            const bool booted = m != nullptr && m->network_boots > m->handled_boots;
            if (booted) {
                proposed += on_network_boot(h, *m, now_ms);
            } else if (current && h.step.status != step_status::done &&
                       h.step.status != step_status::failed) {
                proposed += on_step(h, m, now_ms);
            }
        }
        return proposed;
    }

private:
    auto propose(std::int64_t now_ms, std::string actor, registry_operation op) -> std::size_t {
        (void)_registry.propose({.now_ms = now_ms, .actor = std::move(actor), .op = std::move(op)});
        return 1;
    }

    auto move(const host_record& h, std::int64_t now_ms, std::string actor, host_state to,
              std::string serial = {}) -> std::size_t {
        transition_command t{.host_id = h.host_id, .from = h.state, .to = to};
        if (!serial.empty()) {
            t.certificate_serial = std::move(serial);
            bytes pcr(32, static_cast<std::uint8_t>(h.host_id));
            t.pinned_pcrs = {{0, pcr}, {2, pcr}, {7, pcr}};
        }
        return propose(now_ms, std::move(actor), t);
    }

    /// The host just booted from the network: what it runs depends on its
    /// state (the boot layer serves the discovery, role or wipe image).
    auto on_network_boot(const host_record& h, simulated_machine& m, std::int64_t now_ms)
        -> std::size_t {
        ++m.handled_boots;
        switch (h.state) {
            case host_state::registered: {
                // The discovery image reports through the host's boot node,
                // and the data layer matches it (discovery.hpp).
                discovery_report r{.mac = h.identity.macs.front(),
                                   .macs = h.identity.macs,
                                   .serial = h.identity.serial,
                                   .ek_hash = h.identity.ek_hash,
                                   .cpu_model = "simulated",
                                   .cpu_cores = 4,
                                   .memory_bytes = 8ULL << 30U};
                if (h.cls == host_class::storage) {
                    r.drives.push_back({.serial = "SIMDRIVE-" + std::to_string(h.host_id),
                                        .model = "simulated",
                                        .bytes = 1ULL << 40U});
                }
                (void)accept_discovery(_registry, h.boot_node, r, now_ms);
                return 1;
            }
            case host_state::booting: {
                // The role image enrolls: begin, then finish.
                auto n = move(h, now_ms, "enrollment", host_state::enrolling);
                host_record next = h;
                next.state = host_state::enrolling;
                return n + move(next, now_ms, "enrollment", host_state::checking,
                                "sim-" + std::to_string(h.host_id) + "-" +
                                    std::to_string(m.network_boots));
            }
            case host_state::wiping:
                if (h.step.kind == step_kind::wipe && h.step.state_entered == h.state_entered) {
                    return propose(now_ms, "wipe-image",
                                   report_step_command{.host_id = h.host_id,
                                                       .seq = h.step.seq,
                                                       .ok = true,
                                                       .detail = "2 drives sanitized"});
                }
                return 0;
            default:
                return 0;
        }
    }

    /// Steps something other than the boot node finishes.
    auto on_step(const host_record& h, const simulated_machine* m, std::int64_t now_ms)
        -> std::size_t {
        switch (h.step.kind) {
            case step_kind::enroll:
                // A running role image keeps trying to finish enrollment,
                // so a lost finish is retried, as the real host does.
                if (m != nullptr && m->power == power_state::on) {
                    return move(h, now_ms, "enrollment", host_state::checking,
                                "sim-" + std::to_string(h.host_id) + "-" +
                                    std::to_string(m->network_boots));
                }
                return 0;
            case step_kind::checks: {
                const bool pass = checks_pass(h.host_id);
                return propose(now_ms, "checks",
                               report_step_command{.host_id = h.host_id,
                                                   .seq = h.step.seq,
                                                   .ok = pass,
                                                   .detail = pass ? "" : "drive SMART failure"});
            }
            case step_kind::join:
            case step_kind::drain:
                return propose(now_ms, std::string(to_string(h.role)),
                               report_step_command{.host_id = h.host_id, .seq = h.step.seq});
            default:
                return 0;
        }
    }

    simulated_fleet& _fleet;
    registry_access& _registry;
};

}  // namespace kythira::metal
