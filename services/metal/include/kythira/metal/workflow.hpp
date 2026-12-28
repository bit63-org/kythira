// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file workflow.hpp
/// @brief The workflow engine, the power driver interface and the boot
///        node's step agent (.kiro/specs/metal-host-lifecycle/ task 4,
///        Requirements 1.5, 5.1, 5.6, 5.7 and 16.1).
///
/// The engine runs beside the data layer's leader. Each pass it reads the
/// registry and, for each host, `plan` names at most one command that moves
/// the host towards its goal (`host_goal`, set by the admin API):
///
/// - a transition the engine owns (`discovered → booting`, the cordon and
///   drain on the way to `drained`, `drained → booting` or `→ wiping`,
///   `checking → ready` once checks pass, and so on), always naming the
///   state and the version it read;
/// - a step for the host's current state entry (`begin_step_command`):
///   what it waits on there, with a deadline (default 30 minutes, per
///   role; none for a manual driver unless configured, Requirement 5.5);
/// - `→ failed` when the step failed or its deadline passed, with the
///   reason; and `failed → <where it was>` when the operator asks again
///   (`retry_pending`).
///
/// Everything is committed before any side effect starts (Requirement
/// 1.5), and every command is safe to apply twice: a replayed transition
/// finds the host moved, a replayed step answers `existing`. So a leader
/// change, a duplicated proposal or a lost reply never repeats an effect,
/// and the engine itself keeps no state between passes.
///
/// The boot node's `boot_agent` performs the steps that need power
/// (`netboot`, `wipe`) for the hosts assigned to it, through the host's
/// power driver (`host_power`, Requirement 5.1):
///
/// 1. set the next boot to the network, once, and read the power state;
/// 2. commit `started`;
/// 3. power on (or power cycle a host that is on);
/// 4. commit `done`, or `failed` with the driver's error.
///
/// A boot node that resumes a `running` step it did not see through
/// (a crash, a new boot node) reads the power state and only powers on a
/// host that is off: it never repeats a power action without reading the
/// state first (Requirement 5.7). A driver error fails the step; there is
/// no blind retry.
///
/// The other steps are finished by the component they wait on, through
/// `report_step_command`: checks (task 9), the owning services through
/// `service_agent` (task 11, service_link.hpp), the wipe image (task 12),
/// hull's sanitize of drives a layout change released through
/// `sanitize_agent` (task 19).
///
/// A layout change on a host in service (`relayout`, task 19) takes the
/// reprovision path: cordon, drain (only the service VMs the change takes
/// from; the others and EC2 are asked to tolerate the reboot), sanitize
/// the released drives in `drained`, then boot into the staged layout.
///
/// `ReprovisionHost` (task 13, Requirement 12) takes the same path. With
/// the role kept it upgrades the image and keeps the data drives: EC2
/// drains, and khold and S3 (bare metal or in a service VM) are asked
/// `absence`, refusing the reboot when they cannot do without the host.
/// With a new role every owning service drains, the host goes through
/// `wiping` (revoked first, as for a retirement), and boots its new role
/// from there, keeping its id and identity. The boot layer (task 5)
/// moves a host from `registered` to `discovered` on its discovery report, and enrollment (task 8)
/// from `booting` to `enrolling` to `checking`.

#include <kythira/metal/metal_api.hpp>
#include <kythira/metal/registry.hpp>

#include <openssl/rand.h>

#include <chrono>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <utility>
#include <vector>

namespace kythira::metal {

// ---- power drivers -------------------------------------------------------------

enum class power_state : std::uint8_t {
    off = 0,
    on = 1,
};

enum class boot_source : std::uint8_t {
    network_once = 1,
    local,
};

/// What every power driver offers (Requirement 5.1). Each call returns
/// nothing on success, else the driver's error (a timeout included).
///
/// The power-on policy calls (az-cold-start task 3) have defaults that
/// refuse, for drivers with no BMC to hold one: `manual`, and `helm`,
/// whose helm keeps the policy itself (antikythera `cold-start`
/// Requirement 3) and is sent it over the fleet link instead.
class host_power {
public:
    host_power() = default;
    host_power(const host_power&) = delete;
    auto operator=(const host_power&) -> host_power& = delete;
    host_power(host_power&&) = delete;
    auto operator=(host_power&&) -> host_power& = delete;
    virtual ~host_power() = default;

    [[nodiscard]] virtual auto read_state() -> tpm2::decoded<power_state> = 0;
    [[nodiscard]] virtual auto power_on() -> std::optional<std::string> = 0;
    [[nodiscard]] virtual auto power_off() -> std::optional<std::string> = 0;
    [[nodiscard]] virtual auto power_cycle() -> std::optional<std::string> = 0;
    [[nodiscard]] virtual auto set_next_boot(boot_source source) -> std::optional<std::string> = 0;

    /// Sets the BMC's power-restore setting and, where it has one, its
    /// power-on delay to `policy`, then reads back what it holds: the
    /// caller judges that with `power_policy_fault`, since a BMC with no
    /// delay still takes the restore setting.
    [[nodiscard]] virtual auto apply_power_policy(const power_on_policy& /*policy*/)
        -> tpm2::decoded<power_policy_state> {
        return tpm2::decoded<power_policy_state>::fail(
            "this power driver keeps no power-on policy");
    }
    /// What the BMC holds now.
    [[nodiscard]] virtual auto read_power_policy() -> tpm2::decoded<power_policy_state> {
        return tpm2::decoded<power_policy_state>::fail(
            "this power driver keeps no power-on policy");
    }
};

// ---- the engine ----------------------------------------------------------------

struct workflow_config {
    /// How long a host may stay in a state the engine waits on (design
    /// "Failure handling": per role, default 30 minutes).
    std::int64_t step_deadline_ms = 30LL * 60 * 1000;
    std::map<host_role, std::int64_t> role_deadline_ms;
    /// A manual driver's netboot and wipe steps wait for the operator with
    /// no deadline unless one is set here (Requirement 5.5).
    std::optional<std::int64_t> manual_deadline_ms;
    /// A drain waits on the owning services moving data, which takes as
    /// long as the data does (task 11): no deadline unless one is set here.
    /// The services report progress, and a refusal fails it at once.
    std::optional<std::int64_t> drain_deadline_ms;
    /// The actor the engine's commands name in host history.
    std::string actor = "workflow";
    /// Draws a host's one-use wipe token (task 12, Requirement 11.4); by
    /// default 32 bytes from OpenSSL's CSPRNG. The registry applies what
    /// the leader drew, so every member holds the same token.
    std::function<bytes()> wipe_token;
};

/// 32 bytes from OpenSSL's CSPRNG, or nothing when it has none to give
/// (the move into `wiping` is then refused and tried on the next pass).
[[nodiscard]] inline auto random_wipe_token() -> bytes {
    bytes out(wipe_limits::token);
    if (RAND_bytes(out.data(), static_cast<int>(out.size())) != 1) {
        return {};
    }
    return out;
}

/// The deadline a step begun at `now_ms` gets; 0 for none.
[[nodiscard]] inline auto step_deadline(const host_record& h, step_kind kind, std::int64_t now_ms,
                                        const workflow_config& cfg) -> std::int64_t {
    if (needs_power(kind) && h.power.driver == power_driver::manual) {
        return cfg.manual_deadline_ms ? now_ms + *cfg.manual_deadline_ms : 0;
    }
    if (kind == step_kind::drain) {
        return cfg.drain_deadline_ms ? now_ms + *cfg.drain_deadline_ms : 0;
    }
    auto it = cfg.role_deadline_ms.find(h.role);
    return now_ms + (it == cfg.role_deadline_ms.end() ? cfg.step_deadline_ms : it->second);
}

/// The one command that moves `h` towards its goal now, or nothing (it is
/// waiting, or has nowhere to go).
[[nodiscard]] inline auto plan(const host_record& h, std::int64_t now_ms,
                               const workflow_config& cfg) -> std::optional<registry_operation> {
    using enum host_state;
    auto move = [&](host_state to, std::string reason = {}) -> registry_operation {
        transition_command t{.host_id = h.host_id,
                             .from = h.state,
                             .to = to,
                             .expected_version = h.version,
                             .reason = std::move(reason)};
        if (to == wiping) {
            t.wipe_token = cfg.wipe_token ? cfg.wipe_token() : random_wipe_token();
        }
        return t;
    };
    if (h.state == retired || h.state == lost) {
        return std::nullopt;
    }
    if (h.state == failed) {
        if (h.retry_pending) {
            return move(h.failed_from, "retry");
        }
        return std::nullopt;
    }
    const bool current = h.step.seq != 0 && h.step.state_entered == h.state_entered;
    if (current) {
        if (h.step.status == step_status::failed) {
            return move(failed, std::string(to_string(h.step.kind)) + " failed: " + h.step.detail);
        }
        if (h.step.status != step_status::done && h.step.deadline_ms != 0 &&
            now_ms > h.step.deadline_ms) {
            return move(failed, std::string(to_string(h.step.kind)) + " step missed its deadline");
        }
        // A done netboot still waits for the host to leave the state (the
        // discovery report, enrollment): the deadline holds until then.
        if (h.step.status == step_status::done && h.step.kind == step_kind::netboot &&
            h.step.deadline_ms != 0 && now_ms > h.step.deadline_ms) {
            return move(failed,
                        "no " +
                            std::string(h.state == registered ? "discovery report" : "enrollment") +
                            " before the deadline");
        }
    }
    if (h.goal == host_goal::none) {
        return std::nullopt;
    }
    const bool done = current && h.step.status == step_status::done;
    auto step = [&](step_kind kind) -> std::optional<registry_operation> {
        if (current) {
            return std::nullopt;  // under way: wait
        }
        return begin_step_command{.host_id = h.host_id,
                                  .state = h.state,
                                  .state_entered = h.state_entered,
                                  .kind = kind,
                                  .deadline_ms = step_deadline(h, kind, now_ms, cfg)};
    };
    const bool rebooting = h.goal == host_goal::reprovision || h.goal == host_goal::relayout;
    const bool leaving = rebooting || h.goal == host_goal::drained || h.goal == host_goal::retired;
    switch (h.state) {
        case registered:
        case booting:
            return step(step_kind::netboot);
        case discovered:
            return move(booting);
        case enrolling:
            return step(step_kind::enroll);
        case checking:
            return done ? std::optional(move(ready)) : step(step_kind::checks);
        case ready:
            return done ? std::optional(move(in_service)) : step(step_kind::join);
        case in_service:
            return leaving ? std::optional(move(cordoned)) : std::nullopt;
        case cordoned:
            return leaving ? std::optional(move(draining)) : std::nullopt;
        case draining:
            return done ? std::optional(move(drained)) : step(step_kind::drain);
        case drained:
            if (rebooting && h.pending_role) {
                // A role change wipes the data drives before the new role
                // boots (task 13, Requirement 12.2): the same wipe as a
                // retirement, revoking the certificate first.
                return move(wiping);
            }
            if (rebooting) {
                // Drives a staged layout takes from a service VM are
                // sanitized before the boot that hands them on (task 19,
                // Requirement 17.7).
                const bool sanitized = done && h.step.kind == step_kind::sanitize;
                if (h.pending_layout && !sanitized &&
                    !released_drives(h.layout, *h.pending_layout).empty()) {
                    return step(step_kind::sanitize);
                }
                return move(booting);
            }
            if (h.goal == host_goal::retired) {
                return move(wiping);
            }
            return std::nullopt;
        case wiping:
            if (!done) {
                return step(step_kind::wipe);
            }
            return move(h.pending_role ? booting : retired);
        default:
            return std::nullopt;
    }
}

/// Plans every host and proposes what `plan` names. Stateless between
/// passes, so a new leader's engine simply starts.
class workflow_engine {
public:
    workflow_engine(registry_access& registry, workflow_config cfg = {})
        : _registry(registry), _cfg(std::move(cfg)) {}

    /// One pass at `now_ms`; the number of commands that applied.
    auto tick(std::int64_t now_ms) -> std::size_t {
        std::vector<registry_operation> ops;
        if (!_registry.read([&](const registry_state_machine<>& sm) {
                for (const auto& [id, h] : sm.hosts()) {
                    if (auto op = plan(h, now_ms, _cfg)) {
                        ops.push_back(std::move(*op));
                    }
                }
            })) {
            return 0;
        }
        std::size_t applied = 0;
        for (auto& op : ops) {
            const auto r =
                _registry.propose({.now_ms = now_ms, .actor = _cfg.actor, .op = std::move(op)});
            applied += r && r->ok() && !r->existing ? 1 : 0;
        }
        return applied;
    }

    [[nodiscard]] auto config() const -> const workflow_config& { return _cfg; }

private:
    registry_access& _registry;
    workflow_config _cfg;
};

// ---- the boot node's agent -----------------------------------------------------

/// Whether `h` has a power step its boot node still has to act on.
[[nodiscard]] inline auto wants_power(const host_record& h) -> bool {
    return h.step.seq != 0 && h.step.state_entered == h.state_entered && h.state == h.step.state &&
           needs_power(h.step.kind) && !h.step.powered &&
           (h.step.status == step_status::pending || h.step.status == step_status::running);
}

/// Where a boot agent finds its power steps and reports on them: the
/// registry itself beside the data layer, or the boot uplink on a boot
/// node apart from it (boot_uplink_wire.hpp, task 5b).
class power_step_link {
public:
    power_step_link() = default;
    power_step_link(const power_step_link&) = delete;
    auto operator=(const power_step_link&) -> power_step_link& = delete;
    power_step_link(power_step_link&&) = delete;
    auto operator=(power_step_link&&) -> power_step_link& = delete;
    virtual ~power_step_link() = default;

    /// The hosts of `boot_node` with a power step to act on
    /// (`wants_power`); nothing when the data layer is unreachable.
    [[nodiscard]] virtual auto power_steps(const std::string& boot_node)
        -> std::optional<std::vector<host_record>> = 0;
    /// Commits `report`, made by `boot_node`; nothing when it is not known
    /// to have committed.
    [[nodiscard]] virtual auto report_power(std::int64_t now_ms, const std::string& boot_node,
                                            const step_power_command& report)
        -> std::optional<registry_result> = 0;
};

/// The power steps in the registry itself.
class registry_power_link final : public power_step_link {
public:
    explicit registry_power_link(registry_access& registry) : _registry(registry) {}

    [[nodiscard]] auto power_steps(const std::string& boot_node)
        -> std::optional<std::vector<host_record>> override {
        std::vector<host_record> mine;
        if (!_registry.read([&](const registry_state_machine<>& sm) {
                for (const auto& [id, h] : sm.hosts()) {
                    if (h.boot_node == boot_node && wants_power(h)) {
                        mine.push_back(h);
                    }
                }
            })) {
            return std::nullopt;
        }
        return mine;
    }

    [[nodiscard]] auto report_power(std::int64_t now_ms, const std::string& boot_node,
                                    const step_power_command& report)
        -> std::optional<registry_result> override {
        return _registry.propose({.now_ms = now_ms, .actor = boot_node, .op = report});
    }

private:
    registry_access& _registry;
};

/// What the operator is asked to do for a manual host's power step
/// (Requirement 5.5). Only the host id and the step: a boot node apart
/// sees no more of the host than its power step, and DescribeHosts shows
/// the serial and rack beside the task.
[[nodiscard]] inline auto manual_power_task(const host_record& h) -> std::string {
    const std::string who = "host " + std::to_string(h.host_id);
    const std::string why = h.step.kind == step_kind::wipe ? " to wipe it" : "";
    return "power on " + who + ", or power cycle it if it is on, and choose network boot" + why +
           "; then run ConfirmPowerTask";
}

/// Performs the power steps of the hosts assigned to one boot node.
class boot_agent {
public:
    /// The driver for a host, or null when the boot node has none for it.
    using driver_lookup = std::function<host_power*(const host_record&)>;

    /// An agent beside the data layer, on the registry itself.
    boot_agent(std::string boot_node_id, registry_access& registry, driver_lookup drivers)
        : _id(std::move(boot_node_id)),
          _own_link(std::make_unique<registry_power_link>(registry)),
          _link(*_own_link),
          _drivers(std::move(drivers)) {}
    /// An agent on `link` (the boot uplink, for a boot node apart).
    boot_agent(std::string boot_node_id, power_step_link& link, driver_lookup drivers)
        : _id(std::move(boot_node_id)), _link(link), _drivers(std::move(drivers)) {}

    /// One pass at `now_ms`; the number of steps it acted on.
    auto tick(std::int64_t now_ms) -> std::size_t {
        auto mine = _link.power_steps(_id);
        if (!mine) {
            return 0;
        }
        for (const auto& h : *mine) {
            act(h, now_ms);
        }
        return mine->size();
    }

    [[nodiscard]] auto id() const -> const std::string& { return _id; }

private:
    auto report(const host_record& h, std::int64_t now_ms, power_phase phase,
                std::string detail = {}) -> std::optional<registry_result> {
        return _link.report_power(now_ms, _id,
                                  step_power_command{.host_id = h.host_id,
                                                     .seq = h.step.seq,
                                                     .phase = phase,
                                                     .detail = std::move(detail)});
    }

    auto act(const host_record& h, std::int64_t now_ms) -> void {
        if (h.power.driver == power_driver::manual) {
            // Requirement 5.5: the step becomes an operator task, and the
            // operator's ConfirmPowerTask finishes it; nothing here acts.
            if (h.step.status == step_status::pending) {
                (void)report(h, now_ms, power_phase::started, manual_power_task(h));
            }
            return;
        }
        auto* d = _drivers(h);
        const auto key = std::make_pair(h.host_id, h.step.seq);
        if (d == nullptr) {
            report(h, now_ms, power_phase::failed,
                   "boot node " + _id + " has no " + std::string(to_string(h.power.driver)) +
                       " driver for this host");
            return;
        }
        auto fail = [&](const std::string& e) {
            _unacted.erase(key);
            report(h, now_ms, power_phase::failed, e);
        };
        // A step this agent marked started but never acted on (the reply
        // to `started` was lost) is still fresh; any other running step
        // may have been acted on by a predecessor.
        const bool fresh = h.step.status == step_status::pending || _unacted.contains(key);
        if (fresh) {
            if (auto e = d->set_next_boot(boot_source::network_once)) {
                return fail(*e);
            }
            const auto state = d->read_state();
            if (!state) {
                return fail(state.error());
            }
            if (h.step.status == step_status::pending) {
                _unacted.insert(key);
                const auto r = report(h, now_ms, power_phase::started);
                if (!r || !r->ok()) {
                    // Not known to be committed: act on a later pass, once
                    // `running` is visible (or the step is gone).
                    return;
                }
            }
            _unacted.erase(key);
            const auto e = state.value() == power_state::on ? d->power_cycle() : d->power_on();
            if (e) {
                return fail(*e);
            }
        } else {
            // Resumed: read first, and only power on a host that is off.
            const auto state = d->read_state();
            if (!state) {
                return fail(state.error());
            }
            if (state.value() == power_state::off) {
                if (auto e = d->set_next_boot(boot_source::network_once)) {
                    return fail(*e);
                }
                if (auto e = d->power_on()) {
                    return fail(*e);
                }
            }
        }
        report(h, now_ms, power_phase::done);
    }

    std::string _id;
    std::unique_ptr<registry_power_link> _own_link;
    power_step_link& _link;
    driver_lookup _drivers;
    std::set<std::pair<std::uint64_t, std::uint64_t>> _unacted;
};

}  // namespace kythira::metal
