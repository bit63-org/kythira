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
/// refuse, for a driver with no BMC to hold one (`manual`). The `helm`
/// driver gives the policy to the host's helm through the EC2 module
/// instead (task 2c, helm_driver.hpp).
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
    /// Recovery mode (az-cold-start task 12, Requirement 7): its
    /// thresholds and length. `max_duration` is counted on the registry
    /// clock from when it began.
    raft::recovery_config recovery;
    /// A host's link to metal is its boot node: one not seen this long
    /// counts as silent when the engine's leader starts (Requirement 7.1).
    std::int64_t boot_node_silence_ms = 3 * 60'000;
};

/// What `plan` needs to know about recovery mode: whether it holds, and
/// when it last ended.
struct plan_context {
    bool recovering = false;
    std::int64_t recovery_ended_ms = 0;
};

[[nodiscard]] inline auto plan_context_of(const recovery_record& r) -> plan_context {
    return {.recovering = r.active, .recovery_ended_ms = r.active ? 0 : r.ended_ms};
}

/// Whether `h`, in service, has no link (Requirement 7.1): its boot node
/// is registered and was not seen within `silence_ms` of `now_ms`. A host
/// whose boot node has no record (one beside the data layer) gives no
/// evidence either way and counts as linked.
[[nodiscard]] inline auto host_unlinked(const registry_state_machine<>& sm, const host_record& h,
                                        std::int64_t now_ms, std::int64_t silence_ms) -> bool {
    const auto* b = sm.boot_node(h.boot_node);
    return b != nullptr && now_ms - b->last_seen_ms > silence_ms;
}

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
///
/// In recovery mode (`ctx.recovering`, Requirement 7.2) it fails no host
/// for a missed deadline and starts no drain; a step's own failure still
/// fails it. A step that was under way when recovery mode ended gets its
/// whole deadline again from the end, since nothing could answer it
/// while the fleet was off, so the hosts still silent do not all fail at
/// the next pass.
[[nodiscard]] inline auto plan(const host_record& h, std::int64_t now_ms,
                               const workflow_config& cfg, const plan_context& ctx = {})
    -> std::optional<registry_operation> {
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
        auto deadline = h.step.deadline_ms;
        if (deadline != 0 && ctx.recovery_ended_ms != 0 &&
            h.step.begun_ms < ctx.recovery_ended_ms) {
            deadline =
                std::max(deadline, step_deadline(h, h.step.kind, ctx.recovery_ended_ms, cfg));
        }
        const bool missed = !ctx.recovering && deadline != 0 && now_ms > deadline;
        if (h.step.status != step_status::done && missed) {
            return move(failed, std::string(to_string(h.step.kind)) + " step missed its deadline");
        }
        // A done netboot still waits for the host to leave the state (the
        // discovery report, enrollment): the deadline holds until then.
        if (h.step.status == step_status::done && h.step.kind == step_kind::netboot && missed) {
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
            // No drain starts in recovery mode (Requirement 7.2).
            return leaving && !ctx.recovering ? std::optional(move(cordoned)) : std::nullopt;
        case cordoned:
            return leaving && !ctx.recovering ? std::optional(move(draining)) : std::nullopt;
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

/// What recovery mode should do at `now_ms`: begin (only on a leader's
/// first pass, `starting`), end, or nothing (Requirements 7.1 and 7.4).
[[nodiscard]] inline auto plan_recovery(const registry_state_machine<>& sm, std::int64_t now_ms,
                                        const workflow_config& cfg, bool starting)
    -> std::optional<registry_operation> {
    const auto& rv = sm.recovery();
    std::size_t in_service = 0;
    std::size_t unlinked = 0;
    std::size_t reported = 0;
    std::vector<std::uint64_t> silent;
    for (const auto& [id, h] : sm.hosts()) {
        if (h.state != host_state::in_service) {
            continue;
        }
        ++in_service;
        if (rv.active) {
            if (host_reported_since(h, rv.began_ms)) {
                ++reported;
            } else {
                silent.push_back(id);
            }
        } else if (host_unlinked(sm, h, now_ms, cfg.boot_node_silence_ms)) {
            ++unlinked;
        }
    }
    const auto n = static_cast<double>(in_service);
    if (!rv.active) {
        if (starting && in_service != 0 &&
            static_cast<double>(unlinked) > cfg.recovery.mass_silence_fraction * n) {
            return begin_recovery_command{
                .entry = raft::recovery_entry::mass_silence_at_start,
                .max_duration_ms =
                    std::chrono::duration_cast<std::chrono::milliseconds>(cfg.recovery.max_duration)
                        .count()};
        }
        return std::nullopt;
    }
    if (static_cast<double>(reported) >= cfg.recovery.exit_reported_fraction * n) {
        return end_recovery_command{.exit = raft::recovery_exit::hosts_reported,
                                    .still_silent = std::move(silent)};
    }
    if (now_ms >= rv.ends_by_ms) {
        return end_recovery_command{.exit = raft::recovery_exit::timed_out,
                                    .still_silent = std::move(silent)};
    }
    return std::nullopt;
}

/// Plans every host and proposes what `plan` names. Stateless between
/// passes but for whether this is its first, so a new leader's engine
/// simply starts, and on its first pass judges whether the fleet is silent
/// (recovery mode, az-cold-start task 12).
class workflow_engine {
public:
    workflow_engine(registry_access& registry, workflow_config cfg = {})
        : _registry(registry), _cfg(std::move(cfg)) {}

    /// One pass at `now_ms`; the number of commands that applied.
    auto tick(std::int64_t now_ms) -> std::size_t {
        std::vector<registry_operation> ops;
        bool recovering = false;
        if (!_registry.read([&](const registry_state_machine<>& sm) {
                if (auto op = plan_recovery(sm, now_ms, _cfg, !_started)) {
                    // Recovery mode changes first; the hosts are planned on
                    // the next pass, under it.
                    ops.push_back(std::move(*op));
                    recovering = std::holds_alternative<begin_recovery_command>(ops.back());
                    return;
                }
                const auto ctx = plan_context_of(sm.recovery());
                recovering = ctx.recovering;
                for (const auto& [id, h] : sm.hosts()) {
                    if (auto op = plan(h, now_ms, _cfg, ctx)) {
                        ops.push_back(std::move(*op));
                    }
                }
            })) {
            return 0;
        }
        _recovering = recovering;
        bool judged = true;
        std::size_t applied = 0;
        for (auto& op : ops) {
            const bool begins = std::holds_alternative<begin_recovery_command>(op);
            const auto r =
                _registry.propose({.now_ms = now_ms, .actor = _cfg.actor, .op = std::move(op)});
            applied += r && r->ok() && !r->existing ? 1 : 0;
            if (begins && !(r && r->ok())) {
                judged = false;  // judge again on the next pass
                _recovering = false;
            }
        }
        _started = _started || judged;
        return applied;
    }

    [[nodiscard]] auto config() const -> const workflow_config& { return _cfg; }
    /// Whether recovery mode held at the last pass.
    [[nodiscard]] auto recovering() const noexcept -> bool { return _recovering; }

private:
    registry_access& _registry;
    workflow_config _cfg;
    bool _started = false;
    bool _recovering = false;
};

// ---- the boot node's agent -----------------------------------------------------

/// Whether `h` has a power step its boot node still has to act on.
[[nodiscard]] inline auto wants_power(const host_record& h) -> bool {
    return h.step.seq != 0 && h.step.state_entered == h.state_entered && h.state == h.step.state &&
           needs_power(h.step.kind) && !h.step.powered &&
           (h.step.status == step_status::pending || h.step.status == step_status::running);
}

// ---- power-on policies (az-cold-start task 2b) ---------------------------------

/// How often a boot node reads every BMC again for the settings check
/// (Requirement 5.7), and how long it waits before setting again a policy
/// that did not take.
inline constexpr std::int64_t power_policy_recheck_ms = 24LL * 60 * 60 * 1000;
inline constexpr std::int64_t power_policy_retry_ms = 5LL * 60 * 1000;
/// At most this many BMC calls per pass, after the power steps, so a
/// change that moves many slots does not hold the boot node's steps up.
inline constexpr std::size_t power_policies_per_pass = 8;

/// One BMC call a boot node owes a host: set `want` (`apply`), or read
/// what the BMC holds to check it.
struct power_policy_task {
    host_record host;  ///< the id, power settings and boot node
    power_on_policy want;
    bool apply = true;

    friend auto operator==(const power_policy_task&, const power_policy_task&) -> bool = default;
};

/// What `h`'s boot node owes it at `now_ms` (Requirement 5.6), or nothing:
/// set the policy when the BMC has none from metal or another, or when
/// the last one did not take in a way that setting it again can mend (a
/// driver error, or a restore setting or delay the BMC holds but at
/// another value) and `power_policy_retry_ms` has passed; read it again
/// once `power_policy_recheck_ms` has passed. A BMC without the setting
/// or without a delay is reported and not set again: it cannot do more.
/// Manual hosts have no BMC to call; a retired host reports nothing. A
/// `helm` host's call goes to the EC2 module's helm relay, which keeps
/// the policy for the host's helm (task 2c), so it needs the host's tier
/// too.
[[nodiscard]] inline auto power_policy_task_for(const registry_state_machine<>& sm,
                                                const host_record& h, std::int64_t now_ms)
    -> std::optional<power_policy_task> {
    if (h.power.driver == power_driver::manual || h.state == host_state::retired) {
        return std::nullopt;
    }
    const auto want = sm.power_on_policy_for(h);
    auto task = [&](bool apply) {
        power_policy_task t{.host = {}, .want = want, .apply = apply};
        t.host.host_id = h.host_id;
        t.host.state = h.state;
        t.host.power = h.power;
        t.host.power_on.tier = h.power_on.tier;
        t.host.boot_node = h.boot_node;
        return t;
    };
    if (!h.power_policy || h.power_policy->policy != want) {
        return task(true);
    }
    const auto& last = *h.power_policy;
    const auto since = now_ms - last.at_ms;
    const bool mendable =
        !last.error.empty() ||
        (last.state && ((last.state->restore && *last.state->restore != want.restore) ||
                        (want.restore != power_restore::always_off && last.state->delay_s &&
                         *last.state->delay_s != want.delay_s)));
    if (mendable && since >= power_policy_retry_ms) {
        return task(true);
    }
    if (since >= power_policy_recheck_ms) {
        return task(false);
    }
    return std::nullopt;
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
    /// After a pass that reached the data layer: `boot_node` is alive.
    /// Nothing by default; a boot node apart is seen on its fetch.
    virtual auto seen(std::int64_t /*now_ms*/, const std::string& /*boot_node*/) -> void {}
    /// The BMC calls `boot_node` owes its hosts (`power_policy_task_for`,
    /// az-cold-start task 2b), at most `max`; nothing when the data layer
    /// is unreachable.
    [[nodiscard]] virtual auto power_policies(const std::string& boot_node, std::int64_t now_ms,
                                              std::size_t max)
        -> std::optional<std::vector<power_policy_task>> = 0;
    /// Commits what a BMC call found; nothing when it is not known to have
    /// committed.
    [[nodiscard]] virtual auto report_power_policy(std::int64_t now_ms,
                                                   const std::string& boot_node,
                                                   const report_power_policy_command& report)
        -> std::optional<registry_result> = 0;
};

/// The power steps in the registry itself.
class registry_power_link final : public power_step_link {
public:
    explicit registry_power_link(registry_access& registry) : _registry(registry) {}

    [[nodiscard]] auto power_steps(const std::string& boot_node)
        -> std::optional<std::vector<host_record>> override {
        std::vector<host_record> mine;
        std::optional<std::int64_t> last_seen;
        if (!_registry.read([&](const registry_state_machine<>& sm) {
                for (const auto& [id, h] : sm.hosts()) {
                    if (h.boot_node == boot_node && wants_power(h)) {
                        mine.push_back(h);
                    }
                }
                if (const auto* b = sm.boot_node(boot_node)) {
                    last_seen = b->last_seen_ms;
                }
            })) {
            return std::nullopt;
        }
        _last_seen = last_seen;
        return mine;
    }

    /// A boot node beside the data layer is seen on its pass, as one apart
    /// is on its fetch: its hosts' link to metal (az-cold-start task 12).
    auto seen(std::int64_t now_ms, const std::string& boot_node) -> void override {
        if (_last_seen && now_ms - *_last_seen >= boot_seen_interval_ms) {
            (void)_registry.propose({.now_ms = now_ms,
                                     .actor = "boot-node/" + boot_node,
                                     .op = boot_node_seen_command{.id = boot_node}});
            _last_seen.reset();
        }
    }

    [[nodiscard]] auto report_power(std::int64_t now_ms, const std::string& boot_node,
                                    const step_power_command& report)
        -> std::optional<registry_result> override {
        return _registry.propose({.now_ms = now_ms, .actor = boot_node, .op = report});
    }

    [[nodiscard]] auto power_policies(const std::string& boot_node, std::int64_t now_ms,
                                      std::size_t max)
        -> std::optional<std::vector<power_policy_task>> override {
        std::vector<power_policy_task> out;
        if (!_registry.read([&](const registry_state_machine<>& sm) {
                for (const auto& [id, h] : sm.hosts()) {
                    if (out.size() >= max) {
                        break;
                    }
                    if (h.boot_node != boot_node) {
                        continue;
                    }
                    if (auto t = power_policy_task_for(sm, h, now_ms)) {
                        out.push_back(std::move(*t));
                    }
                }
            })) {
            return std::nullopt;
        }
        return out;
    }

    [[nodiscard]] auto report_power_policy(std::int64_t now_ms, const std::string& boot_node,
                                           const report_power_policy_command& report)
        -> std::optional<registry_result> override {
        return _registry.propose({.now_ms = now_ms, .actor = boot_node, .op = report});
    }

private:
    registry_access& _registry;
    std::optional<std::int64_t> _last_seen;  // from the last pass's read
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
        _link.seen(now_ms, _id);
        policies(now_ms);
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

    /// Sets or re-reads the power-on policies it owes (az-cold-start task
    /// 2b, Requirements 5.6 and 5.7), after the power steps. A host whose
    /// BMC cannot be reached keeps the policy it last took: it powers on
    /// by it without metal (5.6).
    auto policies(std::int64_t now_ms) -> void {
        auto tasks = _link.power_policies(_id, now_ms, power_policies_per_pass);
        if (!tasks) {
            return;
        }
        for (const auto& t : *tasks) {
            auto* d = _drivers(t.host);
            if (d == nullptr) {
                continue;  // no driver here; the settings check shows none taken
            }
            const auto got = t.apply ? d->apply_power_policy(t.want) : d->read_power_policy();
            report_power_policy_command r{.host_id = t.host.host_id, .policy = t.want};
            if (got) {
                r.state = got.value();
            } else {
                r.error = got.error().substr(0, registry_limits::reason);
            }
            (void)_link.report_power_policy(now_ms, _id, r);
        }
    }

    std::string _id;
    std::unique_ptr<registry_power_link> _own_link;
    power_step_link& _link;
    driver_lookup _drivers;
    std::set<std::pair<std::uint64_t, std::uint64_t>> _unacted;
};

}  // namespace kythira::metal
