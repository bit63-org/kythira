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

#include <kythira/metal/boot_layer.hpp>
#include <kythira/metal/discovery.hpp>
#include <kythira/metal/enrollment_json.hpp>
#include <kythira/metal/registry.hpp>
#include <kythira/metal/simulated_tpm.hpp>
#include <kythira/metal/service_link.hpp>
#include <kythira/metal/workflow.hpp>

#include <algorithm>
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
    /// The step whose network boot the environment last played, so that a
    /// member that takes over a powered step it never saw boot plays the
    /// boot itself (see `simulated_environment::tick`).
    std::uint64_t booted_step = 0;
    /// Power-on and power-cycle actions, the ones a step must not repeat.
    std::uint64_t power_actions = 0;
    /// What the machine's BMC holds (az-cold-start task 3): its
    /// power-restore setting and power-on delay, as the driver set them.
    /// A machine whose BMC has no delay (`delay_supported` false) powers
    /// on at once whatever `policy.delay_s` says, as an IPMI-only BMC does.
    power_on_policy policy;
    bool delay_supported = true;
    /// The machine was on when mains power went (for `last_state`).
    bool on_at_loss = false;
    /// When the machine's BMC powers it on by itself after mains power
    /// returned (the fleet clock, ms); nothing when it will not.
    std::optional<std::int64_t> restore_at_ms;
    /// Times the BMC powered it on by itself, kept apart from
    /// `power_actions`, which counts the driver's.
    std::uint64_t restored_boots = 0;
};

/// The operations a test can make fail: "read_state", "power_on",
/// "power_off", "power_cycle", "set_next_boot", "apply_power_policy",
/// "read_power_policy".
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
    /// Called with "power_on" or "power_cycle" for each power action, the
    /// ones a step must not repeat: a daemon logs them so a container
    /// scenario can count them across processes (task 14-2).
    auto on_power_action(std::function<void(std::uint64_t host_id, std::string_view action)> f)
        -> void {
        _on_power_action = std::move(f);
    }
    auto power_acted(std::uint64_t host_id, std::string_view action) -> void {
        if (_on_power_action) {
            _on_power_action(host_id, action);
        }
    }

    /// Mains power goes for every machine at once (az-cold-start task 3):
    /// all are off, and none has a power-on pending.
    auto lose_power() -> void {
        for (auto& [id, m] : _machines) {
            m.on_at_loss = m.power == power_state::on;
            m.power = power_state::off;
            m.restore_at_ms.reset();
        }
    }

    /// Mains power returns at `now_ms`: each machine's BMC applies its
    /// policy, `always_on` (and `last_state` for a machine that was on)
    /// after its delay, or at once when the BMC has no delay.
    auto restore_power(std::int64_t now_ms) -> void {
        for (auto& [id, m] : _machines) {
            const bool on = m.policy.restore == power_restore::always_on ||
                            (m.policy.restore == power_restore::last_state && m.on_at_loss);
            if (!on) {
                m.restore_at_ms.reset();
                continue;
            }
            const std::int64_t delay =
                m.delay_supported ? static_cast<std::int64_t>(m.policy.delay_s) * 1000 : 0;
            m.restore_at_ms = now_ms + delay;
        }
    }

    /// Powers on, as their BMCs do, the machines whose wait has passed by
    /// `now_ms`; the ids powered on, in the order they came up (by time,
    /// then id).
    auto advance(std::int64_t now_ms) -> std::vector<std::uint64_t> {
        std::vector<std::pair<std::int64_t, std::uint64_t>> due;
        for (auto& [id, m] : _machines) {
            if (m.restore_at_ms && *m.restore_at_ms <= now_ms) {
                due.emplace_back(*m.restore_at_ms, id);
            }
        }
        std::ranges::sort(due);
        std::vector<std::uint64_t> out;
        for (const auto& [at, id] : due) {
            auto& m = _machines[id];
            m.restore_at_ms.reset();
            if (m.power == power_state::on) {
                continue;  // the boot node got there first
            }
            m.power = power_state::on;
            ++m.restored_boots;
            // Not a driver action, so not `power_acted`. It boots what the
            // BMC would: a pending one-time network boot, else the local
            // disk, the LKG image (az-cold-start Requirement 4).
            if (m.next_boot == boot_source::network_once) {
                ++m.network_boots;
                m.next_boot = boot_source::local;
            }
            out.push_back(id);
        }
        return out;
    }

private:
    std::map<std::uint64_t, simulated_machine> _machines;
    simulated_fault _fault;
    std::function<void(std::uint64_t, std::string_view)> _on_power_action;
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
        boot(m, "power_on");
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
        boot(m, "power_cycle");
        return std::nullopt;
    }
    [[nodiscard]] auto set_next_boot(boot_source source) -> std::optional<std::string> override {
        if (auto e = _fleet.fault(_host_id, "set_next_boot")) {
            return e;
        }
        machine().next_boot = source;
        return std::nullopt;
    }
    /// The same policy as a BMC holds it (az-cold-start task 3): the
    /// fleet's `restore_power` applies it.
    [[nodiscard]] auto apply_power_policy(const power_on_policy& policy)
        -> tpm2::decoded<power_policy_state> override {
        if (auto e = _fleet.fault(_host_id, "apply_power_policy")) {
            return tpm2::decoded<power_policy_state>::fail(*e);
        }
        auto& m = machine();
        m.policy = policy;
        if (!m.delay_supported) {
            m.policy.delay_s = 0;
        }
        return read_power_policy();
    }
    [[nodiscard]] auto read_power_policy() -> tpm2::decoded<power_policy_state> override {
        if (auto e = _fleet.fault(_host_id, "read_power_policy")) {
            return tpm2::decoded<power_policy_state>::fail(*e);
        }
        const auto& m = machine();
        power_policy_state out{.restore = m.policy.restore, .delay_s = std::nullopt};
        if (m.delay_supported) {
            out.delay_s = m.policy.delay_s;
        }
        return out;
    }

private:
    auto machine() -> simulated_machine& { return _fleet.add(_host_id); }
    auto boot(simulated_machine& m, std::string_view action) -> void {
        ++m.power_actions;
        _fleet.power_acted(_host_id, action);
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

    /// Whether checks pass (a test may fail them); by default they do. A
    /// host whose checks fail reports its first drive unhealthy.
    std::function<bool(std::uint64_t host_id)> checks_pass = [](std::uint64_t) { return true; };
    /// What a host's self-check reports (task 9), the topology aside: by
    /// default 64 CPUs, 256 GiB, the IOMMU and Secure Boot on, a 25 GbE
    /// storage port, and every service VM's drive and network function
    /// present, healthy, alone in its IOMMU group and at 25 GbE.
    std::function<self_check_report(const host_record&)> report_for = [](const host_record& h) {
        self_check_report r{.memory_bytes = std::uint64_t{256} << 30U,
                            .cpus = 64,
                            .drives = {},
                            .links = {{.name = "eth0", .mbps = 25'000, .storage = true}},
                            .iommu = true,
                            .secure_boot = true,
                            .topology = std::nullopt};
        std::uint32_t group = 10;
        for (const auto& vm : h.layout.vms) {
            for (const auto& d : vm.drives) {
                r.drives.push_back(
                    {.serial = d, .healthy = true, .iommu_group = group++, .alone = true});
            }
            if (!std::ranges::contains(r.links, vm.net, &checked_link::name)) {
                r.links.push_back({.name = vm.net, .mbps = 25'000, .storage = true});
            }
        }
        if (r.drives.empty()) {
            r.drives.push_back({.serial = "sim-" + std::to_string(h.host_id) + "-boot",
                                .healthy = true,
                                .iommu_group = group,
                                .alone = true});
        }
        return r;
    };
    /// Finish join and drain steps at once, as if every owning service
    /// were instant. Off where a `service_agent` over `simulated_services`
    /// (or real ones) finishes them (task 11).
    bool play_services = true;
    /// Send each host's self-check report straight to the registry. Off
    /// where a test sends signed reports through the boot surface instead
    /// (task 9b).
    bool play_checks = true;
    /// Whether a booted role image enrolls by moving its host itself; off
    /// when a test enrolls it through the data layer's enrollment service
    /// (task 8b) with a simulated TPM.
    bool play_enrollment = true;
    /// When set, a booted role image enrolls through this, the data
    /// layer's enrollment handler (task 8b-4), with a TPM seeded from its
    /// serial (`simulated_ek_hash` is what to register), instead of moving
    /// its host itself. Must outlive the environment.
    const enrollment_handler* enroll_through = nullptr;
    /// With `renew_through`, a powered host enrolled through
    /// `enroll_through` renews every `renew_every_ms` (task 14a-2), as a
    /// real host does once a third of its certificate's life is left; 0
    /// never renews.
    const host_renewal_handler* renew_through = nullptr;
    std::int64_t renew_every_ms = 0;
    /// Send each wiped host's wipe report straight to the registry, with
    /// its token (task 12). Off where a test sends it through the boot
    /// surface instead.
    bool play_wipe = true;
    /// What a host's wipe image reports: by default every drive its
    /// self-check would report destroyed and crypto-erased, and the TPM
    /// cleared.
    std::function<wipe_report(const host_record&)> wipe_for = [this](const host_record& h) {
        wipe_report w{.drives = {}, .tpm_cleared = true};
        for (const auto& d : report_for(h).drives) {
            w.drives.push_back({.serial = d.serial,
                                .key_destroyed = true,
                                .method = sanitize_method::crypto_erase,
                                .sanitized = true,
                                .detail = {}});
        }
        return w;
    };
    /// Finish sanitize steps at once, as hull's sanitize mode would. Off
    /// where a `sanitize_agent` finishes them (task 19).
    bool play_sanitize = true;
    /// The topology a host reports with its checks (task 19), or nothing
    /// for none. By default two sockets with every service VM's drives on
    /// socket 0 and a strict IOMMU, which meets the socket split for
    /// layouts whose CPUs are on 0-31.
    std::function<std::optional<host_topology>(const host_record&)> topology_for =
        [](const host_record& h) -> std::optional<host_topology> {
        host_topology t{.nodes = {{.id = 0, .cpus = "0-31", .memory_mib = 1U << 20U},
                                  {.id = 1, .cpus = "32-63", .memory_mib = 1U << 20U}},
                        .cores = {},
                        .drive_nodes = {},
                        .iommu_strict = true};
        for (const auto& vm : h.layout.vms) {
            for (const auto& d : vm.drives) {
                t.drive_nodes[d] = 0;
            }
        }
        return t;
    };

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
            // Each member keeps its own fleet in memory. When the member
            // that powered a host dies before playing its boot, the host
            // still booted: the member that leads now finds the step
            // powered but never saw the boot, so it plays it here. Every
            // command the boot proposes is safe to apply twice.
            const bool missed = !booted && current && needs_power(h.step.kind) && h.step.powered &&
                                h.step.status != step_status::failed &&
                                (m == nullptr || m->booted_step != h.step.seq);
            if (missed) {
                m = &_fleet.add(h.host_id);
                m->power = power_state::on;
                ++m->network_boots;
            }
            if (booted || missed) {
                proposed += on_network_boot(h, *m, now_ms);
            } else if (current && h.step.status != step_status::done &&
                       h.step.status != step_status::failed) {
                proposed += on_step(h, m, now_ms);
            }
            proposed += maybe_renew(h, m, now_ms);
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
        m.booted_step = h.step.seq;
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
                if (!play_enrollment) {
                    return 0;
                }
                if (enroll_through != nullptr) {
                    return enroll(h, now_ms);
                }
                // The role image enrolls: begin, then finish.
                auto n = move(h, now_ms, "enrollment", host_state::enrolling);
                host_record next = h;
                next.state = host_state::enrolling;
                return n + move(next, now_ms, "enrollment", host_state::checking,
                                "sim-" + std::to_string(h.host_id) + "-" +
                                    std::to_string(m.network_boots));
            }
            case host_state::wiping:
                if (play_wipe && h.step.kind == step_kind::wipe &&
                    h.step.state_entered == h.state_entered) {
                    // The wipe image reports with the token from its
                    // provisioning file (task 12), then powers off.
                    m.power = power_state::off;
                    return propose(now_ms, "wipe-image",
                                   report_wipe_command{.host_id = h.host_id,
                                                       .seq = h.step.seq,
                                                       .token = h.wipe_token,
                                                       .report = wipe_for(h)});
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
                if (play_enrollment && enroll_through != nullptr && m != nullptr &&
                    m->power == power_state::on) {
                    return enroll(h, now_ms);
                }
                if (play_enrollment && m != nullptr && m->power == power_state::on) {
                    return move(h, now_ms, "enrollment", host_state::checking,
                                "sim-" + std::to_string(h.host_id) + "-" +
                                    std::to_string(m->network_boots));
                }
                return 0;
            case step_kind::checks: {
                if (!play_checks) {
                    return 0;
                }
                auto report = report_for(h);
                report.topology = topology_for(h);
                if (!checks_pass(h.host_id) && !report.drives.empty()) {
                    report.drives.front().healthy = false;
                }
                return propose(
                    now_ms, "checks",
                    report_checks_command{
                        .host_id = h.host_id, .seq = h.step.seq, .report = std::move(report)});
            }
            case step_kind::sanitize: {
                if (!play_sanitize) {
                    return 0;
                }
                // hull's sanitize mode (hull-host-agent Requirement 11.6).
                const auto drives = h.pending_layout ? released_drives(h.layout, *h.pending_layout)
                                                     : std::vector<std::string>{};
                return propose(now_ms, "hull",
                               report_step_command{
                                   .host_id = h.host_id,
                                   .seq = h.step.seq,
                                   .ok = true,
                                   .detail = std::to_string(drives.size()) + " drives sanitized"});
            }
            case step_kind::join:
            case step_kind::drain:
                if (!play_services) {
                    return 0;
                }
                return propose(now_ms, std::string(to_string(h.role)),
                               report_step_command{.host_id = h.host_id, .seq = h.step.seq});
            default:
                return 0;
        }
    }

    /// The simulated TPM a host's serial seeds (its first MAC, or its id,
    /// without one).
    static auto seed_of(const host_record& h) -> std::string {
        if (!h.identity.serial.empty()) {
            return h.identity.serial;
        }
        return !h.identity.macs.empty() ? h.identity.macs.front() : std::to_string(h.host_id);
    }

    auto tpm_for(const host_record& h) -> simulated_tpm& {
        auto& t = _tpms[h.host_id];
        if (!t) {
            t = std::make_unique<simulated_tpm>(seed_of(h));
        }
        return *t;
    }

    /// A powered, enrolled host renews once `renew_every_ms` has passed
    /// since it enrolled or last renewed (on this member: one that takes
    /// over renews at once, which is harmless). A host this member's fleet
    /// never saw is taken as running: another process powered it (a boot
    /// node apart, or the member that led before), and an enrolled host in
    /// these states is up.
    auto maybe_renew(const host_record& h, const simulated_machine* m, std::int64_t now_ms)
        -> std::size_t {
        if (renew_through == nullptr || renew_every_ms <= 0 ||
            (m != nullptr && m->power != power_state::on) || h.certificate_serial.empty() ||
            h.ak_public.empty()) {
            return 0;
        }
        switch (h.state) {
            case host_state::checking:
            case host_state::ready:
            case host_state::in_service:
            case host_state::cordoned:
            case host_state::draining:
            case host_state::drained:
                break;
            default:
                return 0;
        }
        const auto last = _renewed_ms.find(h.host_id);
        if (last != _renewed_ms.end() && now_ms - last->second < renew_every_ms) {
            return 0;
        }
        _renewed_ms[h.host_id] = now_ms;
        auto& tpm = measured(h);
        const std::string body = R"({"host_id":)" + std::to_string(h.host_id) + "}";
        const auto begun = (*renew_through)("begin", body, h.host_id, h.certificate_serial, now_ms);
        if (!begun || begun->first != 200) {
            return 0;
        }
        auto challenge = decode_challenge(begun->second);
        if (!challenge) {
            return 1;
        }
        (void)(*renew_through)(
            "finish", encode_finish_request(h.host_id, tpm.evidence(challenge.value(), h.host_id)),
            h.host_id, h.certificate_serial, now_ms);
        return 2;
    }

    /// The role image enrolls through `enroll_through` (task 8b-4): its
    /// TPM measured the boot the registry expects (the pinned firmware, the
    /// image's PCR 11, this boot's provisioning file), then begin and
    /// finish with a fresh attestation key, as a host does at each boot.
    auto enroll(const host_record& h, std::int64_t now_ms) -> std::size_t {
        auto& tpm = measured(h);
        _renewed_ms[h.host_id] = now_ms;
        const auto begun =
            (*enroll_through)("begin",
                              encode_begin_request({.host_id = h.host_id,
                                                    .ek_public = tpm2b_public(tpm.ek_public()),
                                                    .ak_public = tpm2b_public(tpm.ak_public()),
                                                    .service = {}}),
                              h.boot_node, now_ms);
        if (!begun || begun->first != 200) {
            return 0;
        }
        auto challenge = decode_challenge(begun->second);
        if (!challenge) {
            return 1;
        }
        (void)(*enroll_through)(
            "finish", encode_finish_request(h.host_id, tpm.evidence(challenge.value(), h.host_id)),
            h.boot_node, now_ms);
        return 2;
    }

    /// `h`'s TPM as its current boot left it: the PCRs that boot measured
    /// and the boot's attestation key, the same on whichever member asks,
    /// so a member that takes over plays the host's renewals with the key
    /// and PCRs it enrolled with.
    auto measured(const host_record& h) -> simulated_tpm& {
        auto& tpm = tpm_for(h);
        std::optional<std::string> file;
        bytes pcr11;
        (void)_registry.read([&](const registry_state_machine<>& sm) {
            if (const auto* i = sm.image(h.image_id)) {
                pcr11 = i->pcr11;
            }
            if (const auto* b = sm.boot_node(h.boot_node)) {
                file = provisioning_file(h, *b);
            }
        });
        for (const auto pcr : firmware_pcrs) {
            const auto pinned = h.pinned_pcrs.find(pcr);
            tpm.set_pcr(
                pcr, pinned != h.pinned_pcrs.end()
                         ? pinned->second
                         : tpm2::digest(tpm2::alg::sha256, bytes{'s', 'i', 'm', '-', 'f', 'w',
                                                                 static_cast<std::uint8_t>(pcr)}));
        }
        if (pcr11.size() == 32) {
            tpm.set_pcr(image_pcr, pcr11);
        }
        if (file) {
            tpm.set_pcr(provisioning_pcr,
                        provisioning_pcr_value(bytes(file->begin(), file->end())));
        }
        tpm.seeded_attestation_key(seed_of(h), "attestation " + std::to_string(boot_entry(h)));
        return tpm;
    }

    simulated_fleet& _fleet;
    registry_access& _registry;
    std::map<std::uint64_t, std::unique_ptr<simulated_tpm>> _tpms;
    std::map<std::uint64_t, std::int64_t> _renewed_ms;
};

/// The owning services for simulated hosts (task 11): EC2, khold and S3,
/// each holding some data per host that a drain moves a little at a time.
/// A test can make one refuse drains (no target to move to), slow,
/// unreachable, or refuse a join, and reads what each was told.
class simulated_services {
public:
    /// One simulated service.
    class service final : public host_service {
    public:
        explicit service(owning_service which) : _which(which) {}

        /// What a newly joined host holds, and what a drain pass moves.
        std::uint32_t initial_units = 3;
        std::uint32_t units_per_pass = 1;
        /// Drains would leave this much below its replica count with no
        /// target: refused unless forced, which leaves it degraded.
        std::uint32_t stranded = 0;
        bool reachable = true;
        bool refuse_join = false;
        /// Non-empty: refuse `absence` with this (Requirement 12.3).
        std::string refuse_absence;

        struct host_entry {
            service_host_view view;
            std::uint32_t units = 0;
            bool placeable = false;  ///< in its placement (in_service)
            bool draining = false;
            drain_request drain;
            /// The last `absence` it agreed to: EC2's scheduled
            /// `system-reboot` event deadline.
            std::optional<std::int64_t> reboot_deadline_ms;
        };

        [[nodiscard]] auto join(const service_host_view& host) -> link_answer override {
            ++joins;
            if (!reachable) {
                return {.status = link_status::pending, .detail = "unreachable", .degraded = {}};
            }
            if (refuse_join) {
                return {.status = link_status::refused,
                        .detail = "no capacity model for this host",
                        .degraded = {}};
            }
            auto [it, fresh] = hosts.try_emplace(host.host_id);
            if (fresh) {
                it->second.units = initial_units;
            }
            it->second.view = host;
            return {.status = link_status::done, .detail = {}, .degraded = {}};
        }

        [[nodiscard]] auto refresh(const service_host_view& host) -> link_answer override {
            ++refreshes;
            if (!reachable) {
                return {.status = link_status::pending, .detail = "unreachable", .degraded = {}};
            }
            auto& e = hosts[host.host_id];
            e.view = host;
            // Requirements 8.2-8.3: placeable only while in service.
            e.placeable = host.state == host_state::in_service;
            return {.status = link_status::done, .detail = {}, .degraded = {}};
        }

        [[nodiscard]] auto drain(const service_host_view& host, const drain_request& request)
            -> link_answer override {
            ++drains;
            if (!reachable) {
                return {.status = link_status::pending, .detail = "unreachable", .degraded = {}};
            }
            auto& e = hosts[host.host_id];
            e.view = host;
            e.draining = true;
            e.drain = request;
            e.placeable = false;
            if (stranded != 0 && !request.force) {
                return {.status = link_status::refused,
                        .detail = std::to_string(stranded) +
                                  " replica(s) would have no target to move to",
                        .degraded = {}};
            }
            const auto moved = std::min(e.units, units_per_pass);
            e.units -= moved;
            moved_units += moved;
            if (e.units != 0) {
                return {.status = link_status::pending,
                        .detail = std::to_string(e.units) + " left to move",
                        .degraded = {}};
            }
            link_answer a{.status = link_status::done, .detail = {}, .degraded = {}};
            for (std::uint32_t i = 0; request.force && i < stranded; ++i) {
                a.degraded.push_back(std::string(to_string(_which)) + "-" +
                                     std::to_string(host.host_id) + "-" + std::to_string(i));
            }
            return a;
        }

        [[nodiscard]] auto absence(const service_host_view& host, const drain_request& request)
            -> link_answer override {
            ++absences;
            if (!reachable) {
                return {.status = link_status::pending, .detail = "unreachable", .degraded = {}};
            }
            auto& e = hosts[host.host_id];
            e.view = host;
            e.placeable = false;
            if (!refuse_absence.empty()) {
                return {.status = link_status::refused, .detail = refuse_absence, .degraded = {}};
            }
            e.reboot_deadline_ms = request.deadline_ms;
            return {.status = link_status::done, .detail = {}, .degraded = {}};
        }

        [[nodiscard]] auto which() const -> owning_service { return _which; }

        std::map<std::uint64_t, host_entry> hosts;
        std::size_t joins = 0;
        std::size_t refreshes = 0;
        std::size_t drains = 0;
        std::size_t absences = 0;
        std::size_t moved_units = 0;

    private:
        owning_service _which;
    };

    simulated_services()
        : ec2(owning_service::ec2), khold(owning_service::khold), s3(owning_service::s3_storage) {}

    [[nodiscard]] auto lookup() -> service_agent::service_lookup {
        return [this](owning_service s) -> host_service* { return &get(s); };
    }

    [[nodiscard]] auto get(owning_service s) -> service& {
        switch (s) {
            case owning_service::ec2:
                return ec2;
            case owning_service::khold:
                return khold;
            case owning_service::s3_storage:
                break;
        }
        return s3;
    }

    service ec2;
    service khold;
    service s3;
};

}  // namespace kythira::metal
