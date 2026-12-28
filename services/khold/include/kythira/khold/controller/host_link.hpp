// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// khold's half of metal's host link (.kiro/specs/khold-block-service/
// task 33; metal-host-lifecycle Requirements 8.1-8.5, 10.1-10.7 and 12.3,
// design "Drains ask the owning service"). Metal never moves data: it
// hands a host to khold, tells it when the host's state or failure domains
// change, and on a drain asks and polls until khold says the host is
// empty. This is that conversation in khold's own types, over the
// controller library, so that it is tested here; the composition root
// that serves metal's wire (`POST /kythira-metal/v1/host`) translates
// metal's `host_service` calls one for one (module boundary rules: no
// module includes another).
//
// Every call is idempotent and cheap: metal repeats them on every pass of
// its registry leader, and a new leader starts over. A call that needs a
// change proposes a controller decision once (the controller drops a
// repeat while one is in flight) and answers `pending` until it commits.
//
//   join      take the host on: `done` once its khold node is in the
//             inventory (it enrolled and reported its capacity, Requirement
//             8.5 for a service VM); `pending` before that. The node takes
//             placements only once a refresh says `in_service` (8.3).
//   refresh   the host's state or failure domains changed. `in_service`
//             lifts a cordon (and a drain metal no longer asks for);
//             every other state cordons: place nothing new (8.2). Metal's
//             `lost` also declares the server lost, so its replicas are
//             rebuilt at once from the other copies. A lost server comes
//             back (reprovisioned, `in_service` again) only once nothing
//             names it any more.
//   drain     empty the host (10.1, 10.5, 10.6): `done` when no replica or
//             reservation names its server, `pending` while replicas move,
//             `refused` when a replica has no server that could take it
//             (the drain would leave its group below its replica count).
//             A replica with no in-sync copy elsewhere waits for that copy
//             (`pending`), it does not refuse. A forced drain is never
//             refused: the server is declared lost, the answer is `done`
//             at once, and `degraded` lists every group that still had a
//             replica on it (rebuilt from the other copies, or lost where
//             the host held the only one).
//   absence   may the host be away for one reboot with its data kept
//             (metal Requirement 12.3)? `done` when every group it is a
//             voter of keeps a majority and an in-sync data copy without
//             it, `pending` while a member elsewhere catches up or a group
//             rebuilds, `refused` otherwise.
//
// Failure domains arrive as names (rack, spine, power domain); placement
// compares numbers, so each name maps to a stable 32-bit FNV-1a hash
// (never 0, which means "not reported"). A collision only makes placement
// treat two domains as one, which is the safe direction.
//
// The facts metal sent are kept per host and applied to the inventory on
// every call and on tick(), so a node that reports after its host's
// refresh still gets its rack and its cordon. They are not part of the
// controller's committed state: metal sends every host again after its
// own leader changes, and the cordons themselves are committed.

#include <kythira/khold/controller/controller.hpp>

#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace kythira::khold::controller {

// What khold needs of metal's host states.
enum class HostState : std::uint8_t {
    before_service = 1,  // registered .. ready: not handed to placement yet
    in_service,
    cordoned,  // cordoned, draining, drained, wiping, failed, retired
    lost,      // metal's `lost`: the host will not return as it was
};

struct HostFacts {
    std::uint64_t host_id{0};
    HostState state{HostState::before_service};
    std::string rack;  // empty: not named
    std::string spine;
    std::string power_domain;
    friend auto operator==(const HostFacts&, const HostFacts&) -> bool = default;
};

enum class LinkStatus : std::uint8_t {
    done = 1,
    pending,
    refused
};

[[nodiscard]] constexpr auto to_string(LinkStatus s) noexcept -> std::string_view {
    switch (s) {
        case LinkStatus::done:
            return "done";
        case LinkStatus::pending:
            return "pending";
        case LinkStatus::refused:
            return "refused";
    }
    return "unknown";
}

struct LinkAnswer {
    LinkStatus status{LinkStatus::pending};
    std::string detail;
    std::vector<std::string> degraded;  // a forced drain's casualties
    friend auto operator==(const LinkAnswer&, const LinkAnswer&) -> bool = default;
};

// A failure domain name as placement's number: FNV-1a, never 0.
[[nodiscard]] constexpr auto domain_id(std::string_view name) noexcept -> std::uint32_t {
    if (name.empty()) {
        return 0;
    }
    std::uint32_t h = 2166136261U;
    for (const char c : name) {
        h ^= static_cast<std::uint8_t>(c);
        h *= 16777619U;
    }
    return h == 0 ? 1 : h;
}

class HostLink {
public:
    HostLink(Controller& controller, Inventory& inventory)
        : _controller{&controller}, _inventory{&inventory} {}

    [[nodiscard]] auto join(const HostFacts& host, Time now) -> LinkAnswer {
        remember(host);
        if (!_inventory->on_host(host.host_id)) {
            return pending("waiting for the khold node on host " + std::to_string(host.host_id) +
                           " to enroll and report its capacity");
        }
        apply(host, now);
        return {LinkStatus::done, {}, {}};
    }

    [[nodiscard]] auto refresh(const HostFacts& host, Time now) -> LinkAnswer {
        remember(host);
        apply(host, now);
        return {LinkStatus::done, {}, {}};
    }

    [[nodiscard]] auto drain(std::uint64_t host, bool force, Time now) -> LinkAnswer {
        const auto server = _inventory->on_host(host);
        if (!server) {
            return {LinkStatus::done, "no khold node on host " + std::to_string(host), {}};
        }
        if (force) {
            return forced(*server, now);
        }
        if (_controller->drained(*server)) {
            return {LinkStatus::done, {}, {}};
        }
        const auto health = _controller->server_health(*server, now);
        if (health != ServerHealth::draining && health != ServerHealth::lost) {
            (void)_controller->drain(*server, now);
            return pending("drain of server " + std::to_string(*server) + " proposed");
        }
        const auto p = _controller->drain_progress(*server);
        if (p.stuck(StuckReason::no_target) > 0) {
            std::string why = "no server can take ";
            bool first = true;
            for (const auto& r : p.replicas) {
                if (r.stuck == StuckReason::no_target) {
                    why += (first ? "" : ", ") + name(r);
                    first = false;
                }
            }
            return {LinkStatus::refused, why, {}};
        }
        std::string detail = std::to_string(p.replicas.size()) + " replicas left, " +
                             std::to_string(p.moving()) + " moving";
        if (const auto n = p.stuck(StuckReason::no_source); n > 0) {
            detail += ", " + std::to_string(n) + " waiting for another copy to catch up";
        }
        return pending(std::move(detail));
    }

    [[nodiscard]] auto absence(std::uint64_t host) const -> LinkAnswer {
        const auto server = _inventory->on_host(host);
        if (!server) {
            return {LinkStatus::done, "no khold node on host " + std::to_string(host), {}};
        }
        const auto a = _controller->absence(*server);
        if (a.verdict == AbsenceVerdict::ok) {
            return {LinkStatus::done, {}, {}};
        }
        std::string detail;
        for (const auto& g : a.blocking) {
            if (!detail.empty()) {
                detail += ", ";
            }
            detail += "volume " + std::to_string(g.volume_id) + " group " +
                      std::to_string(g.group) +
                      (g.verdict == AbsenceVerdict::wait ? " (catching up)" : " (no quorum)");
        }
        return {a.verdict == AbsenceVerdict::wait ? LinkStatus::pending : LinkStatus::refused,
                (a.verdict == AbsenceVerdict::wait ? "waiting on " : "would lose ") + detail,
                {}};
    }

    // Applies the facts metal sent to servers that reported since, and
    // finishes a return that waited for the server to empty.
    auto tick(Time now) -> void {
        for (auto& [_, k] : _facts) {
            if (!k.applied) {
                apply(k, now);
            }
        }
    }

    [[nodiscard]] auto facts(std::uint64_t host) const -> const HostFacts* {
        const auto it = _facts.find(host);
        return it == _facts.end() ? nullptr : &it->second.facts;
    }

private:
    [[nodiscard]] static auto pending(std::string detail) -> LinkAnswer {
        return {LinkStatus::pending, std::move(detail), {}};
    }

    [[nodiscard]] static auto name(const DrainReplica& r) -> std::string {
        return "volume " + std::to_string(r.volume_id) + " group " + std::to_string(r.group) +
               (r.kind == proto::MemberKind::witness ? " witness" : " data replica");
    }

    // What metal last said of a host, and whether its state has been acted
    // on. A state is acted on once per change, so that a drain or cordon an
    // operator set on khold directly is not undone by a later pass.
    struct Known {
        HostFacts facts;
        bool applied{false};
    };

    // Remembers the facts and acts on them now when they changed.
    auto remember(const HostFacts& host) -> Known* {
        if (host.host_id == 0) {
            return nullptr;
        }
        auto& k = _facts[host.host_id];
        if (k.facts != host) {
            k = {host, false};
        }
        return &k;
    }

    auto apply(const HostFacts& host, Time now) -> void {
        if (auto* k = remember(host); k != nullptr && !k->applied) {
            apply(*k, now);
        }
    }

    // Failure domains into the inventory, then the cordon, drain or loss
    // the state asks for; each decision proposed once until it commits.
    auto apply(Known& k, Time now) -> void {
        const auto& host = k.facts;
        const auto server = _inventory->on_host(host.host_id);
        if (!server) {
            return;
        }
        k.applied = true;
        if (const auto* known = _inventory->server(*server)) {
            const auto rack = domain_id(host.rack);
            const auto spine = domain_id(host.spine);
            const auto power = domain_id(host.power_domain);
            if (known->rack != rack || known->spine != spine || known->power != power) {
                auto s = *known;
                s.rack = rack;
                s.spine = spine;
                s.power = power;
                (void)_inventory->set_server(std::move(s));  // same host as before
            }
        }
        const auto health = _controller->server_health(*server, now);
        switch (host.state) {
            case HostState::in_service:
                if (health == ServerHealth::lost) {
                    // Once nothing names it; until then tick() asks again.
                    k.applied = _controller->server_returned(*server, now).has_value();
                    if (!k.applied) {
                        return;
                    }
                }
                if (_controller->draining(*server)) {
                    (void)_controller->undrain(*server, now);
                }
                if (_controller->cordoned(*server)) {
                    (void)_controller->uncordon(*server, now);
                }
                return;
            case HostState::lost:
                if (health != ServerHealth::lost) {
                    (void)_controller->declare_lost(*server, now);
                }
                [[fallthrough]];
            case HostState::before_service:
            case HostState::cordoned:
                if (!_controller->cordoned(*server)) {
                    (void)_controller->cordon(*server, now);
                }
                return;
        }
    }

    [[nodiscard]] auto forced(std::uint64_t server, Time now) -> LinkAnswer {
        LinkAnswer a{LinkStatus::done, {}, {}};
        for (const auto& r : _controller->drain_progress(server).replicas) {
            a.degraded.push_back(name(r));
        }
        if (!a.degraded.empty() && _controller->server_health(server, now) != ServerHealth::lost) {
            (void)_controller->declare_lost(server, now);
            a.detail = "server " + std::to_string(server) +
                       " declared lost; its replicas are rebuilt from the other copies";
        }
        return a;
    }

    Controller* _controller;
    Inventory* _inventory;
    std::map<std::uint64_t, Known> _facts;
};

}  // namespace kythira::khold::controller
