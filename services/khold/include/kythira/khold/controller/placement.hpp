// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// The khold controller's inventory and placement (.kiro/specs/
// khold-block-service/ task 11, design "Striping" and "Thin provisioning
// and reservations"; Requirements 3.2, 4.3, 4.4, 4.6, 5.1, 5.3, 5.4 and
// 12.2). Deterministic and single-threaded like the rest of the
// controller library: the same inventory and the same requests always
// give the same placement, ties broken by server ID and drive index.
//
//   budgets      each server's leader budget comes from its capacity
//                report: throughput is the usable link (98 % of line
//                rate) over max(1, data replicas - 1), because a leader
//                sends each write to every other data replica and serves
//                every read from the same port; IOPS is a share of its
//                healthy drives' measured random IOPS. Every group leader
//                placed on a server reserves the volume's limits over G
//                from that budget.
//   width        G = clamp(ceil(headroom x max(mibs / leader_mibs,
//                iops / leader_iops)), G_min, 64), with the median
//                remaining budget of the servers that could lead; then G
//                grows until the leaders fit (no server leads more of a
//                volume's groups than G over the number of servers asks),
//                and a volume no G up to 64 fits is refused.
//   members      data replicas, then the witness, on distinct physical
//                hosts and, where the inventory reports racks or power
//                domains, in distinct ones (the witness never shares one
//                with a data replica of its group); among those, a spine
//                no member uses yet is preferred; on a server, the drive
//                with the least reserved; preferred leader first.
//   hosts        a server is a khold node; the metal host it runs on
//                (bare metal, a storage board or a service VM; task 32,
//                Requirement 22) is its failure domain, with rack, spine
//                and power taken from metal's records, never the VM's. A
//                host carries at most one khold node: the inventory
//                refuses a second server on a host that has one.
//   space        a data replica reserves its column (C / G bytes) on its
//                drive against capacity x the pool's overcommit ratio; a
//                drive above the refusal watermark of physical use, or
//                failed, takes nothing new. A witness reserves nothing:
//                it holds descriptors only.
//
// What this file does not decide: when to move groups off a full drive
// and in which order replicas are replaced (controller.hpp).

#include <kythira/khold/khold_proto.hpp>

#include <algorithm>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <map>
#include <optional>
#include <set>
#include <utility>
#include <vector>

namespace kythira::khold::controller {

namespace proto = ak::proto;

// A storage server as its capacity report and the inventory describe it.
struct StorageDrive {
    std::uint8_t index{0};
    std::uint64_t capacity_bytes{0};
    std::uint64_t used_bytes{0};  // physical, as the node reports it
    std::uint32_t read_iops{0};   // measured random 4 KiB
    std::uint32_t write_iops{0};
    bool failed{false};
    friend auto operator==(const StorageDrive&, const StorageDrive&) -> bool = default;
};

// Where a khold node runs (Requirement 22.1).
enum class NodePlacement : std::uint8_t {
    unreported,
    linux_host,     // a `linux` host running the Kythira host image
    storage_board,  // a storage board under helm (ak-khold)
    service_vm,     // a khold service VM hull starts on a storage host
};

// Whether a service VM's host also runs EC2 tenants (Requirement 22.9).
enum class HostSharing : std::uint8_t {
    dedicated,
    mixed,  // opted in, with the socket split
};

struct StorageServer {
    std::uint64_t server_id{0};
    proto::StorageEndpoint endpoint{};
    std::uint16_t port{0};
    // The metal host the node runs on (0: not reported, the server is its
    // own host). rack, spine and power come from metal's host and rack
    // records for that host.
    std::uint64_t host_id{0};
    std::uint32_t rack{0};   // 0: not reported
    std::uint32_t spine{0};  // 0: not reported
    std::uint32_t power{0};  // 0: not reported
    NodePlacement placement{NodePlacement::unreported};
    HostSharing sharing{HostSharing::dedicated};
    std::uint32_t link_mbps{0};
    std::vector<StorageDrive> drives;  // ascending index
    bool accepts{true};                // false while draining or down
    friend auto operator==(const StorageServer&, const StorageServer&) -> bool = default;
};

// Per storage pool (Requirement 4.4).
struct PoolPolicy {
    double overcommit_ratio{1.0};
    std::uint8_t warning_pct{80};
    std::uint8_t refusal_pct{90};
};

struct WidthPolicy {
    double headroom{1.5};
    std::uint16_t min_width{2};
    std::uint16_t max_width{64};
    double link_efficiency{0.98};  // usable share of the line rate
    double iops_share{0.5};        // of a server's drives' measured IOPS
};

// What a volume asks for.
struct VolumeRequest {
    std::uint64_t capacity_bytes{0};
    std::uint32_t iops{0};       // the class ceiling (or provisioned value)
    std::uint32_t mib_per_s{0};  // likewise
    std::uint8_t data_replicas{2};
    std::uint8_t witnesses{1};
    std::uint16_t width{0};  // non-zero: exactly this width (a clone keeps its source's)
};

struct MemberPlacement {
    std::uint64_t server_id{0};
    proto::MemberKind kind{proto::MemberKind::data};
    std::uint8_t drive{0};
    friend auto operator==(const MemberPlacement&, const MemberPlacement&) -> bool = default;
};

struct GroupPlacement {
    // The preferred leader first, then the other data replicas, then the
    // witnesses (a layout lists them by server ID; see to_layout_members).
    std::vector<MemberPlacement> members;
    friend auto operator==(const GroupPlacement&, const GroupPlacement&) -> bool = default;
};

struct Placement {
    std::uint16_t width{0};
    std::uint64_t column_bytes{0};  // each data replica's reservation
    std::uint32_t group_iops{0};    // each leader's reservation
    std::uint32_t group_mibs{0};
    std::vector<GroupPlacement> groups;
    friend auto operator==(const Placement&, const Placement&) -> bool = default;
};

enum class PlacementError : std::uint8_t {
    bad_request,         // no capacity, no data replica, more than five voters
    too_few_servers,     // not enough servers in distinct failure domains
    no_space,            // no drive with room for a column
    insufficient_budget  // no width up to the maximum carries the limits (12.2)
};

enum class InventoryError : std::uint8_t {
    host_taken,  // another khold node already runs on this host (22.3)
};

[[nodiscard]] constexpr auto to_string(PlacementError e) noexcept -> const char* {
    switch (e) {
        case PlacementError::bad_request:
            return "bad_request";
        case PlacementError::too_few_servers:
            return "too_few_servers";
        case PlacementError::no_space:
            return "no_space";
        case PlacementError::insufficient_budget:
            return "insufficient_budget";
    }
    return "unknown";
}

// A drive's state against the pool's watermarks (design: alarm at the
// warning watermark; place nothing new and move groups off at refusal).
[[nodiscard]] inline auto drive_state(const StorageDrive& d, const PoolPolicy& pool)
    -> proto::DriveState {
    if (d.failed) {
        return proto::DriveState::failed;
    }
    if (d.capacity_bytes == 0) {
        return proto::DriveState::full;
    }
    const auto pct =
        static_cast<double>(d.used_bytes) * 100.0 / static_cast<double>(d.capacity_bytes);
    if (pct >= pool.refusal_pct) {
        return proto::DriveState::full;
    }
    if (pct >= pool.warning_pct) {
        return proto::DriveState::warning;
    }
    return proto::DriveState::ok;
}

// The storage inventory and what placements reserved on it.
class Inventory {
public:
    explicit Inventory(PoolPolicy pool = {}, WidthPolicy width = {}) : _pool{pool}, _width{width} {}

    // Adds or refreshes a server. Refused, changing nothing, when another
    // server already runs on the same metal host (Requirement 22.3).
    //
    // A refresh that names no host (0), rack, spine or power domain keeps
    // the ones the server already has: the host comes from the helm that
    // carries the node's reports (design "Placements"), and a helm that
    // restarts, or whose standby takes over, can register the node again
    // before it has the host's metal record back. Blanking the host then
    // would have let a second node onto it and let placement put two
    // members of a group there. A different non-zero host is a move
    // (bare metal <-> service VM after evacuation) and is taken.
    auto set_server(StorageServer server) -> std::expected<void, InventoryError> {
        if (const auto it = _servers.find(server.server_id); it != _servers.end()) {
            const auto& known = it->second;
            const auto keep = [](auto& now, const auto& before) {
                if (now == 0) {
                    now = before;
                }
            };
            keep(server.host_id, known.host_id);
            keep(server.rack, known.rack);
            keep(server.spine, known.spine);
            keep(server.power, known.power);
        }
        if (const auto other = on_host(server.host_id); other && *other != server.server_id) {
            return std::unexpected(InventoryError::host_taken);
        }
        std::ranges::sort(server.drives, {}, &StorageDrive::index);
        const auto id = server.server_id;
        _servers[id] = std::move(server);
        return {};
    }
    // The server on a metal host, if any (host 0 names none).
    [[nodiscard]] auto on_host(std::uint64_t host) const -> std::optional<std::uint64_t> {
        if (host == 0) {
            return std::nullopt;
        }
        for (const auto& [id, s] : _servers) {
            if (s.host_id == host) {
                return id;
            }
        }
        return std::nullopt;
    }
    auto remove_server(std::uint64_t id) -> void { _servers.erase(id); }
    [[nodiscard]] auto server(std::uint64_t id) const -> const StorageServer* {
        const auto it = _servers.find(id);
        return it == _servers.end() ? nullptr : &it->second;
    }
    [[nodiscard]] auto servers() const -> const std::map<std::uint64_t, StorageServer>& {
        return _servers;
    }
    [[nodiscard]] auto pool() const -> const PoolPolicy& { return _pool; }

    // Reserved bytes on a drive, and a server's reserved leader budget
    // (Requirement 4.6 reports these per replica, drive and pool).
    [[nodiscard]] auto reserved_bytes(std::uint64_t server, std::uint8_t drive) const
        -> std::uint64_t {
        const auto it = _drive_reserved.find({server, drive});
        return it == _drive_reserved.end() ? 0 : it->second;
    }
    [[nodiscard]] auto reserved_mibs(std::uint64_t server) const -> double {
        const auto it = _leader_reserved.find(server);
        return it == _leader_reserved.end() ? 0.0 : it->second.mibs;
    }
    [[nodiscard]] auto reserved_iops(std::uint64_t server) const -> double {
        const auto it = _leader_reserved.find(server);
        return it == _leader_reserved.end() ? 0.0 : it->second.iops;
    }

    // A server's whole leader budget for groups with `data_replicas`.
    [[nodiscard]] auto leader_mibs(const StorageServer& s, std::uint8_t data_replicas) const
        -> double {
        const auto usable =
            static_cast<double>(s.link_mbps) * 1e6 / 8.0 / 1048576.0 * _width.link_efficiency;
        return usable / static_cast<double>(std::max<int>(1, data_replicas - 1));
    }
    [[nodiscard]] auto leader_iops(const StorageServer& s) const -> double {
        double iops = 0;
        for (const auto& d : s.drives) {
            if (!d.failed) {
                iops += std::min(d.read_iops, d.write_iops);
            }
        }
        return iops * _width.iops_share;
    }

    // Chooses the width and every group's members for a new volume, or
    // says why it cannot. Reserves nothing: reserve() does, once the
    // controller has committed the decision.
    [[nodiscard]] auto place(const VolumeRequest& req) const
        -> std::expected<Placement, PlacementError> {
        const auto voters = static_cast<std::size_t>(req.data_replicas) + req.witnesses;
        if (req.capacity_bytes == 0 || req.data_replicas == 0 || voters > 5) {
            return std::unexpected(PlacementError::bad_request);
        }
        auto leaders = leader_candidates(req);
        if (leaders.empty()) {
            return std::unexpected(PlacementError::too_few_servers);
        }
        if (req.width != 0) {
            if (req.width > _width.max_width) {
                return std::unexpected(PlacementError::bad_request);
            }
            return place_width(req, req.width, leaders);
        }
        std::vector<double> mibs;
        std::vector<double> iops;
        for (const auto& c : leaders) {
            mibs.push_back(c.mibs);
            iops.push_back(c.iops);
        }
        const auto median = [](std::vector<double> v) {
            std::ranges::sort(v);
            return v[v.size() / 2];
        };
        const double need = std::max(
            req.mib_per_s == 0 ? 0.0
                               : static_cast<double>(req.mib_per_s) / std::max(median(mibs), 1e-9),
            req.iops == 0 ? 0.0 : static_cast<double>(req.iops) / std::max(median(iops), 1e-9));
        auto width = static_cast<std::uint32_t>(std::ceil(_width.headroom * need));
        width = std::clamp<std::uint32_t>(width, _width.min_width, _width.max_width);
        std::optional<PlacementError> last;
        for (; width <= _width.max_width; ++width) {
            auto p = place_width(req, static_cast<std::uint16_t>(width), leaders);
            if (p) {
                return p;
            }
            last = p.error();
            if (last != PlacementError::insufficient_budget) {
                return std::unexpected(*last);
            }
        }
        return std::unexpected(PlacementError::insufficient_budget);
    }

    auto reserve(const Placement& p) -> void { account(p, 1); }
    auto release(const Placement& p) -> void { account(p, -1); }

    // One data replica's column alone, as a replica that is leaving holds
    // it until its replacement is in sync.
    auto reserve_column(std::uint64_t server, std::uint8_t drive, std::uint64_t bytes) -> void {
        _drive_reserved[{server, drive}] += bytes;
    }
    auto release_column(std::uint64_t server, std::uint8_t drive, std::uint64_t bytes) -> void {
        auto& r = _drive_reserved[{server, drive}];
        r -= std::min(r, bytes);
    }

    // A replacement member for a group whose remaining members are
    // `keep`: on a server that accepts, conflicts with none of them, is
    // not in `exclude`, and (for a data replica) has a drive with room for
    // `column`; least loaded first, then by server ID, as for a new
    // volume. Reserves nothing.
    [[nodiscard]] auto place_member(const std::vector<std::uint64_t>& keep, proto::MemberKind kind,
                                    std::uint64_t column,
                                    const std::set<std::uint64_t>& exclude) const
        -> std::optional<MemberPlacement> {
        const bool data = kind != proto::MemberKind::witness;
        std::optional<MemberPlacement> best;
        std::uint64_t best_load = 0;
        for (const auto& [id, s] : _servers) {
            if (!s.accepts || exclude.contains(id) ||
                std::ranges::any_of(keep, [&](std::uint64_t k) {
                    return _servers.contains(k) ? conflicts(id, k) : id == k;
                })) {
                continue;
            }
            std::uint8_t drive = 0;
            if (data) {
                const auto d = best_drive(s, column);
                if (!d) {
                    continue;
                }
                drive = *d;
            }
            std::uint64_t load = 0;
            for (const auto& d : s.drives) {
                load += reserved_bytes(id, d.index);
            }
            if (!best || load < best_load) {
                best = MemberPlacement{id, kind, drive};
                best_load = load;
            }
        }
        return best;
    }

private:
    struct Budget {
        double mibs{0};
        double iops{0};
    };
    struct LeaderCandidate {
        std::uint64_t server_id{0};
        double mibs{0};  // remaining
        double iops{0};
    };

    [[nodiscard]] auto has_room(const StorageServer& s, std::uint64_t bytes) const -> bool {
        return best_drive(s, bytes).has_value();
    }

    // The healthy drive with room for `bytes` that has the least reserved
    // (Requirement 5.4 spreads replicas over a server's drives).
    [[nodiscard]] auto best_drive(
        const StorageServer& s, std::uint64_t bytes,
        const std::map<std::pair<std::uint64_t, std::uint8_t>, std::uint64_t>* extra =
            nullptr) const -> std::optional<std::uint8_t> {
        std::optional<std::uint8_t> best;
        std::uint64_t best_reserved = 0;
        for (const auto& d : s.drives) {
            if (drive_state(d, _pool) == proto::DriveState::full ||
                drive_state(d, _pool) == proto::DriveState::failed) {
                continue;
            }
            auto reserved = reserved_bytes(s.server_id, d.index);
            if (extra != nullptr) {
                if (const auto it = extra->find({s.server_id, d.index}); it != extra->end()) {
                    reserved += it->second;
                }
            }
            const auto limit = static_cast<double>(d.capacity_bytes) * _pool.overcommit_ratio;
            if (static_cast<double>(reserved + bytes) > limit) {
                continue;
            }
            if (!best || reserved < best_reserved) {
                best = d.index;
                best_reserved = reserved;
            }
        }
        return best;
    }

    [[nodiscard]] auto leader_candidates(const VolumeRequest& req) const
        -> std::vector<LeaderCandidate> {
        std::vector<LeaderCandidate> out;
        for (const auto& [id, s] : _servers) {
            if (!s.accepts || !has_room(s, 1)) {
                continue;
            }
            out.push_back({id, std::max(0.0, leader_mibs(s, req.data_replicas) - reserved_mibs(id)),
                           std::max(0.0, leader_iops(s) - reserved_iops(id))});
        }
        return out;
    }

    // Distinct failure domains: two servers conflict when they are the
    // same server, run on the same metal host, or share a reported rack or
    // power domain.
    [[nodiscard]] auto conflicts(std::uint64_t a, std::uint64_t b) const -> bool {
        if (a == b) {
            return true;
        }
        const auto& x = _servers.at(a);
        const auto& y = _servers.at(b);
        return (x.host_id != 0 && x.host_id == y.host_id) || (x.rack != 0 && x.rack == y.rack) ||
               (x.power != 0 && x.power == y.power);
    }

    // Whether `a` shares a reported spine with any of `taken`.
    [[nodiscard]] auto shares_spine(std::uint64_t a, const std::vector<std::uint64_t>& taken) const
        -> bool {
        const auto spine = _servers.at(a).spine;
        return spine != 0 && std::ranges::any_of(taken, [&](std::uint64_t t) {
                   return _servers.at(t).spine == spine;
               });
    }

    [[nodiscard]] auto place_width(const VolumeRequest& req, std::uint16_t width,
                                   const std::vector<LeaderCandidate>& leaders) const
        -> std::expected<Placement, PlacementError> {
        Placement p;
        p.width = width;
        p.column_bytes = (req.capacity_bytes + width - 1) / width;
        p.group_mibs = (req.mib_per_s + width - 1) / width;
        p.group_iops = (req.iops + width - 1) / width;
        // Leaders: no server leads more of this volume's groups than
        // ceil(G / candidates), each within its remaining budget.
        const auto per_server = (width + leaders.size() - 1) / leaders.size();
        std::map<std::uint64_t, Budget> left;
        std::map<std::uint64_t, std::size_t> led;
        for (const auto& c : leaders) {
            left[c.server_id] = {c.mibs, c.iops};
        }
        std::map<std::pair<std::uint64_t, std::uint8_t>, std::uint64_t> extra;
        for (std::uint16_t g = 0; g < width; ++g) {
            // The candidate with the most budget left, fewest groups led.
            std::optional<std::uint64_t> leader;
            for (const auto& [id, b] : left) {
                if (led[id] >= per_server || b.mibs < p.group_mibs || b.iops < p.group_iops ||
                    !best_drive(_servers.at(id), p.column_bytes, &extra)) {
                    continue;
                }
                if (!leader || led[id] < led[*leader] ||
                    (led[id] == led[*leader] && b.mibs > left[*leader].mibs)) {
                    leader = id;
                }
            }
            if (!leader) {
                return std::unexpected(PlacementError::insufficient_budget);
            }
            left[*leader].mibs -= p.group_mibs;
            left[*leader].iops -= p.group_iops;
            ++led[*leader];
            auto group = place_members(req, *leader, p.column_bytes, extra);
            if (!group) {
                return std::unexpected(group.error());
            }
            p.groups.push_back(std::move(*group));
        }
        return p;
    }

    [[nodiscard]] auto place_members(
        const VolumeRequest& req, std::uint64_t leader, std::uint64_t column,
        std::map<std::pair<std::uint64_t, std::uint8_t>, std::uint64_t>& extra) const
        -> std::expected<GroupPlacement, PlacementError> {
        GroupPlacement g;
        std::vector<std::uint64_t> taken;
        auto add_data = [&](std::uint64_t id) -> bool {
            const auto d = best_drive(_servers.at(id), column, &extra);
            if (!d) {
                return false;
            }
            extra[{id, *d}] += column;
            g.members.push_back({id, proto::MemberKind::data, *d});
            taken.push_back(id);
            return true;
        };
        if (!add_data(leader)) {
            return std::unexpected(PlacementError::no_space);
        }
        // The other data replicas, then the witnesses: on servers that do
        // not conflict with any member chosen so far, on a spine no member
        // uses yet where one is left, least loaded first (fewest bytes
        // reserved over all drives), then by server ID.
        auto pick = [&](bool data) -> std::optional<std::uint64_t> {
            std::optional<std::uint64_t> best;
            std::uint64_t best_load = 0;
            bool best_shares = false;
            for (const auto& [id, s] : _servers) {
                if (!s.accepts) {
                    continue;
                }
                if (std::ranges::any_of(taken, [&](std::uint64_t t) { return conflicts(id, t); })) {
                    continue;
                }
                if (data && !best_drive(s, column, &extra)) {
                    continue;
                }
                std::uint64_t load = 0;
                for (const auto& d : s.drives) {
                    load += reserved_bytes(id, d.index);
                    if (const auto it = extra.find({id, d.index}); it != extra.end()) {
                        load += it->second;
                    }
                }
                const bool shares = shares_spine(id, taken);
                if (!best || (best_shares && !shares) ||
                    (shares == best_shares && load < best_load)) {
                    best = id;
                    best_load = load;
                    best_shares = shares;
                }
            }
            return best;
        };
        for (std::uint8_t i = 1; i < req.data_replicas; ++i) {
            const auto id = pick(true);
            if (!id) {
                return std::unexpected(PlacementError::too_few_servers);
            }
            (void)add_data(*id);
        }
        for (std::uint8_t i = 0; i < req.witnesses; ++i) {
            const auto id = pick(false);
            if (!id) {
                return std::unexpected(PlacementError::too_few_servers);
            }
            g.members.push_back({*id, proto::MemberKind::witness, 0});
            taken.push_back(*id);
        }
        return g;
    }

    auto account(const Placement& p, int sign) -> void {
        for (const auto& g : p.groups) {
            for (std::size_t i = 0; i < g.members.size(); ++i) {
                const auto& m = g.members[i];
                if (m.kind == proto::MemberKind::data) {
                    auto& r = _drive_reserved[{m.server_id, m.drive}];
                    r = sign > 0 ? r + p.column_bytes : r - std::min(r, p.column_bytes);
                }
            }
            if (!g.members.empty()) {
                auto& b = _leader_reserved[g.members.front().server_id];
                b.mibs = std::max(0.0, b.mibs + sign * static_cast<double>(p.group_mibs));
                b.iops = std::max(0.0, b.iops + sign * static_cast<double>(p.group_iops));
            }
        }
    }

    PoolPolicy _pool;
    WidthPolicy _width;
    std::map<std::uint64_t, StorageServer> _servers;
    std::map<std::pair<std::uint64_t, std::uint8_t>, std::uint64_t> _drive_reserved;
    std::map<std::uint64_t, Budget> _leader_reserved;
};

// A group's members as a layout lists them: by server ID, with endpoints
// from the inventory.
[[nodiscard]] inline auto to_layout_members(const GroupPlacement& g, const Inventory& inv)
    -> std::vector<proto::LayoutMember> {
    std::vector<proto::LayoutMember> out;
    for (const auto& m : g.members) {
        const auto* s = inv.server(m.server_id);
        out.push_back({m.server_id, s != nullptr ? s->endpoint : proto::StorageEndpoint{},
                       s != nullptr ? s->port : std::uint16_t{0}, m.kind, m.drive});
    }
    std::ranges::sort(out, {}, &proto::LayoutMember::server_id);
    return out;
}

}  // namespace kythira::khold::controller
