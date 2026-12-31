// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file ec2_cell_router.hpp
/// @brief The regional cell router: the capacity summaries cells publish, the
///        ordered candidate cells for a launch or a new volume, hand-back to
///        the next cell, ClientToken binding and cluster placement groups
///        (`.kiro/specs/fleet-cells/` task 5, design "Cell router",
///        Requirements 3.1-3.5).
///
/// ### Summaries
///
/// Each cell pushes a `cell_summary` at least every 10 s (Requirement 3.1):
/// per instance family and failure domain, how many servers have at least
/// 1, 2, 4, ... 128 whole cores free, the free 1 GiB pages, the servers with
/// any room, and the rate the cell has been reserving at; and the cell's free
/// volume bytes. The router keeps the newest summary per cell in memory:
/// summaries are soft state, rebuilt within one push interval after a
/// router restart, and a summary older than `_stale_after_ms` (30 s by
/// default, three missed pushes) takes its cell out of the candidates, so a
/// cell that stopped publishing is not chosen while it may be down.
///
/// ### Choosing a cell (Requirements 3.2, 3.5)
///
/// A cell fits a launch when its summary is fresh and its servers of the
/// family with enough free cores, capped by its free pages, could hold the
/// request's minimum count. Every cell hosts every subnet (subnets are
/// zone-wide), so the subnet never rules a cell out. Fitting cells are
/// ordered by the account's live instances in the cell, fewest first (from
/// the account's footprint), then by score: the estimated room weighed
/// against the cell's own reservation rate and the picks this router made
/// in the last 10 s, so two front ends seeing one summary do not both pile
/// onto it.
///
/// ### Hand-back and ClientTokens (Requirements 3.2, 3.4)
///
/// `launch` binds the request's ClientToken to a cell before it asks the
/// cell, so a retry after a lost answer goes to the same cell (where the
/// token makes the launch idempotent). The cell answers placed, or "no
/// room" (`InsufficientInstanceCapacity`, or `InsufficientVolumeCapacity`
/// for a volume), which creates nothing; only then does the router rebind
/// the token to the next candidate and try it. Any other answer, including
/// `Unavailable` for a cell that did not answer, ends the walk with the
/// token still bound: the cell may have placed before it went silent, and
/// a retry must find out there. Without candidates the answer is
/// `InsufficientInstanceCapacity`, as EC2's.
///
/// ### Placement groups (Requirement 3.3)
///
/// A `cluster` group stays in one cell: its first launch binds it to the
/// cell that placed it, and later launches only go there (no room there is
/// no room). `spread` and `partition` groups may span cells and are ordered
/// like any launch; the cell spreads within itself.
///
/// The token and group bindings are behind hooks: ec2-controller-scale's
/// ClientToken groups (its task 8) and EC2's placement groups hold them
/// once built. The in-memory `cell_bindings` serves tests and one-cell
/// deployments.

#include <kythira/ec2/ec2_cell_routing.hpp>
#include <kythira/ec2/ec2_cells.hpp>
#include <kythira/ec2/ec2_codec.hpp>

#include <raft/aws_ec2_protocol.hpp>

#include <algorithm>
#include <array>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <tuple>
#include <utility>
#include <vector>

namespace kythira::ec2 {

/// Whole-core bands of a summary: servers with at least 1, 2, 4, ... 128
/// cores free.
inline constexpr std::array<std::uint32_t, 8> k_core_bands{1, 2, 4, 8, 16, 32, 64, 128};

/// One instance family in one failure domain of a cell.
struct cell_capacity {
    std::string _family;
    std::uint32_t _failure_domain = 0;  ///< the spine
    /// Servers with at least `k_core_bands[b]` whole cores free.
    std::array<std::uint32_t, k_core_bands.size()> _servers_by_band{};
    std::uint64_t _free_pages = 0;
    std::uint32_t _servers_with_room = 0;
    /// Instances reserved per minute, recently.
    std::uint32_t _reserved_rate = 0;

    friend auto operator==(const cell_capacity&, const cell_capacity&) -> bool = default;
};

/// A cell's capacity summary (Requirement 3.1).
struct cell_summary {
    cell_id _cell = k_default_cell;
    std::int64_t _as_of_ms = 0;
    std::vector<cell_capacity> _capacity;
    std::uint64_t _free_volume_bytes = 0;

    friend auto operator==(const cell_summary&, const cell_summary&) -> bool = default;
};

inline constexpr std::uint8_t k_cell_summary_version = 1;
/// At most this many (family, failure domain) rows in one summary.
inline constexpr std::size_t k_max_summary_rows = 4096;
inline constexpr std::size_t k_max_family_name = 32;

[[nodiscard]] inline auto encode_cell_summary(const cell_summary& s) -> std::vector<std::byte> {
    codec::writer w;
    w.u8(k_cell_summary_version).u32(s._cell).i64(s._as_of_ms).u64(s._free_volume_bytes);
    w.u32(static_cast<std::uint32_t>(s._capacity.size()));
    for (const auto& c : s._capacity) {
        w.str(c._family).u32(c._failure_domain);
        for (const auto n : c._servers_by_band) {
            w.u32(n);
        }
        w.u64(c._free_pages).u32(c._servers_with_room).u32(c._reserved_rate);
    }
    return w.take();
}

/// A summary as a cell sent it; throws `ec2_codec_error` on anything else.
[[nodiscard]] inline auto decode_cell_summary(std::span<const std::byte> bytes) -> cell_summary {
    codec::reader r(bytes);
    if (r.u8() != k_cell_summary_version) {
        throw ec2_codec_error("ec2 codec: unknown cell summary version");
    }
    cell_summary s;
    s._cell = r.u32();
    s._as_of_ms = r.i64();
    s._free_volume_bytes = r.u64();
    constexpr std::size_t row_bytes = 4 + 4 + (4 * k_core_bands.size()) + 8 + 4 + 4;
    const auto n = r.count(row_bytes);
    if (n > k_max_summary_rows) {
        throw ec2_codec_error("ec2 codec: too many cell summary rows");
    }
    for (std::uint32_t i = 0; i < n; ++i) {
        cell_capacity c;
        c._family = r.str();
        if (c._family.empty() || c._family.size() > k_max_family_name) {
            throw ec2_codec_error("ec2 codec: bad instance family in a cell summary");
        }
        c._failure_domain = r.u32();
        for (auto& b : c._servers_by_band) {
            b = r.u32();
        }
        c._free_pages = r.u64();
        c._servers_with_room = r.u32();
        c._reserved_rate = r.u32();
        s._capacity.push_back(std::move(c));
    }
    r.expect_end("cell summary");
    return s;
}

/// The family of an instance type: its name up to the first dot
/// (`k1.small` is `k1`, `m5.large` is `m5`).
[[nodiscard]] inline auto instance_family(std::string_view type) -> std::string {
    return std::string(type.substr(0, type.find('.')));
}

enum class placement_strategy : std::uint8_t {
    cluster,
    spread,
    partition,
};

/// A placement group as the router needs it.
struct placement_group_info {
    placement_strategy _strategy = placement_strategy::spread;
    /// A cluster group's cell, once its first launch placed it.
    std::optional<cell_id> _cell{};
};

/// What a launch asks the router for.
struct cell_launch_request {
    std::string _account;
    std::string _family;
    std::uint32_t _cores = 1;  ///< per instance
    std::uint64_t _pages = 1;  ///< per instance (1 GiB)
    std::uint32_t _min_count = 1;
    std::string _client_token;     ///< empty: none
    std::string _placement_group;  ///< empty: none
    /// A new volume rather than instances: fits by free volume bytes.
    bool _volume = false;
    std::uint64_t _volume_bytes = 0;
};

/// Where the router keeps its bindings (ClientToken groups and placement
/// groups once built; `cell_bindings` until then).
struct cell_router_hooks {
    /// The account's live instances in a cell (its footprint).
    std::function<std::uint32_t(std::string_view account, cell_id)> _account_instances;
    std::function<std::optional<cell_id>(std::string_view account, std::string_view token)>
        _token_cell;
    std::function<void(std::string_view account, std::string_view token, cell_id)> _bind_token;
    std::function<std::optional<placement_group_info>(std::string_view account,
                                                      std::string_view group)>
        _group;
    std::function<void(std::string_view account, std::string_view group, cell_id)> _bind_group;
};

/// In-memory bindings for the hooks.
class cell_bindings {
public:
    void add_group(std::string account, std::string group, placement_strategy s) {
        const std::scoped_lock l(_m);
        _groups.insert_or_assign({std::move(account), std::move(group)},
                                 placement_group_info{._strategy = s});
    }

    [[nodiscard]] auto hooks(cell_router_hooks h = {}) -> cell_router_hooks {
        h._token_cell = [this](std::string_view a, std::string_view t) -> std::optional<cell_id> {
            const std::scoped_lock l(_m);
            const auto it = _tokens.find({std::string(a), std::string(t)});
            return it == _tokens.end() ? std::nullopt : std::optional(it->second);
        };
        h._bind_token = [this](std::string_view a, std::string_view t, cell_id c) {
            const std::scoped_lock l(_m);
            _tokens.insert_or_assign({std::string(a), std::string(t)}, c);
        };
        h._group = [this](std::string_view a,
                          std::string_view g) -> std::optional<placement_group_info> {
            const std::scoped_lock l(_m);
            const auto it = _groups.find({std::string(a), std::string(g)});
            return it == _groups.end() ? std::nullopt : std::optional(it->second);
        };
        h._bind_group = [this](std::string_view a, std::string_view g, cell_id c) {
            const std::scoped_lock l(_m);
            const auto it = _groups.find({std::string(a), std::string(g)});
            if (it != _groups.end()) {
                it->second._cell = c;
            }
        };
        return h;
    }

private:
    std::mutex _m;
    std::map<std::pair<std::string, std::string>, cell_id> _tokens;
    std::map<std::pair<std::string, std::string>, placement_group_info> _groups;
};

struct cell_router_config {
    /// A summary older than this takes its cell out of the candidates.
    std::int64_t _stale_after_ms = 30'000;
    /// How long this router's own picks weigh on a cell's score.
    std::int64_t _recent_window_ms = 10'000;

    friend auto operator==(const cell_router_config&, const cell_router_config&) -> bool = default;
};

/// The regional cell router. Thread safe.
class cell_router {
public:
    cell_router(cell_router_config config, cell_router_hooks hooks)
        : _config(config), _hooks(std::move(hooks)) {}

    /// Takes a cell's summary; an older one than held is ignored.
    void publish(cell_summary s) {
        const std::scoped_lock l(_m);
        auto& held = _summaries[s._cell];
        if (s._as_of_ms >= held._as_of_ms) {
            held = std::move(s);
        }
    }

    /// The cells to try for `req` at `now_ms`, best first (Requirement 3.5).
    [[nodiscard]] auto candidates(const cell_launch_request& req, std::int64_t now_ms)
        -> std::vector<cell_id> {
        const std::scoped_lock l(_m);
        return candidates_locked(req, now_ms);
    }

    /// Runs a launch (or a new volume): picks, binds and asks cells in turn,
    /// handing back to the next on "no room" (Requirements 3.2-3.4).
    [[nodiscard]] auto launch(const cell_launch_request& req, std::int64_t now_ms,
                              const std::function<aws_ec2::result<std::string>(cell_id)>& ask_cell)
        -> aws_ec2::result<std::string> {
        if (!req._client_token.empty() && _hooks._token_cell) {
            if (const auto bound = _hooks._token_cell(req._account, req._client_token)) {
                return ask_cell(*bound);  // a retry goes back where it went
            }
        }
        std::optional<placement_group_info> group;
        if (!req._placement_group.empty() && _hooks._group) {
            group = _hooks._group(req._account, req._placement_group);
        }
        std::vector<cell_id> order;
        if (group && group->_strategy == placement_strategy::cluster && group->_cell) {
            order = {*group->_cell};
        } else {
            const std::scoped_lock l(_m);
            order = candidates_locked(req, now_ms);
        }
        for (const auto cell : order) {
            if (!req._client_token.empty() && _hooks._bind_token) {
                _hooks._bind_token(req._account, req._client_token, cell);
            }
            {
                const std::scoped_lock l(_m);
                _recent[cell].push_back(now_ms);
            }
            auto answer = ask_cell(cell);
            if (!answer && no_room(answer.err().code, req)) {
                continue;
            }
            if (answer && group && group->_strategy == placement_strategy::cluster &&
                !group->_cell && _hooks._bind_group) {
                _hooks._bind_group(req._account, req._placement_group, cell);
            }
            return answer;
        }
        return aws_ec2::make_error(
            req._volume ? "InsufficientVolumeCapacity" : "InsufficientInstanceCapacity",
            req._volume ? "There is not enough capacity for the volume."
                        : "We currently do not have sufficient capacity "
                          "in the Availability Zone you requested.");
    }

    /// The summaries held, for describe and metrics.
    [[nodiscard]] auto summaries() const -> std::vector<cell_summary> {
        const std::scoped_lock l(_m);
        std::vector<cell_summary> out;
        for (const auto& [_, s] : _summaries) {
            out.push_back(s);
        }
        return out;
    }

private:
    cell_router_config _config;
    cell_router_hooks _hooks;
    mutable std::mutex _m;
    std::map<cell_id, cell_summary> _summaries;
    std::map<cell_id, std::deque<std::int64_t>> _recent;

    [[nodiscard]] static auto no_room(std::string_view code, const cell_launch_request& req)
        -> bool {
        return code ==
               (req._volume ? "InsufficientVolumeCapacity" : "InsufficientInstanceCapacity");
    }

    /// The instances `s` could hold for `req`, an estimate: servers of the
    /// family with enough cores free, capped by free pages.
    [[nodiscard]] static auto room(const cell_summary& s, const cell_launch_request& req)
        -> std::uint64_t {
        if (req._volume) {
            return req._volume_bytes == 0 ? s._free_volume_bytes
                                          : s._free_volume_bytes / req._volume_bytes;
        }
        std::uint64_t servers = 0;
        std::uint64_t pages = 0;
        for (const auto& c : s._capacity) {
            if (c._family != req._family) {
                continue;
            }
            // Servers with at least the request's cores: the smallest band
            // at or above it (bands are lower bounds, so this undercounts
            // between bands, never over). Above the largest band nothing
            // is counted: the cell says whether it has such a server.
            std::size_t b = 0;
            while (b < k_core_bands.size() && k_core_bands.at(b) < req._cores) {
                ++b;
            }
            if (b < k_core_bands.size()) {
                servers += c._servers_by_band.at(b);
            }
            pages += c._free_pages;
        }
        const auto by_pages = req._pages == 0 ? servers : pages / req._pages;
        return std::min(servers, by_pages);
    }

    [[nodiscard]] auto candidates_locked(const cell_launch_request& req, std::int64_t now_ms)
        -> std::vector<cell_id> {
        struct ranked {
            std::uint32_t _account;
            double _score;
            cell_id _cell;
        };
        std::vector<ranked> fits;
        for (const auto& [cell, s] : _summaries) {
            if (now_ms - s._as_of_ms > _config._stale_after_ms) {
                continue;
            }
            const auto r = room(s, req);
            if (r < std::max<std::uint64_t>(1, req._volume ? 1 : req._min_count)) {
                continue;
            }
            auto& recent = _recent[cell];
            while (!recent.empty() && now_ms - recent.front() > _config._recent_window_ms) {
                recent.pop_front();
            }
            std::uint64_t reserving = recent.size();
            for (const auto& c : s._capacity) {
                if (c._family == req._family) {
                    reserving += c._reserved_rate;
                }
            }
            const double score = static_cast<double>(r) / (1.0 + static_cast<double>(reserving));
            const auto account =
                _hooks._account_instances ? _hooks._account_instances(req._account, cell) : 0U;
            fits.push_back({account, score, cell});
        }
        std::sort(fits.begin(), fits.end(), [](const ranked& a, const ranked& b) {
            return std::tuple(a._account, -a._score, a._cell) <
                   std::tuple(b._account, -b._score, b._cell);
        });
        std::vector<cell_id> out;
        out.reserve(fits.size());
        for (const auto& f : fits) {
            out.push_back(f._cell);
        }
        return out;
    }
};

/// An instance type's whole cores and 1 GiB pages, from the region's
/// catalog (ec2_region.hpp); nullopt for a type it does not know.
using instance_shape_lookup =
    std::function<std::optional<std::pair<std::uint32_t, std::uint64_t>>(std::string_view type)>;

/// The router's view of a routed `RunInstances` or `CreateVolume`; nullopt
/// when the call cannot be read (an unknown type, a bad count), which a cell
/// refuses with EC2's own error.
[[nodiscard]] inline auto launch_request_from(const routed_call& call,
                                              const instance_shape_lookup& shape)
    -> std::optional<cell_launch_request> {
    cell_launch_request req;
    req._account = call._principal.account;
    req._client_token = std::string(call._params.get("ClientToken").value_or(""));
    const auto number = [&](std::string_view name) -> std::optional<std::uint64_t> {
        const auto v = call._params.get(name);
        if (!v) {
            return std::nullopt;
        }
        std::uint64_t n = 0;
        const auto [p, ec] = std::from_chars(v->data(), v->data() + v->size(), n);
        if (ec != std::errc{} || p != v->data() + v->size()) {
            return std::nullopt;
        }
        return n;
    };
    if (call._operation == "CreateVolume") {
        req._volume = true;
        const auto gib = number("Size");
        req._volume_bytes = gib.value_or(0) << 30U;
        return req;
    }
    if (call._operation != "RunInstances" || !shape) {
        return std::nullopt;
    }
    const auto type = call._params.get("InstanceType");
    const auto min = number("MinCount");
    if (!type || !min || *min == 0 || *min > 0xFFFFFFFFULL) {
        return std::nullopt;
    }
    const auto sh = shape(*type);
    if (!sh) {
        return std::nullopt;
    }
    req._family = instance_family(*type);
    req._cores = sh->first;
    req._pages = sh->second;
    req._min_count = static_cast<std::uint32_t>(*min);
    req._placement_group = std::string(call._params.get("Placement.GroupName").value_or(""));
    return req;
}

/// The dispatcher's `_launch` hook over a router: reads the call, then lets
/// the router pick, bind and hand back.
[[nodiscard]] inline auto cell_launch_hook(cell_router& router, instance_shape_lookup shape,
                                           std::function<std::int64_t()> now_ms)
    -> decltype(cell_dispatch_hooks::_launch) {
    return [&router, shape = std::move(shape), now_ms = std::move(now_ms)](
               const routed_call& call,
               const std::function<aws_ec2::result<std::string>(cell_id)>& ask)
               -> std::optional<aws_ec2::result<std::string>> {
        const auto req = launch_request_from(call, shape);
        if (!req) {
            return std::nullopt;
        }
        return router.launch(*req, now_ms(), ask);
    };
}

}  // namespace kythira::ec2
