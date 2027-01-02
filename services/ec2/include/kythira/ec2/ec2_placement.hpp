// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file ec2_placement.hpp
/// @brief Placement: failure-domain paths, the per-account footprint and
///        the first placement policy with its best-effort spread
///        (`.kiro/specs/ec2-compatible-api/` task 7, design "Placement
///        reserves before it commands" and "Placement spreads each account
///        down the failure-domain path", Requirements 7.2, 7.9 and 7a).
///
/// ### Failure-domain paths (Requirements 7a.1, 7a.2)
///
/// A server sits at `cell > spine > rack > host`. Region and zone come
/// with the request, so placement never chooses between them. A level the
/// operator has not recorded (zero) defaults to the level below it: a host
/// with no rack is a rack of its own, a rack with no spine a spine of its
/// own. `normalize` turns a recorded path into one key per level, with
/// "own" keys that can never equal a recorded one, and says whether it
/// defaulted anything; `choose` counts those servers for the operator
/// metric. Cell 0 is a real cell (a deployment without cells).
///
/// ### The footprint (Requirements 7a.3, 7a.6)
///
/// Per account: live instances per cell, spine, rack and host. It lives in
/// footprint groups (`f/<hash(account)>`), fed by placement deltas keyed by
/// reservation ID after each committed reservation or release, so a delta
/// replayed by a retried step counts once. It is derived state: never
/// consulted to decide whether capacity exists, and rebuilt from the
/// server groups' reservations after a loss (`rebuild_account`).
///
/// ### The policy (Requirements 7.2, 7a.4, 7a.5, 7a.7)
///
/// Filter: whole free cores, 1 GiB pages and NIC functions enough for the
/// instance; a local-volume pin allows only its server. Rank the rest by
/// `(account instances in the cell, spine, rack, on the host, -free
/// cores, server_id)`, lowest first, and take the first; then count the
/// placement into the footprint and the server's free capacity, so the
/// next instance of the same call sees it. Levels wider than the
/// cluster's `spread_level` count as zero, and `off` ranks by free cores
/// alone. Spread is a preference: it never refuses an instance capacity
/// allows. `MinCount` / `MaxCount`: as many as fit up to `MaxCount`, or
/// none and `InsufficientInstanceCapacity` when fewer than `MinCount` fit.
///
/// Builds on every toolchain (no antikythera types).

#include <kythira/ec2/ec2_codec.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <tuple>
#include <utility>
#include <variant>
#include <vector>

namespace kythira::ec2 {

/// Where a server sits (design "Placement spreads each account down the
/// failure-domain path"). Zero means the level was not reported.
struct failure_domain {
    std::uint32_t _cell = 0;
    std::uint32_t _spine = 0;
    std::uint32_t _rack = 0;
    friend auto operator==(const failure_domain&, const failure_domain&) -> bool = default;
};

/// One key per level, defaults applied.
struct domain_path {
    std::uint64_t _cell = 0;
    std::uint64_t _spine = 0;
    std::uint64_t _rack = 0;
    std::uint64_t _host = 0;
    friend auto operator==(const domain_path&, const domain_path&) -> bool = default;
};

/// Keys for defaulted levels: above every recorded 32-bit value.
inline constexpr std::uint64_t k_own_host_key = 1ULL << 63U;  ///< "the host's own"
inline constexpr std::uint64_t k_own_rack_key = 1ULL << 62U;  ///< "the rack's own"

/// The path of `server` with defaults applied; `defaulted` says whether a
/// rack or spine was missing (Requirement 7a.2).
[[nodiscard]] inline auto normalize(const failure_domain& d, std::uint64_t server,
                                    bool* defaulted = nullptr) -> domain_path {
    domain_path p;
    p._cell = d._cell;
    p._host = server;
    p._rack = d._rack != 0 ? d._rack : (k_own_host_key | server);
    if (d._spine != 0) {
        p._spine = d._spine;
    } else if (d._rack != 0) {
        p._spine = k_own_rack_key | d._rack;
    } else {
        p._spine = k_own_host_key | server;
    }
    if (defaulted != nullptr) {
        *defaulted = d._rack == 0 || d._spine == 0;
    }
    return p;
}

/// The widest level placement spreads across (Requirement 7a.7).
enum class spread_level : std::uint8_t {
    off = 0,
    host = 1,
    rack = 2,
    spine = 3,
    cell = 4,  ///< the default
};

/// An account's live instances per level.
struct footprint {
    std::map<std::uint64_t, std::uint32_t> _cells{};
    std::map<std::uint64_t, std::uint32_t> _spines{};
    std::map<std::uint64_t, std::uint32_t> _racks{};
    std::map<std::uint64_t, std::uint32_t> _hosts{};

    auto add(const domain_path& p) -> void {
        ++_cells[p._cell];
        ++_spines[p._spine];
        ++_racks[p._rack];
        ++_hosts[p._host];
    }
    auto remove(const domain_path& p) -> void {
        drop(_cells, p._cell);
        drop(_spines, p._spine);
        drop(_racks, p._rack);
        drop(_hosts, p._host);
    }
    [[nodiscard]] auto in_cell(std::uint64_t k) const -> std::uint32_t { return get(_cells, k); }
    [[nodiscard]] auto in_spine(std::uint64_t k) const -> std::uint32_t { return get(_spines, k); }
    [[nodiscard]] auto in_rack(std::uint64_t k) const -> std::uint32_t { return get(_racks, k); }
    [[nodiscard]] auto on_host(std::uint64_t k) const -> std::uint32_t { return get(_hosts, k); }
    friend auto operator==(const footprint&, const footprint&) -> bool = default;

private:
    static auto drop(std::map<std::uint64_t, std::uint32_t>& m, std::uint64_t k) -> void {
        const auto it = m.find(k);
        if (it != m.end() && --it->second == 0) {
            m.erase(it);
        }
    }
    static auto get(const std::map<std::uint64_t, std::uint32_t>& m, std::uint64_t k)
        -> std::uint32_t {
        const auto it = m.find(k);
        return it == m.end() ? 0 : it->second;
    }
};

// ---- the footprint group --------------------------------------------------------

/// A reservation placed an account's instance at `_path`.
struct add_placement_command {
    std::string _reservation{};
    std::string _account{};
    domain_path _path{};
};
/// The reservation was released.
struct remove_placement_command {
    std::string _reservation{};
};
/// Replaces an account's placements with what the server groups hold
/// (after a footprint group was lost).
struct rebuild_account_command {
    std::string _account{};
    std::vector<std::pair<std::string, domain_path>> _placements{};
};

using footprint_command =
    std::variant<add_placement_command, remove_placement_command, rebuild_account_command>;

inline constexpr std::uint8_t k_footprint_command_version = 1;
inline constexpr std::uint8_t k_footprint_snapshot_version = 1;

namespace detail {
inline auto write_path(codec::writer& w, const domain_path& p) -> void {
    w.u64(p._cell).u64(p._spine).u64(p._rack).u64(p._host);
}
inline auto read_path(codec::reader& r) -> domain_path {
    domain_path p;
    p._cell = r.u64();
    p._spine = r.u64();
    p._rack = r.u64();
    p._host = r.u64();
    return p;
}
}  // namespace detail

[[nodiscard]] inline auto encode_command(const footprint_command& c) -> std::vector<std::byte> {
    codec::writer w;
    w.u8(k_footprint_command_version).u8(static_cast<std::uint8_t>(c.index()));
    std::visit(
        [&w](const auto& v) {
            using T = std::decay_t<decltype(v)>;
            if constexpr (std::is_same_v<T, add_placement_command>) {
                w.str(v._reservation).str(v._account);
                detail::write_path(w, v._path);
            } else if constexpr (std::is_same_v<T, remove_placement_command>) {
                w.str(v._reservation);
            } else {
                w.str(v._account).u32(static_cast<std::uint32_t>(v._placements.size()));
                for (const auto& [id, p] : v._placements) {
                    w.str(id);
                    detail::write_path(w, p);
                }
            }
        },
        c);
    return w.take();
}

[[nodiscard]] inline auto decode_footprint_command(std::span<const std::byte> bytes)
    -> footprint_command {
    codec::reader r(bytes);
    if (r.u8() != k_footprint_command_version) {
        throw ec2_codec_error("ec2 codec: unknown footprint command version");
    }
    footprint_command out;
    switch (r.u8()) {
        case 0: {
            add_placement_command c;
            c._reservation = r.str();
            c._account = r.str();
            c._path = detail::read_path(r);
            out = std::move(c);
            break;
        }
        case 1:
            out = remove_placement_command{._reservation = r.str()};
            break;
        case 2: {
            rebuild_account_command c;
            c._account = r.str();
            for (auto n = r.count(36); n > 0; --n) {
                auto id = r.str();
                c._placements.emplace_back(std::move(id), detail::read_path(r));
            }
            out = std::move(c);
            break;
        }
        default:
            throw ec2_codec_error("ec2 codec: unknown footprint command");
    }
    r.expect_end("footprint command");
    return out;
}

/// The footprint group's state machine. Applying returns one byte: 1 when
/// the command changed something, 0 when it was a replay or a no-op, 0xFF
/// when it did not decode.
class footprint_state_machine {
public:
    auto apply(const std::vector<std::byte>& command, std::uint64_t index)
        -> std::vector<std::byte> {
        _last_applied = index;
        std::uint8_t changed = 0;
        try {
            changed = std::visit([this](const auto& v) { return apply_one(v) ? 1 : 0; },
                                 decode_footprint_command(command));
        } catch (const ec2_codec_error&) {
            changed = 0xFF;
        }
        return {std::byte{changed}};
    }

    [[nodiscard]] auto get_state() const -> std::vector<std::byte> {
        codec::writer w;
        w.u8(k_footprint_snapshot_version).u32(static_cast<std::uint32_t>(_placements.size()));
        for (const auto& [id, pl] : _placements) {
            w.str(id).str(pl.first);
            detail::write_path(w, pl.second);
        }
        return w.take();
    }

    auto restore_from_snapshot(const std::vector<std::byte>& data, std::uint64_t index) -> void {
        codec::reader r(data);
        if (r.u8() != k_footprint_snapshot_version) {
            throw ec2_codec_error("ec2 codec: unknown footprint snapshot version");
        }
        _placements.clear();
        _accounts.clear();
        for (auto n = r.count(40); n > 0; --n) {
            auto id = r.str();
            auto account = r.str();
            const auto path = detail::read_path(r);
            _accounts[account].add(path);
            _placements.emplace(std::move(id), std::pair{std::move(account), path});
        }
        r.expect_end("footprint snapshot");
        _last_applied = index;
    }

    [[nodiscard]] auto last_applied_index() const noexcept -> std::uint64_t {
        return _last_applied;
    }

    [[nodiscard]] auto of(const std::string& account) const -> footprint {
        const auto it = _accounts.find(account);
        return it == _accounts.end() ? footprint{} : it->second;
    }

private:
    auto apply_one(const add_placement_command& c) -> bool {
        if (c._reservation.empty() || _placements.contains(c._reservation)) {
            return false;
        }
        _accounts[c._account].add(c._path);
        _placements.emplace(c._reservation, std::pair{c._account, c._path});
        return true;
    }
    auto apply_one(const remove_placement_command& c) -> bool {
        const auto it = _placements.find(c._reservation);
        if (it == _placements.end()) {
            return false;
        }
        _accounts[it->second.first].remove(it->second.second);
        _placements.erase(it);
        return true;
    }
    auto apply_one(const rebuild_account_command& c) -> bool {
        std::erase_if(_placements, [&c](const auto& kv) { return kv.second.first == c._account; });
        auto& f = _accounts[c._account];
        f = footprint{};
        for (const auto& [id, p] : c._placements) {
            f.add(p);
            _placements.insert_or_assign(id, std::pair{c._account, p});
        }
        return true;
    }

    std::map<std::string, std::pair<std::string, domain_path>> _placements{};
    std::map<std::string, footprint> _accounts{};
    std::uint64_t _last_applied = 0;
};

// ---- choosing servers ------------------------------------------------------------

/// What a server can take now (the server group's view: inventory minus
/// reservations not yet consumed).
struct placement_candidate {
    std::uint64_t _server = 0;
    failure_domain _domain{};
    std::uint32_t _free_cores = 0;
    std::uint32_t _free_pages_1g = 0;
    std::uint32_t _free_nics = 0;
    std::uint32_t _free_blks = 0;  ///< storage functions (volume attachments)
};

struct placement_request {
    std::string _account{};
    std::uint32_t _min_count = 1;
    std::uint32_t _max_count = 1;
    std::uint32_t _vcpus = 1;
    std::uint32_t _pages_1g = 0;
    std::uint32_t _nics = 1;
    std::uint32_t _blks = 0;                        ///< storage functions each instance needs
    std::optional<std::uint64_t> _pinned_server{};  ///< a local volume's server
};

struct placement_choice {
    std::vector<std::uint64_t> _servers{};  ///< one per instance, in launch order
    std::vector<domain_path> _paths{};      ///< the same order
    bool _insufficient = false;             ///< fewer than MinCount fit
    std::uint32_t _defaulted_servers = 0;   ///< candidates with a defaulted level
};

/// Requirement 7.2 / 7a.4: places up to `_max_count` instances, or none
/// when fewer than `_min_count` fit.
[[nodiscard]] inline auto choose(const placement_request& req,
                                 std::vector<placement_candidate> candidates, footprint seen,
                                 spread_level spread) -> placement_choice {
    placement_choice out;
    std::vector<domain_path> paths;
    paths.reserve(candidates.size());
    for (const auto& c : candidates) {
        bool defaulted = false;
        paths.push_back(normalize(c._domain, c._server, &defaulted));
        out._defaulted_servers += defaulted ? 1 : 0;
    }
    const auto level = static_cast<std::uint8_t>(spread);
    const auto count = [&](std::uint8_t at, std::uint32_t n) -> std::uint32_t {
        return level >= at ? n : 0;
    };
    for (std::uint32_t i = 0; i < req._max_count; ++i) {
        std::optional<std::size_t> best;
        std::tuple<std::uint32_t, std::uint32_t, std::uint32_t, std::uint32_t, std::int64_t,
                   std::uint64_t>
            best_key{};
        for (std::size_t k = 0; k < candidates.size(); ++k) {
            const auto& c = candidates[k];
            if (req._pinned_server && *req._pinned_server != c._server) {
                continue;
            }
            if (c._free_cores < req._vcpus || c._free_pages_1g < req._pages_1g ||
                c._free_nics < req._nics || c._free_blks < req._blks) {
                continue;
            }
            const auto& p = paths[k];
            const auto key = std::tuple{
                count(static_cast<std::uint8_t>(spread_level::cell), seen.in_cell(p._cell)),
                count(static_cast<std::uint8_t>(spread_level::spine), seen.in_spine(p._spine)),
                count(static_cast<std::uint8_t>(spread_level::rack), seen.in_rack(p._rack)),
                count(static_cast<std::uint8_t>(spread_level::host), seen.on_host(p._host)),
                -static_cast<std::int64_t>(c._free_cores),
                c._server};
            if (!best || key < best_key) {
                best = k;
                best_key = key;
            }
        }
        if (!best) {
            break;
        }
        auto& c = candidates[*best];
        c._free_cores -= req._vcpus;
        c._free_pages_1g -= req._pages_1g;
        c._free_nics -= req._nics;
        c._free_blks -= req._blks;
        seen.add(paths[*best]);  // the call's own placements count at once
        out._servers.push_back(c._server);
        out._paths.push_back(paths[*best]);
    }
    if (out._servers.size() < req._min_count) {
        out._servers.clear();
        out._paths.clear();
        out._insufficient = true;
    }
    return out;
}

}  // namespace kythira::ec2
