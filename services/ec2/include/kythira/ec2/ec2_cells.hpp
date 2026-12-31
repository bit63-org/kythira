// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file ec2_cells.hpp
/// @brief Cells: the cell model, the regional and cell role sets, which data
///        groups are regional and which belong to a cell, the regional cell
///        directory (`id_range -> cell`), and a cell's supply of ID blocks
///        (`.kiro/specs/fleet-cells/` tasks 1 and 2, Requirements 1.1, 1.2,
///        1.5 and 2.1-2.4).
///
/// ### The one-cell default
///
/// Cell 0 means "no cells" (design "One cell is not a special case"). A
/// node with no `EC2_CELL_ID` and no `KYTHIRA_EC2_ROLES` is cell 0 with both
/// role sets, which is exactly what ec2_node runs today: the same groups
/// under the same IDs, nothing waiting on a directory, and every ID that was
/// issued before cells existed belonging to cell 0. A deployment grows
/// cells by registering them in the directory and granting them ID blocks;
/// nothing it already holds is renumbered.
///
/// ### Role sets
///
/// `KYTHIRA_EC2_ROLES` names the sets a node runs, the way the other
/// modules split their layers (`KYTHIRA_SNS_ROLES`):
///
/// | Set | Groups | Serves |
/// |---|---|---|
/// | `regional` | catalog, account, network, the cell directory | the EC2 API front end; IDs,
/// ClientTokens, VPC objects, key table | | `cell` | server, volume (each index under this node's
/// cell) | the cell's data layer, fleet tier and helm's link |
///
/// The default is both, in one process. A `cell`-only node takes
/// `EC2_CELL_ID`; a `regional`-only node hosts no cell group at all.
///
/// ### Cell-scoped group IDs
///
/// A data group's local ID is its kind in the top byte and an index below
/// it (ec2_data_groups.hpp). For the cell kinds the index carries the cell
/// in its bits 24-47 and the group's index within the cell below that, so
/// cell 0's groups keep the IDs they have today and a member's Raft
/// directory never moves. The regional kinds keep a plain index.
///
/// ### The cell directory
///
/// Resource IDs stay opaque counters (ec2-compatible-api "Identifiers"):
/// nothing in an ID names its cell. The catalog grants blocks of IDs as it
/// always has, and the directory, a regional state machine, records which
/// cell each granted range of the cell-scoped kinds (instances and volumes)
/// belongs to. A front end routes a call by looking its IDs up there. An ID
/// in no recorded range is cell 0's: every ID issued before the deployment
/// had cells, and every ID of a deployment that never has any. Ranges of one
/// kind never overlap, a range is never taken from one cell and given to
/// another here (moving resources between cells is the lifecycle work of
/// task 16), and a grant retried after a lost answer changes nothing.
///
/// ### A cell's ID supply
///
/// A cell takes IDs from blocks it was granted in advance (Requirement
/// 2.2), so creating a volume or launching an instance never waits on the
/// regional layer. `cell_id_supply` holds them: it asks for another block
/// when one kind runs below its low-water mark, and only answers "none
/// left" when the cache is empty and the regional layer cannot grant more,
/// which the caller turns into a retryable `Unavailable` (Requirement 2.3).
/// A block is used only once the directory has recorded it, so a front end
/// never meets an ID it cannot route. The cache lives with the cell's
/// leader: one lost on a leader change only skips those IDs, which the
/// catalog never hands out again.

#include <kythira/ec2/ec2_catalog.hpp>
#include <kythira/ec2/ec2_codec.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <iterator>
#include <map>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

namespace kythira::ec2 {

/// A cell's number. 0 is the one-cell default.
using cell_id = std::uint32_t;

inline constexpr cell_id k_default_cell = 0;

/// The largest cell number a cell-scoped group ID can carry (24 bits).
inline constexpr cell_id k_max_cell = (cell_id{1} << 24U) - 1U;

// ---- role sets -------------------------------------------------------------

/// The role sets a node runs (`KYTHIRA_EC2_ROLES`).
struct ec2_roles {
    bool _regional = true;
    bool _cell = true;

    /// Both sets in one process: the one-cell layout.
    [[nodiscard]] auto combined() const -> bool { return _regional && _cell; }

    friend auto operator==(const ec2_roles&, const ec2_roles&) -> bool = default;
};

/// `regional`, `cell` or both, comma-separated; nullopt for an empty list, an
/// unknown set or one named twice.
[[nodiscard]] inline auto parse_ec2_roles(std::string_view v) -> std::optional<ec2_roles> {
    ec2_roles out{._regional = false, ._cell = false};
    if (v.empty()) {
        return std::nullopt;
    }
    while (true) {
        const auto comma = v.find(',');
        const auto item = v.substr(0, comma);
        bool* slot = nullptr;
        if (item == "regional") {
            slot = &out._regional;
        } else if (item == "cell") {
            slot = &out._cell;
        }
        if (slot == nullptr || *slot) {
            return std::nullopt;
        }
        *slot = true;
        if (comma == std::string_view::npos) {
            return out;
        }
        v = v.substr(comma + 1);
    }
}

/// The text form `parse_ec2_roles` reads.
[[nodiscard]] inline auto ec2_roles_name(const ec2_roles& r) -> std::string {
    if (r.combined()) {
        return "regional,cell";
    }
    return r._regional ? "regional" : (r._cell ? "cell" : "");
}

/// Where a node sits: its cell and the role sets it runs.
struct cell_placement {
    cell_id _cell = k_default_cell;
    ec2_roles _roles{};

    friend auto operator==(const cell_placement&, const cell_placement&) -> bool = default;
};

// ---- group scope -------------------------------------------------------------

/// Whether a data group belongs to the region or to one cell.
enum class group_scope : std::uint8_t {
    regional,
    cell,
};

/// The scope of a data group kind, by the kind's number (ec2_data_groups.hpp:
/// 1 catalog, 2 account, 3 network, 4 server, 5 volume); nullopt for a kind
/// this build does not know, which a node never hosts.
///
/// The catalog (ID counters, ClientTokens, default VPCs, the controller's key
/// table), accounts and the network groups (VPC objects and their streams)
/// are regional (Requirement 2.1); servers and volumes, which carry nearly
/// all the write load, are the cell's (Requirement 1.2).
[[nodiscard]] constexpr auto scope_of_group_kind(std::uint8_t kind) -> std::optional<group_scope> {
    switch (kind) {
        case 1:
        case 2:
        case 3:
            return group_scope::regional;
        case 4:
        case 5:
            return group_scope::cell;
        default:
            return std::nullopt;
    }
}

inline constexpr unsigned k_cell_index_shift = 24;
inline constexpr std::uint64_t k_cell_group_index_mask =
    (std::uint64_t{1} << k_cell_index_shift) - 1;

/// The group index of index `index` of a cell kind in cell `cell`. Cell 0's
/// index is `index` itself, so a deployment without cells keeps its IDs.
[[nodiscard]] constexpr auto cell_group_index(cell_id cell, std::uint64_t index) -> std::uint64_t {
    return (static_cast<std::uint64_t>(cell & k_max_cell) << k_cell_index_shift) |
           (index & k_cell_group_index_mask);
}

/// The cell a cell kind's group index names.
[[nodiscard]] constexpr auto cell_of_group_index(std::uint64_t index) -> cell_id {
    return static_cast<cell_id>((index >> k_cell_index_shift) & k_max_cell);
}

/// The group's index within its cell.
[[nodiscard]] constexpr auto index_within_cell(std::uint64_t index) -> std::uint64_t {
    return index & k_cell_group_index_mask;
}

/// Whether a node at `p` hosts the group of kind `kind` and index `index`: a
/// regional group when it runs the regional set, a cell group when it runs
/// the cell set and the group is its own cell's.
[[nodiscard]] constexpr auto hosts_group(const cell_placement& p, std::uint8_t kind,
                                         std::uint64_t index) -> bool {
    const auto scope = scope_of_group_kind(kind);
    if (!scope) {
        return false;
    }
    if (*scope == group_scope::regional) {
        return p._roles._regional;
    }
    return p._roles._cell && cell_of_group_index(index) == p._cell;
}

/// Whether a cell's control plane may manage a server registered in
/// `server_cell` (Requirement 1.1): its own servers only. A node without a
/// configured cell is the one-cell layout and manages every server, as today.
[[nodiscard]] constexpr auto manages_server(std::optional<cell_id> configured, cell_id server_cell)
    -> bool {
    return !configured || *configured == server_cell;
}

/// The ID kinds whose resources live in a cell (Requirement 1.2):
/// instances and their volumes. Every other kind is regional: VPC objects and
/// network interfaces (the region owns VPCs, design "Decisions"), and
/// snapshots and images, which any cell restores or launches from.
[[nodiscard]] constexpr auto cell_scoped(id_kind k) -> bool {
    return k == id_kind::instance || k == id_kind::volume;
}

// ---- the cell directory ------------------------------------------------------

/// One recorded range: `[_first, _end)` of `_kind`, granted to `_cell`.
struct cell_range {
    id_kind _kind = id_kind::instance;
    std::uint64_t _first = 0;
    std::uint64_t _end = 0;
    cell_id _cell = k_default_cell;

    friend auto operator==(const cell_range&, const cell_range&) -> bool = default;
};

struct register_cell_command {
    cell_id _cell = 0;
    std::string _name{};
};

/// Records a block the catalog granted, for a cell. `_kind` must be cell
/// scoped.
struct record_range_command {
    cell_range _range{};
};

using cell_directory_command = std::variant<register_cell_command, record_range_command>;

enum class cell_directory_status : std::uint8_t {
    ok,
    invalid,       // a command that does not decode, or a range that names nothing
    unknown_cell,  // a range for a cell nobody registered
    overlap,       // a range that meets another cell's, or a different range of the same cell's
    conflict,      // registering a cell again under another name
};

struct cell_directory_result {
    cell_directory_status _status = cell_directory_status::ok;

    friend auto operator==(const cell_directory_result&, const cell_directory_result&)
        -> bool = default;
};

inline constexpr std::uint8_t k_cell_directory_command_version = 1;
inline constexpr std::uint8_t k_cell_directory_snapshot_version = 1;
/// A cell's name: what operators call it (`use1-az1-c3`), at most 64 bytes.
inline constexpr std::size_t k_max_cell_name = 64;

[[nodiscard]] inline auto encode_command(const cell_directory_command& c)
    -> std::vector<std::byte> {
    codec::writer w;
    w.u8(k_cell_directory_command_version).u8(static_cast<std::uint8_t>(c.index()));
    if (const auto* reg = std::get_if<register_cell_command>(&c)) {
        w.u32(reg->_cell).str(reg->_name);
    } else {
        const auto& r = std::get<record_range_command>(c)._range;
        w.u8(static_cast<std::uint8_t>(r._kind)).u64(r._first).u64(r._end).u32(r._cell);
    }
    return w.take();
}

[[nodiscard]] inline auto decode_cell_directory_command(std::span<const std::byte> bytes)
    -> cell_directory_command {
    codec::reader r(bytes);
    if (r.u8() != k_cell_directory_command_version) {
        throw ec2_codec_error("ec2 codec: unknown cell directory command version");
    }
    cell_directory_command out;
    switch (r.u8()) {
        case 0: {
            register_cell_command c;
            c._cell = r.u32();
            c._name = r.str();
            out = std::move(c);
            break;
        }
        case 1: {
            record_range_command c;
            c._range._kind = r.enumeration<id_kind>(static_cast<std::uint8_t>(k_id_kinds - 1));
            c._range._first = r.u64();
            c._range._end = r.u64();
            c._range._cell = r.u32();
            out = c;
            break;
        }
        default:
            throw ec2_codec_error("ec2 codec: unknown cell directory command");
    }
    r.expect_end("cell directory command");
    return out;
}

[[nodiscard]] inline auto encode_result(const cell_directory_result& res)
    -> std::vector<std::byte> {
    codec::writer w;
    w.u8(static_cast<std::uint8_t>(res._status));
    return w.take();
}

[[nodiscard]] inline auto decode_cell_directory_result(std::span<const std::byte> bytes)
    -> cell_directory_result {
    codec::reader r(bytes);
    cell_directory_result out;
    out._status = r.enumeration<cell_directory_status>(
        static_cast<std::uint8_t>(cell_directory_status::conflict));
    r.expect_end("cell directory result");
    return out;
}

/// The regional `id_range -> cell` map and the registered cells, as a
/// replicated state machine (`kythira::state_machine`'s shape, like the
/// catalog's). Lookups answer from the local replica.
class cell_directory_state_machine {
public:
    // ---- kythira::state_machine -------------------------------------------

    auto apply(const std::vector<std::byte>& command, std::uint64_t index)
        -> std::vector<std::byte> {
        _last_applied = index;
        cell_directory_command c;
        try {
            c = decode_cell_directory_command(command);
        } catch (const ec2_codec_error&) {
            return encode_result({._status = cell_directory_status::invalid});
        }
        return encode_result(std::visit([this](const auto& v) { return apply_one(v); }, c));
    }

    [[nodiscard]] auto get_state() const -> std::vector<std::byte> {
        codec::writer w;
        w.u8(k_cell_directory_snapshot_version);
        w.u32(static_cast<std::uint32_t>(_cells.size()));
        for (const auto& [cell, name] : _cells) {
            w.u32(cell).str(name);
        }
        std::uint32_t n = 0;
        for (const auto& kind : _ranges) {
            n += static_cast<std::uint32_t>(kind.size());
        }
        w.u32(n);
        for (std::size_t k = 0; k < _ranges.size(); ++k) {
            for (const auto& [first, entry] : _ranges.at(k)) {
                w.u8(static_cast<std::uint8_t>(k)).u64(first).u64(entry._end).u32(entry._cell);
            }
        }
        return w.take();
    }

    auto restore_from_snapshot(const std::vector<std::byte>& data, std::uint64_t index) -> void {
        codec::reader r(data);
        if (r.u8() != k_cell_directory_snapshot_version) {
            throw ec2_codec_error("ec2 codec: unknown cell directory snapshot version");
        }
        std::map<cell_id, std::string> cells;
        const auto n_cells = r.count(8);
        for (std::uint32_t i = 0; i < n_cells; ++i) {
            const auto cell = r.u32();
            cells.insert_or_assign(cell, r.str());
        }
        std::array<std::map<std::uint64_t, entry>, k_id_kinds> ranges{};
        const auto n_ranges = r.count(21);
        for (std::uint32_t i = 0; i < n_ranges; ++i) {
            const auto kind = r.enumeration<id_kind>(static_cast<std::uint8_t>(k_id_kinds - 1));
            const auto first = r.u64();
            const auto end = r.u64();
            const auto cell = r.u32();
            if (first >= end || !cell_scoped(kind)) {
                throw ec2_codec_error("ec2 codec: bad cell directory range");
            }
            ranges.at(static_cast<std::size_t>(kind)).insert_or_assign(first, entry{end, cell});
        }
        r.expect_end("cell directory snapshot");
        _cells = std::move(cells);
        _ranges = std::move(ranges);
        _last_applied = index;
    }

    [[nodiscard]] auto last_applied_index() const -> std::uint64_t { return _last_applied; }

    // ---- reads ---------------------------------------------------------------

    /// The cell `id` of kind `k` belongs to: the cell of the range holding it,
    /// and cell 0 for an ID in no recorded range and for every regional kind.
    [[nodiscard]] auto cell_of(id_kind k, std::uint64_t id) const -> cell_id {
        if (!cell_scoped(k)) {
            return k_default_cell;
        }
        const auto& m = _ranges.at(static_cast<std::size_t>(k));
        auto it = m.upper_bound(id);
        if (it == m.begin()) {
            return k_default_cell;
        }
        --it;
        return id < it->second._end ? it->second._cell : k_default_cell;
    }

    /// Whether `cell` is registered. Cell 0 always is.
    [[nodiscard]] auto has_cell(cell_id cell) const -> bool {
        return cell == k_default_cell || _cells.contains(cell);
    }

    /// The registered cells, cell 0 first, in number order.
    [[nodiscard]] auto cells() const -> std::vector<cell_id> {
        std::vector<cell_id> out{k_default_cell};
        for (const auto& [cell, _] : _cells) {
            if (cell != k_default_cell) {
                out.push_back(cell);
            }
        }
        return out;
    }

    [[nodiscard]] auto cell_name(cell_id cell) const -> std::string {
        const auto it = _cells.find(cell);
        return it == _cells.end() ? std::string() : it->second;
    }

    /// Every recorded range of `k`, lowest first.
    [[nodiscard]] auto ranges(id_kind k) const -> std::vector<cell_range> {
        std::vector<cell_range> out;
        for (const auto& [first, e] : _ranges.at(static_cast<std::size_t>(k))) {
            out.push_back({._kind = k, ._first = first, ._end = e._end, ._cell = e._cell});
        }
        return out;
    }

private:
    struct entry {
        std::uint64_t _end = 0;
        cell_id _cell = k_default_cell;
    };

    std::map<cell_id, std::string> _cells{};
    std::array<std::map<std::uint64_t, entry>, k_id_kinds> _ranges{};
    std::uint64_t _last_applied = 0;

    auto apply_one(const register_cell_command& c) -> cell_directory_result {
        if (c._cell > k_max_cell || c._name.size() > k_max_cell_name) {
            return {._status = cell_directory_status::invalid};
        }
        const auto [it, inserted] = _cells.try_emplace(c._cell, c._name);
        if (!inserted && it->second != c._name) {
            return {._status = cell_directory_status::conflict};
        }
        return {};
    }

    auto apply_one(const record_range_command& c) -> cell_directory_result {
        const auto& r = c._range;
        if (r._first >= r._end || r._first == 0 || !cell_scoped(r._kind)) {
            return {._status = cell_directory_status::invalid};
        }
        if (!has_cell(r._cell)) {
            return {._status = cell_directory_status::unknown_cell};
        }
        auto& m = _ranges.at(static_cast<std::size_t>(r._kind));
        // The range starting at or below r._first, and the next one up.
        auto next = m.lower_bound(r._first);
        if (next != m.end() && next->first == r._first) {
            if (next->second._end == r._end && next->second._cell == r._cell) {
                return {};  // a retried proposal
            }
            return {._status = cell_directory_status::overlap};
        }
        if (next != m.end() && next->first < r._end) {
            return {._status = cell_directory_status::overlap};
        }
        if (next != m.begin() && std::prev(next)->second._end > r._first) {
            return {._status = cell_directory_status::overlap};
        }
        m.emplace(r._first, entry{r._end, r._cell});
        return {};
    }
};

// ---- a cell's ID supply ------------------------------------------------------

/// How many IDs a cell takes at a time, and when it asks for more.
struct cell_id_supply_config {
    std::uint64_t _block = 4096;
    /// Ask for another block once fewer than this many are left.
    std::uint64_t _low_water = 1024;

    friend auto operator==(const cell_id_supply_config&, const cell_id_supply_config&)
        -> bool = default;
};

/// Grants a block of `count` IDs of `kind` to `cell` and records it in the
/// directory, answering it only once recorded; nullopt when the regional
/// layer cannot (down, or refused).
using cell_block_grant =
    std::function<std::optional<id_block>(cell_id cell, id_kind kind, std::uint64_t count)>;

/// The leader-side cache of a cell's ID blocks (Requirement 2.2). Not thread
/// safe: the cell's leader calls it from its apply path.
class cell_id_supply {
public:
    cell_id_supply(cell_id cell, cell_id_supply_config config, cell_block_grant grant)
        : _cell(cell), _config(config), _grant(std::move(grant)) {}

    /// The next ID of `kind`, refilling when the cache is low. nullopt only
    /// when the cache is empty and no block could be granted.
    [[nodiscard]] auto take(id_kind kind) -> std::optional<std::uint64_t> {
        auto& q = _blocks.at(static_cast<std::size_t>(kind));
        if (remaining(kind) < _config._low_water) {
            refill(kind);
        }
        while (!q.empty()) {
            if (auto id = q.front().take()) {
                return id;
            }
            q.pop_front();
        }
        return std::nullopt;
    }

    /// Tops up `kind` to above its low-water mark ahead of need; false when
    /// the regional layer could not grant.
    auto refill(id_kind kind) -> bool {
        auto& q = _blocks.at(static_cast<std::size_t>(kind));
        while (remaining(kind) < _config._low_water) {
            auto b = _grant ? _grant(_cell, kind, _config._block) : std::nullopt;
            if (!b || b->remaining() == 0) {
                return false;
            }
            q.push_back(*b);
        }
        return true;
    }

    /// IDs of `kind` left in the cache.
    [[nodiscard]] auto remaining(id_kind kind) const -> std::uint64_t {
        std::uint64_t n = 0;
        for (const auto& b : _blocks.at(static_cast<std::size_t>(kind))) {
            n += b.remaining();
        }
        return n;
    }

    [[nodiscard]] auto cell() const -> cell_id { return _cell; }

private:
    cell_id _cell;
    cell_id_supply_config _config;
    cell_block_grant _grant;
    std::array<std::deque<id_block>, k_id_kinds> _blocks{};
};

}  // namespace kythira::ec2
