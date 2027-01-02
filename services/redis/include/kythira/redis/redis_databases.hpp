// Copyright (c) 2027 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file redis_databases.hpp
/// @brief Redis's numbered databases as key spaces of the Redis module
///        (.kiro/specs/redis-general-data-types/ task 44, Requirement 43,
///        design Component 18).
///
/// Database 0 is the key space every node has always served. Each other
/// database is a **key space** of its own: a multi-Raft host beside the
/// first one, on its own span of the module's group ids, with its own
/// groups, founded the first time a client selects a database mapped to
/// it. The catalog group's `keyspace` section holds the mapping and each
/// key space's groups:
///
/// | name        | value                                                    |
/// |-------------|----------------------------------------------------------|
/// | `db.<n>`    | the key space database `n` is in (absent: key space `n`) |
/// | `space.<k>` | key space `k`'s groups, in `redis_keyspace_plan` lines   |
///
/// A key space is a number from 0 to `k_max_databases - 1`; 0 is the
/// first host's. `SWAPDB` (task 44's third part) swaps two `db.` entries,
/// so a database's keys never move when it is renamed.
///
/// **Group ids.** The ordered key space's ids stop below local `2^39`;
/// key space `k` (1 to 15) takes local `[2^39 + k * 2^34, 2^39 + (k + 1) *
/// 2^34)`, below the slot keyspace's `2^40`. Each node's database hosts
/// take one mux view per key space, so no group id is claimed twice.

#include <kythira/redis/redis_keyspace_plan.hpp>

#include <array>
#include <charconv>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

namespace kythira::redis_databases {

/// Databases a cluster has: Redis's default `databases 16`, and the most
/// the group id layout leaves room for.
inline constexpr std::uint32_t k_max_databases = 16;

/// The first local group id of the database key spaces.
inline constexpr std::uint64_t k_first_local_id = std::uint64_t{1} << 39U;
/// Local group ids each key space has.
inline constexpr std::uint64_t k_span = std::uint64_t{1} << 34U;
/// The last local group id the ordered key space (database 0's host) may
/// use, so its view leaves the database key spaces' ids alone.
inline constexpr std::uint64_t k_ordered_last_local_id = k_first_local_id - 1;

/// Key space `space`'s local group ids, `[first, last]`.
[[nodiscard]] constexpr auto first_local_id(std::uint32_t space) noexcept -> std::uint64_t {
    return k_first_local_id + (std::uint64_t{space} * k_span);
}
[[nodiscard]] constexpr auto last_local_id(std::uint32_t space) noexcept -> std::uint64_t {
    return first_local_id(space) + k_span - 1;
}
/// The local id of the `index`th group of key space `space`'s `generation`
/// (a key space re-founded after it was emptied takes fresh ids).
[[nodiscard]] constexpr auto local_group_id(std::uint32_t space, std::uint64_t generation,
                                            std::uint64_t index) noexcept -> std::uint64_t {
    return first_local_id(space) + (generation << 20U) + index + 1;
}

/// The catalog entry names.
[[nodiscard]] inline auto db_entry(std::uint32_t db) -> std::string {
    return "db." + std::to_string(db);
}
[[nodiscard]] inline auto space_entry(std::uint32_t space) -> std::string {
    return "space." + std::to_string(space);
}

/// `SELECT`'s index, as Redis reads it: an integer, else "not an integer",
/// and then in `[0, databases)`, else "out of range".
enum class index_error : std::uint8_t {
    not_an_integer,
    out_of_range
};
struct parsed_index {
    std::uint32_t _db = 0;
    std::optional<index_error> _error;
};
[[nodiscard]] inline auto parse_index(std::string_view text, std::uint32_t databases)
    -> parsed_index {
    std::int64_t v = 0;
    const auto* end = text.data() + text.size();
    const auto [p, ec] = std::from_chars(text.data(), end, v);
    if (text.empty() || ec != std::errc{} || p != end) {
        return {._error = index_error::not_an_integer};
    }
    if (v < 0 || v >= static_cast<std::int64_t>(databases)) {
        return {._error = index_error::out_of_range};
    }
    return {._db = static_cast<std::uint32_t>(v)};
}

/// The mapping and the key spaces' groups, as the catalog holds them.
struct layout {
    /// `_space[db]`: the key space database `db` is in.
    std::array<std::uint32_t, k_max_databases> _space{};
    /// `_groups[space]`: its groups, once founded.
    std::array<std::optional<std::vector<redis_keyspace_plan::group>>, k_max_databases> _groups{};

    layout() {
        for (std::uint32_t i = 0; i < k_max_databases; ++i) {
            _space.at(i) = i;
        }
    }
};

/// Reads the layout through `get(name) -> std::optional<std::string>`; an
/// entry that does not parse is left at its default.
template<typename Get> [[nodiscard]] auto read_layout(Get&& get) -> layout {
    layout out;
    for (std::uint32_t i = 0; i < k_max_databases; ++i) {
        if (const auto v = get(db_entry(i))) {
            if (const auto n = redis_keyspace_plan::detail::parse_u64(*v);
                n && *n < k_max_databases) {
                out._space.at(i) = static_cast<std::uint32_t>(*n);
            }
        }
        if (i == 0) {
            continue;  // key space 0 is the first host's, founded at start
        }
        if (const auto v = get(space_entry(i))) {
            out._groups.at(i) = redis_keyspace_plan::decode_groups(*v);
        }
    }
    return out;
}

}  // namespace kythira::redis_databases
