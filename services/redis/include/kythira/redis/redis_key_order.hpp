// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file redis_key_order.hpp
/// @brief The order a Redis state machine keeps its keys in, and the
///        routing key a key space routes by
///        (.kiro/specs/redis-general-data-types/ task 32, Requirement
///        34.1-34.2, design Component 16).
///
/// The ordered key space (every cluster before task 32) routes a key by
/// itself: a group owns a range of keys and its state machine keeps them in
/// byte order. The slot key space routes a key by `u16 BE slot || key`, the
/// slot being Redis Cluster's `CRC16(hashtag) mod 16384`, so a contiguous
/// slot range is a contiguous routing range and `{tag}` keys share a group.
///
/// A state machine in the slot key space still stores each key as the
/// client wrote it, so every reply, notification and log record names keys
/// exactly as in the ordered key space; only the order of its map changes,
/// to routing order, so that a split at a routing key cuts the map where
/// the shard range is cut. `redis_key_order` is that map's comparator,
/// chosen when the state machine is built (`state_machine_factory`). A
/// `redis_routing_bound` is a position in routing order (a split point, a
/// SCAN cursor) compared against stored keys without building their
/// routing keys.
///
/// The slot of a key is Redis's: `CRC16(hashtag(key)) mod 16384`, CRC16 the
/// XMODEM variant (polynomial 0x1021, initial 0), and the hashtag the bytes
/// between the first `{` and the next `}` when that is not empty.

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace kythira::redis_cluster {

/// Slots in a Redis cluster.
inline constexpr std::uint16_t k_slots = 16384;

/// CRC16/XMODEM, the checksum Redis Cluster hashes keys with.
[[nodiscard]] constexpr auto crc16(std::string_view bytes) noexcept -> std::uint16_t {
    std::uint16_t crc = 0;
    for (const char c : bytes) {
        crc = static_cast<std::uint16_t>(
            crc ^ (static_cast<std::uint16_t>(static_cast<unsigned char>(c)) << 8U));
        for (int bit = 0; bit < 8; ++bit) {
            crc = (crc & 0x8000U) != 0 ? static_cast<std::uint16_t>((crc << 1U) ^ 0x1021U)
                                       : static_cast<std::uint16_t>(crc << 1U);
        }
    }
    return crc;
}

/// The part of `key` that is hashed: the bytes between the first `{` and
/// the first `}` after it when there is at least one, else the whole key.
[[nodiscard]] constexpr auto hashtag(std::string_view key) noexcept -> std::string_view {
    const auto open = key.find('{');
    if (open == std::string_view::npos) {
        return key;
    }
    const auto close = key.find('}', open + 1);
    if (close == std::string_view::npos || close == open + 1) {
        return key;
    }
    return key.substr(open + 1, close - open - 1);
}

/// `CLUSTER KEYSLOT`.
[[nodiscard]] constexpr auto key_slot(std::string_view key) noexcept -> std::uint16_t {
    return static_cast<std::uint16_t>(crc16(hashtag(key)) % k_slots);
}

static_assert(crc16("123456789") == 0x31C3);  // the XMODEM check value

}  // namespace kythira::redis_cluster

namespace kythira {

/// The key space a group belongs to.
enum class redis_keyspace : std::uint8_t {
    ordered = 0,
    slot = 1,
};

/// A database's key space (task 44) as a transaction frame names it:
/// `k_redis_space_tag + k` is key space `k` of the ordered keyspace's
/// databases, 0 to 15, whichever scope the naming gateway runs in. A
/// key space is not a keyspace of its own for routing: each is ordered.
inline constexpr std::uint8_t k_redis_space_tag = 0x10;
inline constexpr std::uint32_t k_redis_space_tags = 16;

[[nodiscard]] constexpr auto redis_space_keyspace(std::uint32_t space) noexcept -> redis_keyspace {
    return static_cast<redis_keyspace>(k_redis_space_tag + space);
}

/// The database key space `ks` tags, if it is such a tag.
[[nodiscard]] constexpr auto redis_keyspace_space(redis_keyspace ks) noexcept
    -> std::optional<std::uint32_t> {
    const auto v = static_cast<std::uint8_t>(ks);
    if (v >= k_redis_space_tag && v < k_redis_space_tag + k_redis_space_tags) {
        return v - k_redis_space_tag;
    }
    return std::nullopt;
}

/// The keyspace's name in settings and messages: `ordered` or `slot`, or
/// `space<k>` for a database key space's tag.
[[nodiscard]] constexpr auto redis_keyspace_name(redis_keyspace ks) noexcept -> std::string_view {
    constexpr std::array<std::string_view, k_redis_space_tags> spaces{
        "space0", "space1", "space2",  "space3",  "space4",  "space5",  "space6",  "space7",
        "space8", "space9", "space10", "space11", "space12", "space13", "space14", "space15"};
    if (const auto k = redis_keyspace_space(ks)) {
        return spaces.at(*k);
    }
    return ks == redis_keyspace::slot ? "slot" : "ordered";
}

/// The keyspace `name` names, if any.
[[nodiscard]] constexpr auto parse_redis_keyspace(std::string_view name) noexcept
    -> std::optional<redis_keyspace> {
    if (name == "ordered") {
        return redis_keyspace::ordered;
    }
    if (name == "slot") {
        return redis_keyspace::slot;
    }
    for (std::uint32_t k = 0; k < k_redis_space_tags; ++k) {
        if (name == redis_keyspace_name(redis_space_keyspace(k))) {
            return redis_space_keyspace(k);
        }
    }
    return std::nullopt;
}

/// The routing key of `key` in `ks`: the key itself, or its slot as two
/// bytes big-endian followed by the key.
[[nodiscard]] inline auto redis_routing_key(redis_keyspace ks, std::string_view key)
    -> std::string {
    if (ks == redis_keyspace::ordered) {
        return std::string(key);
    }
    const auto slot = redis_cluster::key_slot(key);
    std::string out;
    out.reserve(key.size() + 2);
    out += static_cast<char>(slot >> 8U);
    out += static_cast<char>(slot & 0xFFU);
    out += key;
    return out;
}

/// The first routing key of `slot`: where a slot-aligned split cuts.
[[nodiscard]] inline auto redis_slot_boundary(std::uint16_t slot) -> std::string {
    std::string out;
    out += static_cast<char>(slot >> 8U);
    out += static_cast<char>(slot & 0xFFU);
    return out;
}

/// Whether `routing_key` is a slot boundary, the only place a slot key
/// space group may be cut (Requirement 34.2).
[[nodiscard]] inline auto redis_is_slot_boundary(std::string_view routing_key) -> bool {
    if (routing_key.size() != 2) {
        return false;
    }
    const auto slot = static_cast<unsigned>(static_cast<unsigned char>(routing_key[0])) << 8U |
                      static_cast<unsigned char>(routing_key[1]);
    return slot < redis_cluster::k_slots;
}

/// The slot of a slot-boundary routing key (or of the empty position,
/// slot 0): the slot a group whose range starts at `position` begins with.
[[nodiscard]] inline auto redis_slot_of_position(std::string_view position) -> std::uint16_t {
    if (position.empty()) {
        return 0;
    }
    const auto hi = static_cast<unsigned>(static_cast<unsigned char>(position[0])) << 8U;
    const auto lo = position.size() > 1 ? static_cast<unsigned char>(position[1]) : 0U;
    return static_cast<std::uint16_t>(std::min<unsigned>(hi | lo, redis_cluster::k_slots - 1));
}

/// A short key that hashes to `slot`: what names a slot key space group
/// in a record that must carry "a key inside the group" (a format gate, a
/// range delete), since a routing position is not itself a key there. The
/// table is the decimal numbers' first hit on each slot, built once.
[[nodiscard]] inline auto redis_slot_locator(std::uint16_t slot) -> const std::string& {
    static const auto table = [] {
        std::vector<std::string> t(redis_cluster::k_slots);
        std::size_t filled = 0;
        for (std::uint64_t i = 0; filled < t.size(); ++i) {
            auto k = std::to_string(i);
            auto& cell = t[redis_cluster::key_slot(k)];
            if (cell.empty()) {
                cell = std::move(k);
                ++filled;
            }
        }
        return t;
    }();
    return table[slot % redis_cluster::k_slots];
}

/// A key whose routing key lies in the range starting at `position`: the
/// position itself in the ordered key space, the slot's locator otherwise.
[[nodiscard]] inline auto redis_key_at(redis_keyspace ks, std::string_view position)
    -> std::string {
    if (ks == redis_keyspace::ordered) {
        return std::string(position);
    }
    return redis_slot_locator(redis_slot_of_position(position));
}

/// A position in routing order: a split point or a SCAN cursor.
struct redis_routing_bound {
    std::string_view _key;
};

/// The comparator of a Redis state machine's key map: byte order in the
/// ordered key space, routing order (slot, then bytes) in the slot key
/// space. Transparent, so `find` takes a `string_view`, and comparable with
/// a `redis_routing_bound`.
struct redis_key_order {
    using is_transparent = void;

    redis_keyspace _keyspace = redis_keyspace::ordered;

    [[nodiscard]] auto operator()(std::string_view a, std::string_view b) const -> bool {
        if (_keyspace == redis_keyspace::slot) {
            const auto sa = redis_cluster::key_slot(a);
            const auto sb = redis_cluster::key_slot(b);
            if (sa != sb) {
                return sa < sb;
            }
        }
        return a < b;
    }
    [[nodiscard]] auto operator()(std::string_view a, redis_routing_bound b) const -> bool {
        return compare(a, b._key) < 0;
    }
    [[nodiscard]] auto operator()(redis_routing_bound a, std::string_view b) const -> bool {
        return compare(b, a._key) > 0;
    }
    /// Whether stored `key` is before routing position `bound`.
    [[nodiscard]] auto before(std::string_view key, std::string_view bound) const -> bool {
        return compare(key, bound) < 0;
    }

private:
    /// `key`'s routing key against `routing`, as `<=>` would say, without
    /// building the routing key.
    [[nodiscard]] auto compare(std::string_view key, std::string_view routing) const -> int {
        if (_keyspace == redis_keyspace::ordered) {
            return key.compare(routing);
        }
        const auto slot = redis_cluster::key_slot(key);
        const std::array<char, 2> head{static_cast<char>(slot >> 8U),
                                       static_cast<char>(slot & 0xFFU)};
        const std::string_view prefix(head.data(), head.size());
        const auto n = std::min<std::size_t>(2, routing.size());
        if (const int c = prefix.substr(0, n).compare(routing.substr(0, n)); c != 0) {
            return c;
        }
        if (routing.size() < 2) {
            return 1;  // the routing key is a proper prefix of key's
        }
        return key.compare(routing.substr(2));
    }
};

}  // namespace kythira
