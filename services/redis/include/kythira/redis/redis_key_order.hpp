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

#include <kythira/redis/redis_cluster.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

namespace kythira {

/// The key space a group belongs to.
enum class redis_keyspace : std::uint8_t {
    ordered = 0,
    slot = 1,
};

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
