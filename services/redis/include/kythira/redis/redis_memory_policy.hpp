// Copyright (c) 2027 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file redis_memory_policy.hpp
/// @brief `maxmemory-policy` and the access statistics its victims are
///        chosen by (.kiro/specs/redis-general-data-types/ task 47,
///        Requirement 46, D20).
///
/// A node's `maxmemory` is split among the groups it leads in proportion
/// to their size (`group_budget`), so the node is over its budget exactly
/// when each group is over its share. A leader over its share picks
/// victims by the policy from its own statistics and proposes them as an
/// `evict` entry: selection may be approximate, application is
/// deterministic. The LFU counter is Redis's (evict.c): a logarithmic
/// 8-bit counter that starts at 5 and decays by one every
/// `lfu-decay-time` minutes, on the leader's clock.

#include <algorithm>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace kythira::redis_memory {

/// Redis 7.4's `maxmemory-policy` values.
enum class policy : std::uint8_t {
    noeviction,
    allkeys_lru,
    allkeys_lfu,
    allkeys_random,
    volatile_lru,
    volatile_lfu,
    volatile_random,
    volatile_ttl,
};

[[nodiscard]] inline auto parse(std::string_view text) -> std::optional<policy> {
    if (text == "noeviction") {
        return policy::noeviction;
    }
    if (text == "allkeys-lru") {
        return policy::allkeys_lru;
    }
    if (text == "allkeys-lfu") {
        return policy::allkeys_lfu;
    }
    if (text == "allkeys-random") {
        return policy::allkeys_random;
    }
    if (text == "volatile-lru") {
        return policy::volatile_lru;
    }
    if (text == "volatile-lfu") {
        return policy::volatile_lfu;
    }
    if (text == "volatile-random") {
        return policy::volatile_random;
    }
    if (text == "volatile-ttl") {
        return policy::volatile_ttl;
    }
    return std::nullopt;
}

[[nodiscard]] inline auto name(policy p) -> std::string_view {
    switch (p) {
        case policy::noeviction:
            return "noeviction";
        case policy::allkeys_lru:
            return "allkeys-lru";
        case policy::allkeys_lfu:
            return "allkeys-lfu";
        case policy::allkeys_random:
            return "allkeys-random";
        case policy::volatile_lru:
            return "volatile-lru";
        case policy::volatile_lfu:
            return "volatile-lfu";
        case policy::volatile_random:
            return "volatile-random";
        case policy::volatile_ttl:
            return "volatile-ttl";
    }
    return "noeviction";
}

/// Only keys with a time to live are candidates.
[[nodiscard]] constexpr auto volatile_only(policy p) noexcept -> bool {
    return p == policy::volatile_lru || p == policy::volatile_lfu || p == policy::volatile_random ||
           p == policy::volatile_ttl;
}
[[nodiscard]] constexpr auto uses_lfu(policy p) noexcept -> bool {
    return p == policy::allkeys_lfu || p == policy::volatile_lfu;
}
[[nodiscard]] constexpr auto uses_lru(policy p) noexcept -> bool {
    return p == policy::allkeys_lru || p == policy::volatile_lru;
}

// ---- LFU, as evict.c keeps it --------------------------------------------------

/// A new key's counter (`LFU_INIT_VAL`).
inline constexpr std::uint8_t k_lfu_init = 5;

/// `LFUGetTimeInMinutes`: unix minutes, low 16 bits.
[[nodiscard]] constexpr auto minutes(std::int64_t unix_ms) noexcept -> std::uint16_t {
    return static_cast<std::uint16_t>((unix_ms / 60000) & 65535);
}

/// `LFUTimeElapsed`, minutes since `last` (wrapping at 16 bits).
[[nodiscard]] constexpr auto elapsed(std::uint16_t now, std::uint16_t last) noexcept
    -> std::uint32_t {
    return now >= last ? std::uint32_t{now} - last : 65535U - last + now;
}

/// One key's statistics.
struct lfu {
    std::uint8_t _counter = k_lfu_init;
    std::uint16_t _minutes = 0;
};

/// `LFUDecrAndReturn`: the counter once the periods since its last access
/// are taken off.
[[nodiscard]] constexpr auto decayed(const lfu& l, std::uint16_t now, std::int64_t decay_time)
    -> std::uint8_t {
    const auto periods =
        decay_time > 0 ? elapsed(now, l._minutes) / static_cast<std::uint64_t>(decay_time) : 0;
    return periods >= l._counter ? 0 : static_cast<std::uint8_t>(l._counter - periods);
}

/// `LFULogIncr` with Redis's random draw `r` in [0, 1].
[[nodiscard]] constexpr auto incremented(std::uint8_t counter, std::int64_t log_factor, double r)
    -> std::uint8_t {
    if (counter == 255) {
        return 255;
    }
    const double base = std::max(0.0, static_cast<double>(counter) - k_lfu_init);
    const double p = 1.0 / (base * static_cast<double>(log_factor) + 1.0);
    return r < p ? static_cast<std::uint8_t>(counter + 1) : counter;
}

/// `updateLFU`: an access decays the counter, then maybe increments it.
[[nodiscard]] constexpr auto accessed(const lfu& l, std::uint16_t now, std::int64_t decay_time,
                                      std::int64_t log_factor, double r) -> lfu {
    return lfu{incremented(decayed(l, now, decay_time), log_factor, r), now};
}

// ---- budgets -------------------------------------------------------------------

/// A group's share of its node's `maxmemory`: in proportion to its size
/// among the groups the node leads (`total`), at least one byte. Zero when
/// there is no budget.
[[nodiscard]] inline auto group_budget(std::uint64_t maxmemory, std::uint64_t bytes,
                                       std::uint64_t total) -> std::uint64_t {
    if (maxmemory == 0) {
        return 0;
    }
    if (total == 0 || bytes >= total) {
        return maxmemory;
    }
    const auto share = static_cast<long double>(maxmemory) * static_cast<long double>(bytes) /
                       static_cast<long double>(total);
    return std::max<std::uint64_t>(1, static_cast<std::uint64_t>(share));
}

/// Whether a group's recorded `noeviction` budget (`current`, 0: none)
/// should be replaced by `next` for a group holding `bytes`. Shares move
/// with every write anywhere on the node, so a proposal is made only when
/// the budget appears or goes, when the new one refuses where the old one
/// did not (or the other way round), or when it moved by more than a
/// sixteenth.
[[nodiscard]] inline auto budget_moved(std::uint64_t current, std::uint64_t next,
                                       std::uint64_t bytes) -> bool {
    if (current == next) {
        return false;
    }
    if (current == 0 || next == 0) {
        return true;
    }
    if ((bytes > current) != (bytes > next)) {
        return true;
    }
    const auto diff = current > next ? current - next : next - current;
    return diff > current / 16;
}

/// The `OBJECT IDLETIME` refusal under an LFU policy.
inline constexpr std::string_view k_idletime_error =
    "ERR An LFU maxmemory policy is selected, idle time not tracked. Please note that when "
    "switching between policies at runtime LRU and LFU data will take some time to adjust.";

}  // namespace kythira::redis_memory
