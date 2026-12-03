// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file redis_keyspace_plan.hpp
/// @brief The keyspace a cluster serves and its migration, as the catalog's
///        `keyspace` section records them (.kiro/specs/
///        redis-general-data-types/ task 33, design Component 16 "Task 33
///        design").
///
/// | name         | value                                                    |
/// |--------------|----------------------------------------------------------|
/// | `active`     | `ordered` or `slot`: the keyspace keys live in           |
/// | `target`     | the keyspace keys are moving to, during a migration      |
/// | `state`      | `founding`, `switching`, `copying` or `paused`           |
/// | `groups`     | the target's groups, one per line (below)                |
/// | `retired`    | group ids a cut-over emptied, which each node destroys   |
/// | `generation` | migrations started so far; picks fresh group ids         |
///
/// With no `active` entry each node serves the keyspace it was started
/// with. A `groups` line is `id start end voter[,voter...]`: the bounds in
/// hex, `-` for none, the voters as node id text.
///
/// The states, in order: `founding` (each node creates its replicas of the
/// target's groups and still serves the source), `switching` (commands run
/// on the target and move each key they name first), `copying` (the same,
/// and each node's copier moves the keys of the source groups it leads),
/// and `paused` (`KYTHIRA.KEYSPACE ABORT`: the copier stops; both
/// keyspaces stay in use until a later migration finishes).

#include <kythira/redis/redis_key_order.hpp>

#include <charconv>
#include <cstdint>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

namespace kythira::redis_keyspace_plan {

enum class phase : std::uint8_t {
    founding,
    switching,
    copying,
    paused
};

[[nodiscard]] constexpr auto phase_name(phase p) noexcept -> std::string_view {
    switch (p) {
        case phase::founding:
            return "founding";
        case phase::switching:
            return "switching";
        case phase::copying:
            return "copying";
        case phase::paused:
            return "paused";
    }
    return "founding";
}

[[nodiscard]] inline auto parse_phase(std::string_view s) -> std::optional<phase> {
    for (const auto p : {phase::founding, phase::switching, phase::copying, phase::paused}) {
        if (s == phase_name(p)) {
            return p;
        }
    }
    return std::nullopt;
}

/// One group of the target keyspace.
struct group {
    std::uint64_t _id = 0;
    std::optional<std::string> _start;
    std::optional<std::string> _end;
    std::vector<std::string> _voters;
    auto operator==(const group&) const -> bool = default;
};

struct plan {
    redis_keyspace _active = redis_keyspace::ordered;
    std::optional<redis_keyspace> _target;
    phase _phase = phase::founding;
    std::vector<group> _groups;
    std::vector<std::uint64_t> _retired;
    std::uint64_t _generation = 0;
    auto operator==(const plan&) const -> bool = default;

    /// The keyspace commands run on.
    [[nodiscard]] auto serving() const -> redis_keyspace {
        return _target && _phase != phase::founding ? *_target : _active;
    }
    /// The keyspace keys still move out of, while commands run elsewhere.
    [[nodiscard]] auto source() const -> std::optional<redis_keyspace> {
        return _target && _phase != phase::founding ? std::optional(_active) : std::nullopt;
    }
};

namespace detail {

inline auto hex(std::string_view s) -> std::string {
    static constexpr char k_digits[] = "0123456789abcdef";
    std::string out;
    out.reserve(s.size() * 2);
    for (const char c : s) {
        const auto b = static_cast<unsigned char>(c);
        out += k_digits[b >> 4U];
        out += k_digits[b & 0xFU];
    }
    return out;
}

inline auto unhex(std::string_view s) -> std::optional<std::string> {
    if (s.size() % 2 != 0) {
        return std::nullopt;
    }
    std::string out;
    out.reserve(s.size() / 2);
    for (std::size_t i = 0; i < s.size(); i += 2) {
        unsigned v = 0;
        const auto [p, ec] = std::from_chars(s.data() + i, s.data() + i + 2, v, 16);
        if (ec != std::errc{} || p != s.data() + i + 2) {
            return std::nullopt;
        }
        out += static_cast<char>(v);
    }
    return out;
}

inline auto bound(const std::optional<std::string>& b) -> std::string {
    return b ? (b->empty() ? std::string("~") : hex(*b)) : std::string("-");
}

inline auto parse_bound(std::string_view s, std::optional<std::string>& out) -> bool {
    if (s == "-") {
        out.reset();
        return true;
    }
    if (s == "~") {
        out = std::string();
        return true;
    }
    auto v = unhex(s);
    if (!v || v->empty()) {
        return false;
    }
    out = std::move(*v);
    return true;
}

inline auto parse_u64(std::string_view s) -> std::optional<std::uint64_t> {
    std::uint64_t v = 0;
    const auto [p, ec] = std::from_chars(s.data(), s.data() + s.size(), v);
    if (s.empty() || ec != std::errc{} || p != s.data() + s.size()) {
        return std::nullopt;
    }
    return v;
}

inline auto split(std::string_view s, char sep) -> std::vector<std::string_view> {
    std::vector<std::string_view> out;
    std::size_t at = 0;
    while (at <= s.size()) {
        const auto next = s.find(sep, at);
        const auto end = next == std::string_view::npos ? s.size() : next;
        if (end > at) {
            out.push_back(s.substr(at, end - at));
        }
        if (next == std::string_view::npos) {
            break;
        }
        at = next + 1;
    }
    return out;
}

}  // namespace detail

[[nodiscard]] inline auto encode_groups(const std::vector<group>& groups) -> std::string {
    std::string out;
    for (const auto& g : groups) {
        out += std::to_string(g._id) + " " + detail::bound(g._start) + " " + detail::bound(g._end) +
               " ";
        for (std::size_t i = 0; i < g._voters.size(); ++i) {
            out += (i == 0 ? "" : ",") + g._voters[i];
        }
        out += "\n";
    }
    return out;
}

[[nodiscard]] inline auto decode_groups(std::string_view text)
    -> std::optional<std::vector<group>> {
    std::vector<group> out;
    for (const auto line : detail::split(text, '\n')) {
        const auto f = detail::split(line, ' ');
        if (f.size() != 4) {
            return std::nullopt;
        }
        group g;
        auto id = detail::parse_u64(f[0]);
        if (!id || !detail::parse_bound(f[1], g._start) || !detail::parse_bound(f[2], g._end)) {
            return std::nullopt;
        }
        g._id = *id;
        for (const auto v : detail::split(f[3], ',')) {
            g._voters.emplace_back(v);
        }
        if (g._voters.empty()) {
            return std::nullopt;
        }
        out.push_back(std::move(g));
    }
    return out;
}

[[nodiscard]] inline auto encode_ids(const std::vector<std::uint64_t>& ids) -> std::string {
    std::string out;
    for (const auto id : ids) {
        out += (out.empty() ? "" : ",") + std::to_string(id);
    }
    return out;
}

[[nodiscard]] inline auto decode_ids(std::string_view text)
    -> std::optional<std::vector<std::uint64_t>> {
    std::vector<std::uint64_t> out;
    for (const auto f : detail::split(text, ',')) {
        auto v = detail::parse_u64(f);
        if (!v) {
            return std::nullopt;
        }
        out.push_back(*v);
    }
    return out;
}

/// The plan a catalog state records; `own` is the keyspace a node serves
/// when the catalog names none. `get(name)` reads the `keyspace` section.
/// A malformed entry reads as absent, so a node keeps serving what it did.
template<typename Get> [[nodiscard]] auto read_plan(const Get& get, redis_keyspace own) -> plan {
    plan p;
    p._active = own;
    if (const auto a = get("active")) {
        p._active = parse_redis_keyspace(*a).value_or(own);
    }
    if (const auto g = get("generation")) {
        p._generation = detail::parse_u64(*g).value_or(0);
    }
    if (const auto r = get("retired")) {
        p._retired = decode_ids(*r).value_or(std::vector<std::uint64_t>{});
    }
    const auto t = get("target");
    const auto s = get("state");
    const auto gs = get("groups");
    if (t && s && gs) {
        const auto target = parse_redis_keyspace(*t);
        const auto ph = parse_phase(*s);
        auto groups = decode_groups(*gs);
        if (target && *target != p._active && ph && groups) {
            p._target = target;
            p._phase = *ph;
            p._groups = std::move(*groups);
        }
    }
    return p;
}

/// The slot keyspace's bounds for `n` groups splitting the 16384 slots
/// evenly; the first group starts unbounded and the last ends so.
[[nodiscard]] inline auto slot_cuts(std::size_t n) -> std::vector<std::string> {
    std::vector<std::string> out;
    for (std::size_t k = 1; k < n; ++k) {
        out.push_back(
            redis_slot_boundary(static_cast<std::uint16_t>(k * redis_cluster::k_slots / n)));
    }
    return out;
}

/// The group id a migration of generation `generation` gives its `index`th
/// group, as a key space's own number (the host maps it into the node's
/// group space): above every id the founding tiling and earlier
/// migrations used.
[[nodiscard]] constexpr auto local_group_id(redis_keyspace ks, std::uint64_t generation,
                                            std::uint64_t index) noexcept -> std::uint64_t {
    const std::uint64_t base = ks == redis_keyspace::ordered ? 0 : (std::uint64_t{1} << 40U);
    return base + (generation << 20U) + index + 1;
}

}  // namespace kythira::redis_keyspace_plan
