// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file redis_catalog.hpp
/// @brief The Redis catalog group's state, records and state machine
///        (.kiro/specs/redis-general-data-types/ task 23, design
///        Component 15, Requirements 26.4, 29.2, 32.1, 33.1).
///
/// The catalog is the cluster-wide state of the Redis module that is not
/// keyed by a Redis key: cluster settings, and in later tasks replicated ACL
/// users (task 31), function libraries (task 28), the keyspace-notification
/// flags (task 30) and the keyspace mode and its migration (tasks 32-33).
/// It is one small Raft group on the data nodes, created by the format gate
/// that enables it (level 4, `k_redis_catalog_level`), and every front end
/// and gateway caches it by its **version**, a counter every change bumps.
///
/// State: a version and a sorted map of `(section, name) -> value` entries.
/// Sections partition the names so that the later tasks' kinds never
/// collide; a section's values are opaque bytes to this layer.
///
/// One record kind, a **batch**, applied all or nothing:
///
///     u8      record version (1)
///     varint  expected catalog version (0: any)
///     varint  op count
///     op...   u8 kind (1 put, 2 delete, 3 clear section),
///             u8 section, then for put/delete the name as length-prefixed
///             bytes, and for put the value as length-prefixed bytes
///
/// The apply answer is `u8 status, varint version`: the status says whether
/// the batch changed anything, was refused because the catalog had moved
/// past the expected version (a compare-and-set lost a race), or was
/// malformed; the version is the catalog's after the apply. An unchanged
/// batch (every put already held, every delete already absent) does not
/// bump the version, so watchers wake only for real changes.
///
/// A record whose version byte is above this build's throws
/// `redis_format_too_new`, like the data groups' records (Requirement
/// 14.4): a replica that skipped it would diverge. The snapshot carries the
/// same version byte.

#include <kythira/redis/redis_data_wire.hpp>
#include <kythira/redis/redis_format_level.hpp>

#include <raft/types.hpp>

#include <chrono>
#include <condition_variable>
#include <filesystem>
#include <cstddef>
#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

namespace kythira::redis_catalog {

/// The format level that creates the catalog group: a binary below it
/// never holds a replica, since `KYTHIRA.FORMAT UPGRADE 4` refuses while
/// any node reports less.
inline constexpr std::uint16_t k_redis_catalog_level = 4;

/// The cluster setting `KYTHIRA.FORMAT UPGRADE` records the cluster's level
/// in, once the catalog exists.
inline constexpr std::string_view k_catalog_format_level_setting = "format-level";

/// The version byte of every catalog record and snapshot this build writes.
inline constexpr std::uint8_t k_record_version = 1;

/// What part of the catalog an entry belongs to. New sections take new
/// numbers; a number is never reused. A record naming a section this build
/// does not know is malformed (its record version would have been bumped
/// had a newer build meant it).
enum class section : std::uint8_t {
    /// Cluster settings (`KYTHIRA.CATALOG SET`): a name and its text.
    setting = 1,
    /// Replicated ACL users (task 31).
    user = 2,
    /// Function libraries (task 28).
    library = 3,
    /// Keyspace mode and migration state (tasks 32-33).
    keyspace = 4,
    /// Migration jobs to and from real Redis
    /// (`.kiro/specs/redis-migration-tooling/` task 2).
    migration = 5,
};

[[nodiscard]] constexpr auto known_section(std::uint8_t s) noexcept -> bool {
    return s >= static_cast<std::uint8_t>(section::setting) &&
           s <= static_cast<std::uint8_t>(section::migration);
}

[[nodiscard]] constexpr auto section_name(section s) noexcept -> std::string_view {
    switch (s) {
        case section::setting:
            return "setting";
        case section::user:
            return "user";
        case section::library:
            return "library";
        case section::keyspace:
            return "keyspace";
        case section::migration:
            return "migration";
    }
    return "unknown";
}

struct put_op {
    section _section = section::setting;
    std::string _name;
    std::string _value;
    auto operator==(const put_op&) const -> bool = default;
};

struct delete_op {
    section _section = section::setting;
    std::string _name;
    auto operator==(const delete_op&) const -> bool = default;
};

struct clear_op {
    section _section = section::setting;
    auto operator==(const clear_op&) const -> bool = default;
};

using op = std::variant<put_op, delete_op, clear_op>;

/// One catalog record.
struct batch {
    /// Apply only if the catalog's version is this one; 0 applies always.
    std::uint64_t _expect = 0;
    std::vector<op> _ops;
    auto operator==(const batch&) const -> bool = default;
};

enum class apply_status : std::uint8_t {
    unchanged = 0,
    changed = 1,
    /// The catalog's version was not `_expect`.
    conflict = 2,
    /// Not a batch this build reads (only a bug can propose one).
    malformed = 3,
};

/// An apply answer.
struct apply_result {
    apply_status _status = apply_status::unchanged;
    std::uint64_t _version = 0;
    auto operator==(const apply_result&) const -> bool = default;
};

/// The catalog's whole state.
struct state {
    std::uint64_t _version = 0;
    std::map<std::pair<std::uint8_t, std::string>, std::string> _entries;

    auto operator==(const state&) const -> bool = default;

    [[nodiscard]] auto get(section s, std::string_view name) const -> std::optional<std::string> {
        auto it = _entries.find({static_cast<std::uint8_t>(s), std::string(name)});
        if (it == _entries.end()) {
            return std::nullopt;
        }
        return it->second;
    }

    /// Every entry of a section, in name order.
    [[nodiscard]] auto list(section s) const -> std::vector<std::pair<std::string, std::string>> {
        std::vector<std::pair<std::string, std::string>> out;
        const auto key = static_cast<std::uint8_t>(s);
        for (auto it = _entries.lower_bound({key, std::string{}});
             it != _entries.end() && it->first.first == key; ++it) {
            out.emplace_back(it->first.second, it->second);
        }
        return out;
    }

    /// Applies a batch: all its ops or none.
    auto apply(const batch& b) -> apply_result {
        if (b._expect != 0 && b._expect != _version) {
            return {apply_status::conflict, _version};
        }
        auto next = _entries;
        for (const auto& o : b._ops) {
            if (const auto* p = std::get_if<put_op>(&o)) {
                next[{static_cast<std::uint8_t>(p->_section), p->_name}] = p->_value;
            } else if (const auto* d = std::get_if<delete_op>(&o)) {
                next.erase({static_cast<std::uint8_t>(d->_section), d->_name});
            } else {
                const auto key = static_cast<std::uint8_t>(std::get<clear_op>(o)._section);
                next.erase(next.lower_bound({key, std::string{}}),
                           next.lower_bound({static_cast<std::uint8_t>(key + 1), std::string{}}));
            }
        }
        if (next == _entries) {
            return {apply_status::unchanged, _version};
        }
        _entries = std::move(next);
        ++_version;
        return {apply_status::changed, _version};
    }
};

// ── bytes ────────────────────────────────────────────────────────────────────

namespace detail {

using redis_data_wire::detail::put_bytes;
using redis_data_wire::detail::put_varint;
using redis_data_wire::detail::reader;

[[nodiscard]] inline auto to_bytes(const std::string& s) -> std::vector<std::byte> {
    std::vector<std::byte> out(s.size());
    for (std::size_t i = 0; i < s.size(); ++i) {
        out[i] = static_cast<std::byte>(s[i]);
    }
    return out;
}

[[nodiscard]] inline auto to_view(const std::vector<std::byte>& b) -> std::string_view {
    return {reinterpret_cast<const char*>(b.data()), b.size()};
}

/// The record version byte at the front of `in`, refusing one this build
/// is too old for.
/// @throws redis_format_too_new
inline void require_version(std::string_view in) {
    if (!in.empty() && static_cast<std::uint8_t>(in.front()) > k_record_version) {
        throw redis_format_too_new(static_cast<std::uint16_t>(
            k_redis_catalog_level + static_cast<std::uint8_t>(in.front()) - k_record_version));
    }
}

}  // namespace detail

[[nodiscard]] inline auto encode(const batch& b) -> std::string {
    std::string out;
    out.push_back(static_cast<char>(k_record_version));
    detail::put_varint(out, b._expect);
    detail::put_varint(out, b._ops.size());
    for (const auto& o : b._ops) {
        if (const auto* p = std::get_if<put_op>(&o)) {
            out.push_back('\1');
            out.push_back(static_cast<char>(p->_section));
            detail::put_bytes(out, p->_name);
            detail::put_bytes(out, p->_value);
        } else if (const auto* d = std::get_if<delete_op>(&o)) {
            out.push_back('\2');
            out.push_back(static_cast<char>(d->_section));
            detail::put_bytes(out, d->_name);
        } else {
            out.push_back('\3');
            out.push_back(static_cast<char>(std::get<clear_op>(o)._section));
        }
    }
    return out;
}

/// The batch in `in`, or nullopt when it is malformed (truncated, trailing
/// bytes, an unknown op or section).
/// @throws redis_format_too_new for a record version above this build's.
[[nodiscard]] inline auto decode_batch(std::string_view in) -> std::optional<batch> {
    detail::require_version(in);
    detail::reader r(in);
    const auto version = r.byte();
    if (!version || *version != k_record_version) {
        return std::nullopt;
    }
    batch b;
    const auto expect = r.varint();
    const auto n = r.count();
    if (!expect || !n) {
        return std::nullopt;
    }
    b._expect = *expect;
    b._ops.reserve(*n);
    for (std::size_t i = 0; i < *n; ++i) {
        const auto kind = r.byte();
        const auto sec = r.byte();
        if (!kind || !sec || !known_section(*sec)) {
            return std::nullopt;
        }
        const auto s = static_cast<section>(*sec);
        if (*kind == 1) {
            auto name = r.bytes();
            auto value = r.bytes();
            if (!name || !value) {
                return std::nullopt;
            }
            b._ops.emplace_back(put_op{s, std::move(*name), std::move(*value)});
        } else if (*kind == 2) {
            auto name = r.bytes();
            if (!name) {
                return std::nullopt;
            }
            b._ops.emplace_back(delete_op{s, std::move(*name)});
        } else if (*kind == 3) {
            b._ops.emplace_back(clear_op{s});
        } else {
            return std::nullopt;
        }
    }
    if (!r.done()) {
        return std::nullopt;
    }
    return b;
}

[[nodiscard]] inline auto encode(const apply_result& a) -> std::string {
    std::string out;
    out.push_back(static_cast<char>(a._status));
    detail::put_varint(out, a._version);
    return out;
}

[[nodiscard]] inline auto decode_apply_result(std::string_view in) -> std::optional<apply_result> {
    detail::reader r(in);
    const auto s = r.byte();
    const auto v = r.varint();
    if (!s || !v || *s > static_cast<std::uint8_t>(apply_status::malformed) || !r.done()) {
        return std::nullopt;
    }
    return apply_result{static_cast<apply_status>(*s), *v};
}

/// The state as the snapshot and the `CATALOG` answers carry it:
/// `u8 version byte, varint catalog version, varint count, then each
/// entry's section byte, name and value`.
[[nodiscard]] inline auto encode(const state& st) -> std::string {
    std::string out;
    out.push_back(static_cast<char>(k_record_version));
    detail::put_varint(out, st._version);
    detail::put_varint(out, st._entries.size());
    for (const auto& [k, v] : st._entries) {
        out.push_back(static_cast<char>(k.first));
        detail::put_bytes(out, k.second);
        detail::put_bytes(out, v);
    }
    return out;
}

/// @throws redis_format_too_new for a version byte above this build's.
[[nodiscard]] inline auto decode_state(std::string_view in) -> std::optional<state> {
    detail::require_version(in);
    detail::reader r(in);
    const auto version = r.byte();
    if (!version || *version != k_record_version) {
        return std::nullopt;
    }
    state st;
    const auto v = r.varint();
    const auto n = r.count();
    if (!v || !n) {
        return std::nullopt;
    }
    st._version = *v;
    for (std::size_t i = 0; i < *n; ++i) {
        const auto sec = r.byte();
        auto name = r.bytes();
        auto value = r.bytes();
        if (!sec || !known_section(*sec) || !name || !value) {
            return std::nullopt;
        }
        // Strictly increasing, as encode writes them: a duplicate or
        // out-of-order entry is not a snapshot this codec made.
        std::pair<std::uint8_t, std::string> key{*sec, std::move(*name)};
        if (!st._entries.empty() && !(st._entries.rbegin()->first < key)) {
            return std::nullopt;
        }
        st._entries.emplace_hint(st._entries.end(), std::move(key), std::move(*value));
    }
    if (!r.done()) {
        return std::nullopt;
    }
    return st;
}

// ── the state machine ────────────────────────────────────────────────────────

/// The catalog group's state machine. `wait_newer` lets a `CATALOG SINCE`
/// answer as soon as the version passes the caller's.
template<typename LogIndex = std::uint64_t> class state_machine {
public:
    /// @throws redis_format_too_new for a record from a newer build.
    auto apply(const std::vector<std::byte>& command, LogIndex index) -> std::vector<std::byte> {
        const auto b = decode_batch(detail::to_view(command));
        apply_result r;
        {
            const std::lock_guard lock(_shared->_mu);
            _last_applied = index;
            r = b ? _shared->_state.apply(*b)
                  : apply_result{apply_status::malformed, _shared->_state._version};
        }
        if (r._status == apply_status::changed) {
            _shared->_cv.notify_all();
        }
        return detail::to_bytes(encode(r));
    }

    [[nodiscard]] auto get_state() const -> std::vector<std::byte> {
        const std::lock_guard lock(_shared->_mu);
        return detail::to_bytes(encode(_shared->_state));
    }

    /// @throws redis_format_too_new for a snapshot from a newer build.
    /// @throws std::invalid_argument for bytes that are not a snapshot.
    void restore_from_snapshot(const std::vector<std::byte>& data, LogIndex index) {
        state next;
        if (!data.empty()) {
            auto decoded = decode_state(detail::to_view(data));
            if (!decoded) {
                throw std::invalid_argument("redis catalog: malformed snapshot");
            }
            next = std::move(*decoded);
        }
        {
            const std::lock_guard lock(_shared->_mu);
            _last_applied = index;
            _shared->_state = std::move(next);
        }
        _shared->_cv.notify_all();
    }

    [[nodiscard]] auto snapshot() const -> state {
        const std::lock_guard lock(_shared->_mu);
        return _shared->_state;
    }

    [[nodiscard]] auto version() const -> std::uint64_t {
        const std::lock_guard lock(_shared->_mu);
        return _shared->_state._version;
    }

    [[nodiscard]] auto last_applied() const -> LogIndex {
        const std::lock_guard lock(_shared->_mu);
        return _last_applied;
    }

    /// The state once its version is above `since`, waiting up to `wait`;
    /// nullopt when it did not move in time.
    [[nodiscard]] auto wait_newer(std::uint64_t since, std::chrono::milliseconds wait) const
        -> std::optional<state> {
        std::unique_lock lock(_shared->_mu);
        if (!_shared->_cv.wait_for(lock, wait, [&] { return _shared->_state._version > since; })) {
            return std::nullopt;
        }
        return _shared->_state;
    }

private:
    // Behind a pointer so the state machine stays movable, which
    // `node_config` requires of whatever it is handed.
    struct shared {
        mutable std::mutex _mu;
        mutable std::condition_variable _cv;
        state _state;
    };
    std::shared_ptr<shared> _shared{std::make_shared<shared>()};
    LogIndex _last_applied{0};
};

static_assert(kythira::state_machine<state_machine<std::uint64_t>, std::uint64_t>);

// ── a node's replica ─────────────────────────────────────────────────────────

/// One step of an evacuation on the catalog group, as its leader sees it.
struct evacuation_step {
    std::string _action;
    std::string _node;
    std::string _error;
};

/// A node's replica of the catalog group, whatever its transport.
class catalog_group {
public:
    catalog_group() = default;
    catalog_group(const catalog_group&) = delete;
    auto operator=(const catalog_group&) -> catalog_group& = delete;
    catalog_group(catalog_group&&) = delete;
    auto operator=(catalog_group&&) -> catalog_group& = delete;
    virtual ~catalog_group() = default;

    virtual void start() = 0;
    virtual void stop() = 0;
    /// Drives elections and replication; called with the Redis host's tick.
    virtual void tick() = 0;

    [[nodiscard]] virtual auto group_id() const -> std::uint64_t = 0;
    /// Founds this node's replica with `voters` (node ids as text); false
    /// when it already has one. Writes the voters beside the data directory
    /// when the store keeps one.
    /// @throws std::invalid_argument for a voter that is not a node id.
    virtual auto create(const std::vector<std::string>& voters) -> bool = 0;
    [[nodiscard]] virtual auto held() -> bool = 0;
    [[nodiscard]] virtual auto leading() -> bool = 0;
    /// The leader this replica knows, as node id text.
    [[nodiscard]] virtual auto leader() -> std::optional<std::string> = 0;
    /// This replica's voters, as node id text (the live configuration).
    [[nodiscard]] virtual auto voters() -> std::vector<std::string> = 0;
    /// Proposes a batch on this replica when it leads, and returns the
    /// apply answer; nullopt when it does not lead or the entry did not
    /// commit in time (it may still commit).
    virtual auto propose(const batch& b) -> std::optional<apply_result> = 0;
    /// This replica's state; nullopt without a replica.
    [[nodiscard]] virtual auto read() -> std::optional<state> = 0;
    /// The state once its version passes `since`, waiting up to `wait`;
    /// nullopt without a replica or when it did not move in time.
    [[nodiscard]] virtual auto wait_newer(std::uint64_t since, std::chrono::milliseconds wait)
        -> std::optional<state> = 0;
    /// The live descriptor as a `redis_data_wire` routes payload with one
    /// route (its leader hint set when this replica leads), for a peer's
    /// lazy replica creation; nullopt without a replica.
    [[nodiscard]] virtual auto descriptor_payload() -> std::optional<std::string> = 0;

    /// Evacuates `evacuee` from the group onto `targets`, keeping
    /// `replicas` voters; acts only while this replica leads.
    virtual void evacuation_start(const std::string& evacuee,
                                  const std::vector<std::string>& targets,
                                  std::size_t replicas) = 0;
    virtual void evacuation_cancel() = 0;
    /// One step when this replica leads; nullopt when it does not lead or
    /// no job runs.
    virtual auto evacuation_pass() -> std::optional<evacuation_step> = 0;
};

/// The group's id in a module's group space: the one before the layer
/// membership group's (the last), which neither the Redis host's tiling
/// nor its splits reach.
template<typename Space> [[nodiscard]] auto catalog_group_id(const Space& space) -> std::uint64_t {
    return space.last() - 1;
}

/// Where a founding replica records its voters, for its restart.
[[nodiscard]] inline auto voters_file(const std::filesystem::path& data_dir)
    -> std::filesystem::path {
    return data_dir / "catalog-voters";
}

}  // namespace kythira::redis_catalog
