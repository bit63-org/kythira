// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file redis_change_feed.hpp
/// @brief Each group's change feed: the effects of every entry it applies,
///        as absolute Redis writes, by log index
///        (.kiro/specs/redis-migration-tooling/ task 6, design Component 4,
///        Requirements 6.2, 6.5 and 6.7).
///
/// A `redis_feed_tap` installed in a group's state machine
/// (redis_apply_tap.hpp) turns each applied entry into effects and appends
/// them to the group's `redis_change_feed`, a ring bounded by a backlog
/// size. Effects are taken from the store, not from the command: the tap
/// names the keys a write may change, reads each one before the entry and
/// after it, and records what changed as a write that does not depend on
/// what the replica held before it:
///
/// | after the entry                    | effect                              |
/// |------------------------------------|-------------------------------------|
/// | the same value as before           | nothing                             |
/// | absent                             | `DEL key`                           |
/// | a string                           | `SET key value [PXAT t]`            |
/// | a hash, after a field write on a   | `HSET key f v ...` for the fields   |
/// | hash with the same deadline        | it holds, `HDEL key f ...` for the  |
/// |                                    | ones it dropped                     |
/// | any other value                    | `RESTORE key t <dump> REPLACE       |
/// |                                    | [ABSTTL]`                           |
///
/// So a script, a `SINTERSTORE`, a `RENAME` or an `LPUSH` is replayed as
/// the values it produced, and a resumed stream may send an effect the
/// replica already holds without harm (deviation M2). A sweep or an
/// eviction removes keys like any write does, so it arrives as `DEL`, as a
/// Redis primary propagates an expiry (Requirement 6.5). The state is the
/// same on every replica of the group at each index, so the effects are
/// too: the feed may be kept on a follower as well as on the leader, and a
/// new leader's feed holds what its predecessor's held (Requirement 6.2).
///
/// Values are kept as the store's own entries, which are immutable and
/// shared, and serialised only when a consumer sends them, in the format it
/// chooses (`redis_feed_render`). Without a tap, a state machine pays one
/// null check per apply (Requirement 6.7).
///
/// A write that applies several values at one index (a transaction's
/// commit, a `RENAME`) is one block: a consumer sends a block of more than
/// one effect as one `MULTI`/`EXEC`.

#include <kythira/redis/redis_apply_tap.hpp>
#include <kythira/redis/redis_stream_fence.hpp>
#include <kythira/redis/redis_command_ids.hpp>
#include <kythira/redis/redis_dump_restore.hpp>
#include <kythira/redis/redis_kv_commands.hpp>
#include <kythira/redis/redis_kv_state_machine.hpp>
#include <kythira/redis/redis_multi_key_exec.hpp>
#include <kythira/redis/redis_rdb.hpp>

#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

namespace kythira {

/// One absolute write (see the file comment's table).
struct redis_feed_effect {
    enum class kind : std::uint8_t {
        del,
        set,
        restore,
        hset,
        hdel
    };

    kind _kind = kind::del;
    std::string _key;
    /// The value after the entry, for `set`, `restore` and `hset`.
    std::shared_ptr<const redis_kv_value_entry> _entry;
    /// `hset` and `hdel`: the fields.
    std::vector<std::string> _fields;
};

/// The effects of one log index.
struct redis_feed_block {
    std::uint64_t _index = 0;
    std::vector<redis_feed_effect> _effects;
    /// About what the block holds in memory, for the backlog bound.
    std::size_t _bytes = 0;
};

/// Wakes a consumer waiting on several feeds when any of them moves.
class redis_feed_signal {
public:
    auto notify() -> void {
        {
            std::lock_guard lock(_mu);
            ++_generation;
        }
        _cv.notify_all();
    }

    [[nodiscard]] auto generation() const -> std::uint64_t {
        std::lock_guard lock(_mu);
        return _generation;
    }

    /// Waits until the generation passes `seen` or `timeout` elapses;
    /// returns the generation.
    auto wait(std::uint64_t seen, std::chrono::milliseconds timeout) -> std::uint64_t {
        std::unique_lock lock(_mu);
        _cv.wait_for(lock, timeout, [&] { return _generation != seen; });
        return _generation;
    }

private:
    mutable std::mutex _mu;
    std::condition_variable _cv;
    std::uint64_t _generation = 0;
};

/// The result of `redis_change_feed::read_after`.
struct redis_feed_read {
    /// The feed no longer holds every effect after the index asked for:
    /// the backlog dropped some, or the store was reset past it.
    bool _lost = false;
    std::vector<redis_feed_block> _blocks;
    /// The feed's applied index when read: a reader that took every block
    /// has every effect up to it.
    std::uint64_t _applied = 0;
};

/// One group's ring of blocks. Thread-safe: the tap appends under the
/// group's lock, consumers read from their own threads.
class redis_change_feed {
public:
    /// `base` is the index the feed starts after: the store's applied index
    /// when the tap was installed.
    redis_change_feed(std::size_t backlog_bytes, std::uint64_t base,
                      std::shared_ptr<redis_feed_signal> signal = nullptr)
        : _backlog(backlog_bytes), _base(base), _applied(base), _signal(std::move(signal)) {}

    /// The effects of `index`. Joins the last block when it has the same
    /// index (a transaction's commit applies one write per key).
    auto append(std::uint64_t index, std::vector<redis_feed_effect> effects, std::size_t bytes)
        -> void {
        {
            std::lock_guard lock(_mu);
            if (index < _applied) {
                return;  // a replay of an index the feed has passed
            }
            _applied = index;
            if (!effects.empty()) {
                if (!_blocks.empty() && _blocks.back()._index == index) {
                    auto& last = _blocks.back();
                    last._effects.insert(last._effects.end(),
                                         std::make_move_iterator(effects.begin()),
                                         std::make_move_iterator(effects.end()));
                    last._bytes += bytes;
                } else {
                    _blocks.push_back({index, std::move(effects), bytes});
                }
                _bytes += bytes;
                trim();
            }
        }
        wake();
    }

    /// The store was replaced at `index` (see `redis_apply_tap::on_reset`).
    auto reset(std::uint64_t index) noexcept -> void {
        {
            std::lock_guard lock(_mu);
            _blocks.clear();
            _bytes = 0;
            _base = std::max(index, _applied);
            _applied = _base;
            ++_resets;
        }
        wake();
    }

    /// The blocks after `after`, at most about `max_bytes` of them (always
    /// at least one when there is one).
    [[nodiscard]] auto read_after(std::uint64_t after, std::size_t max_bytes) const
        -> redis_feed_read {
        std::lock_guard lock(_mu);
        redis_feed_read out;
        out._applied = _applied;
        if (after < _base) {
            out._lost = true;
            return out;
        }
        auto it = std::upper_bound(
            _blocks.begin(), _blocks.end(), after,
            [](std::uint64_t i, const redis_feed_block& b) { return i < b._index; });
        std::size_t taken = 0;
        for (; it != _blocks.end(); ++it) {
            if (!out._blocks.empty() && taken + it->_bytes > max_bytes) {
                // Not every block was taken: the reader has every effect up
                // to the last one it got, not up to the applied index.
                out._applied = out._blocks.back()._index;
                break;
            }
            out._blocks.push_back(*it);
            taken += it->_bytes;
        }
        return out;
    }

    /// Every effect after this index is held.
    [[nodiscard]] auto base() const -> std::uint64_t {
        std::lock_guard lock(_mu);
        return _base;
    }
    [[nodiscard]] auto applied() const -> std::uint64_t {
        std::lock_guard lock(_mu);
        return _applied;
    }
    [[nodiscard]] auto bytes() const -> std::size_t {
        std::lock_guard lock(_mu);
        return _bytes;
    }
    [[nodiscard]] auto block_count() const -> std::size_t {
        std::lock_guard lock(_mu);
        return _blocks.size();
    }
    [[nodiscard]] auto resets() const -> std::uint64_t {
        std::lock_guard lock(_mu);
        return _resets;
    }

private:
    auto trim() -> void {
        while (_bytes > _backlog && !_blocks.empty()) {
            _bytes -= _blocks.front()._bytes;
            _base = _blocks.front()._index;
            _blocks.pop_front();
        }
    }

    auto wake() -> void {
        if (_signal) {
            _signal->notify();
        }
    }

    mutable std::mutex _mu;
    std::size_t _backlog;
    std::uint64_t _base;
    std::uint64_t _applied;
    std::deque<redis_feed_block> _blocks;
    std::size_t _bytes = 0;
    std::uint64_t _resets = 0;
    std::shared_ptr<redis_feed_signal> _signal;
};

namespace redis_feed_detail {

/// What one write of an entry may change, before the entry.
struct pending_key {
    std::shared_ptr<const redis_kv_value_entry> _before;
    /// Hash fields every write of the entry to this key named; unset once
    /// a write named the key without naming fields.
    std::optional<std::set<std::string>> _fields;
};

/// The hash fields an `exec` record writes, when it writes fields of one
/// hash and nothing else.
[[nodiscard]] inline auto hash_fields(const redis_kv_exec_command& c)
    -> std::optional<std::set<std::string>> {
    const auto& a = c._args;
    std::set<std::string> out;
    switch (static_cast<redis_command_id>(c._command_id)) {
        case redis_command_id::hset:
        case redis_command_id::hmset:
        case redis_command_id::hsetnx:
        case redis_command_id::hincrby:
        case redis_command_id::hincrbyfloat:
            // key max-bytes max-count field value [field value ...]
            for (std::size_t i = 3; i < a.size(); i += 2) {
                out.insert(a[i]);
            }
            return out;
        case redis_command_id::hdel:
            for (std::size_t i = 1; i < a.size(); ++i) {
                out.insert(a[i]);
            }
            return out;
        default:
            return std::nullopt;
    }
}

[[nodiscard]] inline auto effect_bytes(const redis_feed_effect& e) -> std::size_t {
    std::size_t n = 32 + e._key.size();
    if (e._entry) {
        n += redis_entry_bytes(*e._entry) + e._entry->_value.size();
    }
    for (const auto& f : e._fields) {
        n += f.size();
    }
    return n;
}

}  // namespace redis_feed_detail

/// The tap that feeds a `redis_change_feed` (see the file comment). One
/// per installed state machine; called under its group's lock only.
class redis_feed_tap final : public redis_apply_tap {
public:
    explicit redis_feed_tap(std::shared_ptr<redis_change_feed> feed) : _feed(std::move(feed)) {}

    [[nodiscard]] auto feed() const -> const std::shared_ptr<redis_change_feed>& { return _feed; }

    auto on_write(std::span<const std::byte> entry, const redis_apply_tap_reader& reader)
        -> void override {
        // A fence names the same keys as the record it wraps; a copy it
        // refuses leaves them as they were, so the feed sends nothing.
        const auto command = redis_unfenced(entry);
        if (is_redis_kv_v3_record(command)) {
            const auto record = decode_redis_kv_v3_command(command);
            if (const auto* exec = std::get_if<redis_kv_exec_command>(&record)) {
                const auto fields = redis_feed_detail::hash_fields(*exec);
                for (auto& key : redis_exec_keys(static_cast<redis_command_id>(exec->_command_id),
                                                 exec->_args)) {
                    note(key, reader, fields);
                }
            } else if (const auto* script = std::get_if<redis_kv_script_command>(&record)) {
                for (const auto& key : script->_keys) {
                    note(key, reader, std::nullopt);
                }
            } else if (const auto* range = std::get_if<redis_kv_range_delete_command>(&record)) {
                // The keys the delete will take: the same walk, the same cap.
                if (range->_max_keys > 0) {
                    const std::optional<std::string> hi =
                        range->_hi.empty() ? std::nullopt : std::optional<std::string>(range->_hi);
                    std::vector<std::string> keys;
                    reader.keys_in(range->_lo, hi, [&](const std::string& key) {
                        keys.push_back(key);
                        return keys.size() < range->_max_keys;
                    });
                    for (const auto& key : keys) {
                        note(key, reader, std::nullopt);
                    }
                }
            } else if (const auto* members =
                           std::get_if<redis_kv_remove_members_command>(&record)) {
                note(members->_key, reader, std::nullopt);
            }
            return;
        }
        const auto record = decode_redis_kv_command(command);
        std::visit(
            [&](const auto& c) {
                using T = std::remove_cvref_t<decltype(c)>;
                if constexpr (std::is_same_v<T, redis_kv_set_command> ||
                              std::is_same_v<T, redis_kv_del_command> ||
                              std::is_same_v<T, redis_kv_commit_command>) {
                    note(c._key, reader, std::nullopt);
                } else if constexpr (std::is_same_v<T, redis_kv_sweep_command>) {
                    for (const auto& e : c._entries) {
                        note(e._key, reader, std::nullopt);
                    }
                } else if constexpr (std::is_same_v<T, redis_kv_evict_command>) {
                    for (const auto& key : c._keys) {
                        note(key, reader, std::nullopt);
                    }
                }
            },
            record);
    }

    auto on_applied(std::uint64_t index, const redis_apply_tap_reader& reader) -> void override {
        std::vector<redis_feed_effect> effects;
        std::size_t bytes = 0;
        for (const auto& key : _order) {
            const auto& p = _pending.at(key);
            auto after = reader.find(key);
            if (after == p._before) {
                continue;  // the same immutable entry: nothing changed
            }
            redis_feed_effect e;
            e._key = key;
            if (!after) {
                if (!p._before) {
                    continue;
                }
                e._kind = redis_feed_effect::kind::del;
            } else if (redis_entry_type(*after) == redis_value_type::string) {
                e._kind = redis_feed_effect::kind::set;
                e._entry = std::move(after);
            } else if (p._fields && p._before && after->_type == redis_value_type::hash &&
                       p._before->_type == redis_value_type::hash &&
                       p._before->_expire_at_ms == after->_expire_at_ms && after->_hash &&
                       // A hash with field deadlines goes whole, which
                       // carries them (task 42); HSET would clear them.
                       after->_hash->deadlines() == nullptr &&
                       (p._before->_hash == nullptr || p._before->_hash->deadlines() == nullptr)) {
                std::vector<std::string> gone;
                for (const auto& f : *p._fields) {
                    if (after->_hash->find(f) != nullptr) {
                        e._fields.push_back(f);
                    } else {
                        gone.push_back(f);
                    }
                }
                if (!gone.empty()) {
                    redis_feed_effect del;
                    del._kind = redis_feed_effect::kind::hdel;
                    del._key = key;
                    del._fields = std::move(gone);
                    bytes += redis_feed_detail::effect_bytes(del);
                    effects.push_back(std::move(del));
                }
                if (e._fields.empty()) {
                    continue;
                }
                e._kind = redis_feed_effect::kind::hset;
                e._entry = std::move(after);
            } else {
                e._kind = redis_feed_effect::kind::restore;
                e._entry = std::move(after);
            }
            bytes += redis_feed_detail::effect_bytes(e);
            effects.push_back(std::move(e));
        }
        clear();
        _feed->append(index, std::move(effects), bytes);
    }

    auto on_discard() noexcept -> void override { clear(); }

    auto on_reset(std::uint64_t index) noexcept -> void override {
        clear();
        _feed->reset(index);
    }

private:
    auto note(const std::string& key, const redis_apply_tap_reader& reader,
              const std::optional<std::set<std::string>>& fields) -> void {
        auto [it, fresh] = _pending.try_emplace(key);
        if (fresh) {
            _order.push_back(key);
            it->second._before = reader.find(key);
            it->second._fields = fields;
        } else if (it->second._fields && fields) {
            it->second._fields->insert(fields->begin(), fields->end());
        } else {
            it->second._fields.reset();
        }
    }

    auto clear() noexcept -> void {
        _pending.clear();
        _order.clear();
    }

    std::shared_ptr<redis_change_feed> _feed;
    std::map<std::string, redis_feed_detail::pending_key, std::less<>> _pending;
    std::vector<std::string> _order;
};

// ---- rendering ------------------------------------------------------------------

namespace redis_feed_detail {

inline auto put_bulk(std::string& out, std::string_view s) -> void {
    out += '$';
    out += std::to_string(s.size());
    out += "\r\n";
    out.append(s);
    out += "\r\n";
}

inline auto put_array(std::string& out, std::size_t n) -> void {
    out += '*';
    out += std::to_string(n);
    out += "\r\n";
}

}  // namespace redis_feed_detail

/// A RESP command: `argv` as an array of bulk strings.
inline auto redis_feed_command(std::string& out, std::span<const std::string_view> argv) -> void {
    redis_feed_detail::put_array(out, argv.size());
    for (const auto a : argv) {
        redis_feed_detail::put_bulk(out, a);
    }
}

/// Appends `e` to `out` as the RESP command a Redis replica applies, a
/// `RESTORE` payload in `format`. Throws `rdb_error` for a value `format`
/// cannot hold.
inline auto redis_feed_render(const redis_feed_effect& e, rdb_format format, std::string& out)
    -> void {
    using kind = redis_feed_effect::kind;
    switch (e._kind) {
        case kind::del: {
            const std::string_view argv[] = {"DEL", e._key};
            redis_feed_command(out, argv);
            return;
        }
        case kind::set: {
            const std::string_view value(reinterpret_cast<const char*>(e._entry->_value.data()),
                                         e._entry->_value.size());
            if (e._entry->_expire_at_ms == 0) {
                const std::string_view argv[] = {"SET", e._key, value};
                redis_feed_command(out, argv);
            } else {
                const auto at = std::to_string(e._entry->_expire_at_ms);
                const std::string_view argv[] = {"SET", e._key, value, "PXAT", at};
                redis_feed_command(out, argv);
            }
            return;
        }
        case kind::hset:
        case kind::hdel: {
            const bool set = e._kind == kind::hset;
            std::vector<std::string_view> argv{set ? "HSET" : "HDEL", e._key};
            for (const auto& f : e._fields) {
                argv.emplace_back(f);
                if (set) {
                    argv.emplace_back(*e._entry->_hash->find(f));
                }
            }
            redis_feed_command(out, argv);
            return;
        }
        case kind::restore: {
            const auto dump = rdb_dump_value(redis_rdb_value_of(*e._entry, {}), format);
            const auto ttl = std::to_string(e._entry->_expire_at_ms);
            if (e._entry->_expire_at_ms == 0) {
                const std::string_view argv[] = {"RESTORE", e._key, "0", dump, "REPLACE"};
                redis_feed_command(out, argv);
            } else {
                const std::string_view argv[] = {"RESTORE", e._key, ttl, dump, "REPLACE", "ABSTTL"};
                redis_feed_command(out, argv);
            }
            return;
        }
    }
}

/// A block as the replication stream carries it: one command, or a
/// `MULTI`/`EXEC` around several.
inline auto redis_feed_render(const redis_feed_block& b, rdb_format format, std::string& out)
    -> void {
    const bool multi = b._effects.size() > 1;
    if (multi) {
        const std::string_view argv[] = {"MULTI"};
        redis_feed_command(out, argv);
    }
    for (const auto& e : b._effects) {
        redis_feed_render(e, format, out);
    }
    if (multi) {
        const std::string_view argv[] = {"EXEC"};
        redis_feed_command(out, argv);
    }
}

}  // namespace kythira
