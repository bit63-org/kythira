// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file redis_key_writer.hpp
/// Turns decoded keys into batched Kythira writes
/// (.kiro/specs/redis-migration-tooling/ task 2, design Component 2;
/// Requirements 1.2-1.4, 3.3-3.5).
///
/// Import, inbound replication's full sync and bulk copy into Kythira all
/// end the same way: a stream of `(db, key, value, deadline)` tuples to
/// write. The writer
///
/// - maps the source database to a target one (only database 0 exists
///   until `redis-general-data-types` Requirement 43 ships) and refuses
///   the rest by name;
/// - skips keys whose deadline has passed and counts them, as Redis does
///   when it loads a file (Requirement 3.4);
/// - refuses values the target cannot hold (a type it lacks, a hash with
///   field expirations, a value over the cluster's limits), reports each by
///   name and reason, and goes on, unless `strict`;
/// - groups the rest by Raft group, or into one batch when transactions
///   carry a batch across groups, and flushes a batch at a key count or a
///   byte limit as one `KYTHIRA.LOAD` record (redis_load_exec.hpp);
/// - turns each key's answer into a count or a refusal (`ON-CONFLICT`:
///   `replace` overwrites, `skip` leaves the target's key, `fail` stops at
///   the first live key);
/// - hands out a checkpoint after each acknowledged batch: the source
///   position from which a restart re-reads without losing a key
///   (Requirement 1.4). Keys between that position and the crash are
///   written again, with the same value and deadline.
///
/// `Sink` is where batches go. The front end's sink proposes records
/// through its normal write path; tests use a map. It provides
///
///     std::optional<std::uint64_t> group_of(const std::string& key);
///     std::vector<redis_reply> write(redis_load_mode, std::vector<redis_load_item>&);
///
/// `group_of` answers `nullopt` for a key no group owns. `write` returns
/// one reply per item, as `KYTHIRA.LOAD` answers, or throws when the
/// whole batch failed (no leader, a timeout), which stops the writer: the
/// job resumes from its last checkpoint.

#include <kythira/redis/redis_dump_restore.hpp>
#include <kythira/redis/redis_load_exec.hpp>
#include <kythira/redis/redis_rdb.hpp>
#include <kythira/redis/redis_zset_exec.hpp>
#include <kythira/redis/redis_reply.hpp>
#include <kythira/redis/redis_value.hpp>

#include <algorithm>
#include <cctype>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <functional>
#include <limits>
#include <map>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace kythira {

/// `ON-CONFLICT`: what to do with a key the target already holds.
enum class redis_on_conflict : std::uint8_t {
    replace,
    skip,
    fail,
};

[[nodiscard]] inline auto redis_on_conflict_name(redis_on_conflict c) -> std::string_view {
    switch (c) {
        case redis_on_conflict::replace:
            return "replace";
        case redis_on_conflict::skip:
            return "skip";
        case redis_on_conflict::fail:
            return "fail";
    }
    return "replace";
}

[[nodiscard]] inline auto parse_redis_on_conflict(std::string_view s)
    -> std::optional<redis_on_conflict> {
    std::string u(s);
    std::ranges::transform(u, u.begin(), [](unsigned char ch) { return std::tolower(ch); });
    if (u == "replace") {
        return redis_on_conflict::replace;
    }
    if (u == "skip") {
        return redis_on_conflict::skip;
    }
    if (u == "fail") {
        return redis_on_conflict::fail;
    }
    return std::nullopt;
}

/// Refusal reasons, as reports and metrics name them.
namespace redis_refusal {
inline constexpr std::string_view database = "database";        ///< no such target database
inline constexpr std::string_view unsupported = "unsupported";  ///< a type or feature Kythira lacks
inline constexpr std::string_view too_large = "too_large";      ///< over a cluster limit
inline constexpr std::string_view exists = "exists";            ///< ON-CONFLICT fail
inline constexpr std::string_view immutable = "immutable";      ///< the immutable-value rule
inline constexpr std::string_view unrouted = "unrouted";        ///< no group owns the key
inline constexpr std::string_view acl = "acl";                  ///< the operator may not write it
inline constexpr std::string_view error = "error";              ///< anything else the target said
}  // namespace redis_refusal

struct redis_key_refusal {
    std::int64_t _db = 0;
    std::string _key;
    std::string _reason;  ///< one of redis_refusal
    std::string _detail;  ///< the target's words
};

struct redis_key_writer_options {
    std::size_t _batch_keys = 256;
    std::size_t _batch_bytes = 1U << 20;
    redis_on_conflict _on_conflict = redis_on_conflict::replace;
    bool _strict = false;
    /// Count and check everything, write nothing (`DRYRUN`).
    bool _dry_run = false;
    /// One batch across groups (a multi-Raft transaction) instead of one
    /// per group.
    bool _transactional = false;
    /// Source database -> target database; a source database with no
    /// entry is refused. Empty: every database maps to itself.
    std::map<std::int64_t, std::int64_t> _databases;
    /// The target's databases (`0` until multiple databases ship).
    std::int64_t _target_databases = 1;
    /// Rename prefix (`PREFIX old new`): keys starting with `first` have it
    /// replaced by `second`.
    std::optional<std::pair<std::string, std::string>> _prefix;
    std::uint64_t _max_value_bytes = std::numeric_limits<std::uint64_t>::max();
    std::uint64_t _max_collection_elements = std::numeric_limits<std::uint64_t>::max();
    std::uint64_t _max_collection_bytes = std::numeric_limits<std::uint64_t>::max();
    /// Whether the operator may write a key (Requirement 1.3: a key the
    /// target's ACL refuses is reported, not dropped): the refusal's words,
    /// or `nullopt` to write it. Unset: every key.
    std::function<std::optional<std::string>(const std::string&)> _key_check;
    /// Refusals kept by name; the counts go on past it.
    std::size_t _max_refusals_kept = 10000;
};

struct redis_key_writer_counts {
    std::uint64_t _seen = 0;
    std::uint64_t _written = 0;
    std::uint64_t _bytes = 0;
    std::uint64_t _expired = 0;
    std::uint64_t _skipped_existing = 0;
    std::uint64_t _refused = 0;
    std::uint64_t _batches = 0;
    std::map<std::string, std::uint64_t> _refused_by_reason;
    /// "db:type" -> keys (what DRYRUN reports).
    std::map<std::string, std::uint64_t> _by_db_type;

    friend auto operator==(const redis_key_writer_counts&, const redis_key_writer_counts&)
        -> bool = default;
};

/// Where a restart resumes: every key before `_position` is acknowledged.
/// `_db` is the source database in effect there, `_last_key` the last key
/// acknowledged (for reports; the position is what resumes).
struct redis_key_writer_checkpoint {
    std::uint64_t _position = 0;
    std::int64_t _db = 0;
    std::string _last_key;

    friend auto operator==(const redis_key_writer_checkpoint&, const redis_key_writer_checkpoint&)
        -> bool = default;
};

/// The writer stopped: a refusal under `strict` or `ON-CONFLICT fail`, or
/// a batch that failed as a whole. The checkpoint is still good.
class redis_key_writer_stopped : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

template<typename Sink> class redis_key_writer {
public:
    redis_key_writer(Sink& sink, redis_key_writer_options opt) : _sink(sink), _opt(std::move(opt)) {
        _opt._batch_keys = std::max<std::size_t>(1, _opt._batch_keys);
    }

    /// Called after each acknowledged batch.
    std::function<void(const redis_key_writer_checkpoint&, const redis_key_writer_counts&)>
        on_checkpoint;

    /// Add one key read from the source between positions `start` and
    /// `end` (a restart from `start` reads it again; from `end`, the next
    /// one). `now_ms` decides expiry. Throws `redis_key_writer_stopped`.
    void add(std::int64_t db, std::string key, rdb_value value, std::uint64_t expire_at_ms,
             std::uint64_t now_ms, std::uint64_t start, std::uint64_t end) {
        if (_stopped) {
            throw redis_key_writer_stopped(_why);
        }
        ++_counts._seen;
        _end = end;
        _end_db = db;
        const auto target_db = map_db(db);
        if (_opt._prefix && key.starts_with(_opt._prefix->first)) {
            key = _opt._prefix->second + key.substr(_opt._prefix->first.size());
        }
        if (!target_db) {
            refuse(db, key, redis_refusal::database,
                   "no target database for source database " + std::to_string(db));
            after_refusal();
            return;
        }
        if (_opt._key_check) {
            if (auto why = _opt._key_check(key)) {
                refuse(db, key, redis_refusal::acl, std::move(*why));
                after_refusal();
                return;
            }
        }
        if (expire_at_ms != 0 && expire_at_ms <= now_ms) {
            ++_counts._expired;
            settle_if_idle();
            return;
        }
        redis_load_item item;
        item._key = std::move(key);
        item._expire_at_ms = expire_at_ms;
        std::size_t bytes = 0;
        std::size_t count = 0;
        switch (value._kind) {
            case rdb_value_kind::string:
                item._type = "string";
                bytes = value._string.size();
                item._elements.push_back(std::move(value._string));
                break;
            case rdb_value_kind::list:
            case rdb_value_kind::set:
                item._type = value._kind == rdb_value_kind::list ? "list" : "set";
                if (value._kind == rdb_value_kind::set) {
                    std::ranges::sort(value._elements);
                }
                count = value._elements.size();
                for (const auto& e : value._elements) {
                    bytes += e.size() + k_redis_element_overhead;
                }
                item._elements = std::move(value._elements);
                break;
            case rdb_value_kind::hash: {
                // Field deadlines (task 42) travel as `hashttl` triples:
                // field, value, deadline (0: none). A field already past
                // its deadline is dropped, as Redis drops it on load.
                const bool ttl = value.has_field_expiry();
                std::ranges::sort(value._fields, {}, &rdb_hash_field::_field);
                item._type = ttl ? "hashttl" : "hash";
                item._elements.reserve((ttl ? 3 : 2) * value._fields.size());
                for (auto& f : value._fields) {
                    if (f._expire_ms < 0 ||
                        (f._expire_ms != 0 && static_cast<std::uint64_t>(f._expire_ms) <= now_ms)) {
                        continue;
                    }
                    ++count;
                    bytes += f._field.size() + f._value.size() + k_redis_element_overhead;
                    item._elements.push_back(std::move(f._field));
                    item._elements.push_back(std::move(f._value));
                    if (ttl) {
                        item._elements.push_back(std::to_string(f._expire_ms));
                    }
                }
                if (count == 0) {
                    // Every field had passed: the key is gone, as in Redis.
                    ++_counts._expired;
                    settle_if_idle();
                    return;
                }
                break;
            }
            case rdb_value_kind::zset: {
                std::ranges::sort(
                    value._scored, [](const rdb_zset_member& a, const rdb_zset_member& b) {
                        return redis_zset_less(a._score, a._member, b._score, b._member);
                    });
                item._type = "zset";
                count = value._scored.size();
                item._elements.reserve(2 * value._scored.size());
                for (auto& m : value._scored) {
                    bytes += m._member.size() + sizeof(double) + k_redis_element_overhead;
                    item._elements.push_back(std::move(m._member));
                    item._elements.push_back(redis_zset_detail::score_arg(m._score));
                }
                break;
            }
            case rdb_value_kind::stream: {
                auto installed = redis_stream_install_of(std::move(value._stream));
                item._type = "stream";
                count = installed._count;
                bytes = installed._bytes;
                item._elements = std::move(installed._elements);
                break;
            }
            case rdb_value_kind::json: {
                // The module's JSON text, read as JSON.SET reads a value.
                auto doc = redis_json_install_of(value._string);
                if (auto* why = std::get_if<std::string>(&doc)) {
                    refuse(db, item._key, redis_refusal::error, *why);
                    after_refusal();
                    return;
                }
                auto& installed = std::get<redis_restore_value>(doc);
                item._type = "json";
                bytes = installed._bytes;
                item._elements = std::move(installed._elements);
                break;
            }
        }
        if (auto why = over_limit(item._type, count, bytes)) {
            refuse(db, item._key, redis_refusal::too_large, *why);
            after_refusal();
            return;
        }
        // A hash with field deadlines counts as a hash.
        ++_counts._by_db_type[std::to_string(*target_db) + ":" +
                              (item._type == "hashttl" ? std::string("hash") : item._type)];
        if (_opt._dry_run) {
            ++_counts._written;
            _counts._bytes += bytes;
            settle_if_idle();
            return;
        }
        std::uint64_t group = 0;
        if (!_opt._transactional) {
            auto g = _sink.group_of(item._key);
            if (!g) {
                refuse(db, item._key, redis_refusal::unrouted, "no shard owns this key");
                after_refusal();
                return;
            }
            group = *g;
        }
        auto& b = _batches[group];
        if (b._items.empty()) {
            b._start = start;
            b._db = db;
        }
        b._bytes += bytes + item._key.size();
        b._items.push_back(pending{std::move(item), db, bytes});
        if (b._items.size() >= _opt._batch_keys || b._bytes >= _opt._batch_bytes) {
            flush_one(group);
        }
    }

    /// Report a key the caller could not even decode for the target (a
    /// stream with consumer groups, a module type): it
    /// is counted and refused like any other, ending at source position
    /// `end`. Throws `redis_key_writer_stopped` under `strict`.
    void reject(std::int64_t db, const std::string& key, std::string_view reason,
                std::string detail, std::uint64_t end) {
        if (_stopped) {
            throw redis_key_writer_stopped(_why);
        }
        ++_counts._seen;
        _end = end;
        _end_db = db;
        refuse(db, key, reason, std::move(detail));
        after_refusal();
    }

    /// Mark a source position with no key (a database switch, an `AUX`).
    void advance(std::int64_t db, std::uint64_t end) {
        _end = end;
        _end_db = db;
        settle_if_idle();
    }

    /// Write everything still buffered.
    void finish() {
        while (!_batches.empty()) {
            flush_one(_batches.begin()->first);
        }
        settle_if_idle();
    }

    [[nodiscard]] auto counts() const noexcept -> const redis_key_writer_counts& { return _counts; }
    [[nodiscard]] auto refusals() const noexcept -> const std::vector<redis_key_refusal>& {
        return _refusals;
    }
    [[nodiscard]] auto checkpoint() const noexcept -> const redis_key_writer_checkpoint& {
        return _checkpoint;
    }
    [[nodiscard]] auto stopped() const noexcept -> bool { return _stopped; }

private:
    struct pending {
        redis_load_item _item;
        std::int64_t _db = 0;
        std::size_t _bytes = 0;
    };
    struct batch {
        std::vector<pending> _items;
        std::uint64_t _start = 0;
        std::int64_t _db = 0;
        std::size_t _bytes = 0;
    };

    [[nodiscard]] auto map_db(std::int64_t db) const -> std::optional<std::int64_t> {
        std::int64_t target = db;
        if (!_opt._databases.empty()) {
            auto it = _opt._databases.find(db);
            if (it == _opt._databases.end()) {
                return std::nullopt;
            }
            target = it->second;
        }
        if (target < 0 || target >= _opt._target_databases) {
            return std::nullopt;
        }
        return target;
    }

    [[nodiscard]] auto over_limit(const std::string& type, std::size_t count,
                                  std::size_t bytes) const -> std::optional<std::string> {
        if (type == "string") {
            if (bytes > _opt._max_value_bytes) {
                return "value exceeds the configured maximum of " +
                       std::to_string(_opt._max_value_bytes) + " bytes";
            }
            return std::nullopt;
        }
        if (count > _opt._max_collection_elements) {
            return "collection exceeds the configured maximum of " +
                   std::to_string(_opt._max_collection_elements) + " elements";
        }
        if (bytes > _opt._max_collection_bytes) {
            return "collection exceeds the configured maximum of " +
                   std::to_string(_opt._max_collection_bytes) + " bytes";
        }
        return std::nullopt;
    }

    void refuse(std::int64_t db, const std::string& key, std::string_view reason,
                std::string detail) {
        ++_counts._refused;
        ++_counts._refused_by_reason[std::string(reason)];
        if (_refusals.size() < _opt._max_refusals_kept) {
            _refusals.push_back({db, key, std::string(reason), std::move(detail)});
        }
        if (_opt._strict ||
            (reason == redis_refusal::exists && _opt._on_conflict == redis_on_conflict::fail)) {
            stop("stopped at key '" + key + "' (" + std::string(reason) + ")");
        }
    }

    void after_refusal() {
        if (_stopped) {
            throw redis_key_writer_stopped(_why);
        }
        settle_if_idle();
    }

    void stop(std::string why) {
        if (!_stopped) {
            _stopped = true;
            _why = std::move(why);
        }
    }

    void flush_one(std::uint64_t group) {
        auto node = _batches.extract(group);
        auto& b = node.mapped();
        std::vector<redis_load_item> items;
        items.reserve(b._items.size());
        for (auto& p : b._items) {
            items.push_back(std::move(p._item));
        }
        const auto mode = _opt._on_conflict == redis_on_conflict::replace ? redis_load_mode::replace
                                                                          : redis_load_mode::skip;
        std::vector<redis_reply> replies;
        try {
            replies = _sink.write(mode, items);
        } catch (const std::exception& e) {
            // Nothing in this batch is known to be written: the checkpoint
            // stays before it, so a restart writes it again.
            _batches.clear();
            stop(std::string("batch failed: ") + e.what());
            throw redis_key_writer_stopped(_why);
        }
        ++_counts._batches;
        for (std::size_t i = 0; i < items.size(); ++i) {
            const auto& item = items[i];
            const auto db = b._items[i]._db;
            if (i >= replies.size()) {
                refuse(db, item._key, redis_refusal::error, "no reply for the key");
                continue;
            }
            const auto& r = replies[i];
            if (!r.is_error()) {
                if (r._text == k_redis_load_expired) {
                    ++_counts._expired;
                } else {
                    ++_counts._written;
                    _counts._bytes += b._items[i]._bytes;
                }
                _last_key = item._key;
                continue;
            }
            if (r._text.rfind("BUSYKEY", 0) == 0) {
                if (_opt._on_conflict == redis_on_conflict::skip) {
                    ++_counts._skipped_existing;
                    _last_key = item._key;
                } else {
                    refuse(db, item._key, redis_refusal::exists, r._text);
                }
            } else if (r._text == k_redis_load_zset_level_error ||
                       r._text == k_redis_load_hash_ttl_level_error ||
                       r._text == k_redis_load_stream_level_error ||
                       r._text == k_redis_load_stream_group_level_error ||
                       r._text == k_redis_load_json_level_error) {
                refuse(db, item._key, redis_refusal::unsupported, r._text);
            } else if (r._text.rfind("ERR value conflict", 0) == 0) {
                refuse(db, item._key, redis_refusal::immutable, r._text);
            } else {
                refuse(db, item._key, redis_refusal::error, r._text);
            }
        }
        settle_if_idle();
        if (_stopped) {
            throw redis_key_writer_stopped(_why);
        }
    }

    /// Move the checkpoint to the earliest position not yet acknowledged.
    void settle_if_idle() {
        redis_key_writer_checkpoint next;
        if (_batches.empty()) {
            next._position = _end;
            next._db = _end_db;
        } else {
            next._position = std::numeric_limits<std::uint64_t>::max();
            for (const auto& [g, b] : _batches) {
                if (b._start < next._position) {
                    next._position = b._start;
                    next._db = b._db;
                }
            }
        }
        next._last_key = _last_key;
        if (next != _checkpoint) {
            _checkpoint = std::move(next);
            if (on_checkpoint && !_opt._dry_run) {
                on_checkpoint(_checkpoint, _counts);
            }
        }
    }

    Sink& _sink;
    redis_key_writer_options _opt;
    std::map<std::uint64_t, batch> _batches;
    redis_key_writer_counts _counts;
    std::vector<redis_key_refusal> _refusals;
    redis_key_writer_checkpoint _checkpoint;
    std::uint64_t _end = 0;
    std::int64_t _end_db = 0;
    std::string _last_key;
    bool _stopped = false;
    std::string _why;
};

}  // namespace kythira
