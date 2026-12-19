// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file redis_migration_job.hpp
/// Migration jobs: their records, fenced leases and the operator's
/// controls (.kiro/specs/redis-migration-tooling/ task 2, design Component
/// 6 "Jobs and the migration role"; Requirements 1.4, 11.3, 12.1-12.3).
///
/// A job is `{id, kind, endpoints, credentials ref, options, state,
/// checkpoint, counts, lease}`. The record lives in a job store: the
/// catalog group's migration section on a cluster (the catalog is
/// `redis-general-data-types` task 23), or memory and a local file for the
/// stand-alone tool. Every store does one thing: put a record only if the
/// version read with it is still current, so two writers never both win.
///
/// A worker claims a job with a lease: `{owner, epoch, expires}`. Claiming
/// bumps the epoch; every later write the worker makes for the job
/// carries the epoch it claimed with, and a write whose epoch is no longer
/// the record's is refused (the lease was lost to another worker, which
/// may already have moved the checkpoint). A lease left to expire, by a
/// worker that crashed or drained, lets another claim and resume from the
/// checkpoint (Requirement 1.4).
///
/// States:
///
///     pending --claim--> running --done--> done
///        ^                 |  \--error--> failed
///        |               pause  \
///      resume              v     cancel --> cancelled
///        |              paused --cancel--> cancelled
///        +----------------/
///
/// `PAUSE` and `CANCEL` of a running job are requests: the record gets a
/// flag, and the worker, which checks it between batches, makes the move
/// and gives up its lease. A job no worker holds moves at once.

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace kythira {

enum class redis_migration_kind : std::uint8_t {
    rdb_import = 1,
    rdb_export = 2,
    replicate_in = 3,
    replicate_out = 4,
    copy_in = 5,
    copy_out = 6,
    verify = 7,
    /// A Redis Cluster member (task 13): runs until `KYTHIRA.CLUSTER LEAVE`.
    cluster_member = 8,
};

enum class redis_migration_state : std::uint8_t {
    pending = 1,
    running = 2,
    paused = 3,
    done = 4,
    failed = 5,
    cancelled = 6,
};

[[nodiscard]] inline auto redis_migration_kind_name(redis_migration_kind k) -> std::string_view {
    switch (k) {
        case redis_migration_kind::rdb_import:
            return "rdb-import";
        case redis_migration_kind::rdb_export:
            return "rdb-export";
        case redis_migration_kind::replicate_in:
            return "replicate-in";
        case redis_migration_kind::replicate_out:
            return "replicate-out";
        case redis_migration_kind::copy_in:
            return "copy-in";
        case redis_migration_kind::copy_out:
            return "copy-out";
        case redis_migration_kind::verify:
            return "verify";
        case redis_migration_kind::cluster_member:
            return "cluster-member";
    }
    return "unknown";
}

[[nodiscard]] inline auto redis_migration_state_name(redis_migration_state s) -> std::string_view {
    switch (s) {
        case redis_migration_state::pending:
            return "pending";
        case redis_migration_state::running:
            return "running";
        case redis_migration_state::paused:
            return "paused";
        case redis_migration_state::done:
            return "done";
        case redis_migration_state::failed:
            return "failed";
        case redis_migration_state::cancelled:
            return "cancelled";
    }
    return "unknown";
}

[[nodiscard]] inline auto redis_migration_finished(redis_migration_state s) noexcept -> bool {
    return s == redis_migration_state::done || s == redis_migration_state::failed ||
           s == redis_migration_state::cancelled;
}

struct redis_migration_lease {
    std::string _owner;  ///< empty: nobody holds the job
    std::uint64_t _epoch = 0;
    std::uint64_t _expires_ms = 0;

    friend auto operator==(const redis_migration_lease&, const redis_migration_lease&)
        -> bool = default;
};

struct redis_migration_job {
    std::string _id;
    redis_migration_kind _kind = redis_migration_kind::rdb_import;
    /// Endpoints as the operator gave them, never with credentials in them.
    std::string _source;
    std::string _destination;
    /// A reference to credentials held elsewhere (task 8), never a secret.
    std::string _credentials_ref;
    std::map<std::string, std::string> _options;
    redis_migration_state _state = redis_migration_state::pending;
    bool _pause_requested = false;
    bool _cancel_requested = false;
    std::string _error;
    std::string _operator;
    std::uint64_t _created_ms = 0;
    std::uint64_t _updated_ms = 0;
    /// Checkpoint: the source position every earlier key is acknowledged
    /// before, the source database there, and the last key written.
    std::uint64_t _position = 0;
    std::int64_t _db = 0;
    std::string _last_key;
    /// Counts (Requirement 12.1); names as redis_key_writer_counts and the
    /// refusal reasons.
    std::map<std::string, std::uint64_t> _counts;
    /// The first refusals by name: `db key reason detail` per entry.
    std::vector<std::string> _refusals;
    redis_migration_lease _lease;

    friend auto operator==(const redis_migration_job&, const redis_migration_job&)
        -> bool = default;
};

// ---------------------------------------------------------------------------
// Record encoding
// ---------------------------------------------------------------------------

class redis_migration_decode_error : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

namespace redis_migration_detail {

inline constexpr std::uint8_t k_record_version = 1;
/// Bounds a decoder trusts before it allocates.
inline constexpr std::uint64_t k_max_field_bytes = 1U << 20;
inline constexpr std::uint64_t k_max_entries = 1U << 16;

inline void put_u64(std::string& out, std::uint64_t v) {
    for (int i = 0; i < 8; ++i) {
        out.push_back(static_cast<char>((v >> (8 * i)) & 0xffU));
    }
}
inline void put_str(std::string& out, std::string_view s) {
    put_u64(out, s.size());
    out.append(s);
}

class reader {
public:
    explicit reader(std::string_view in) : _in(in) {}
    auto u8() -> std::uint8_t {
        need(1);
        return static_cast<std::uint8_t>(_in[_at++]);
    }
    auto u64() -> std::uint64_t {
        need(8);
        std::uint64_t v = 0;
        for (int i = 0; i < 8; ++i) {
            v |= static_cast<std::uint64_t>(static_cast<std::uint8_t>(_in[_at++])) << (8 * i);
        }
        return v;
    }
    auto str() -> std::string {
        const auto n = u64();
        if (n > k_max_field_bytes) {
            throw redis_migration_decode_error("migration job record: field too long");
        }
        need(static_cast<std::size_t>(n));
        std::string s(_in.substr(_at, static_cast<std::size_t>(n)));
        _at += static_cast<std::size_t>(n);
        return s;
    }
    auto count() -> std::size_t {
        const auto n = u64();
        if (n > k_max_entries || n > _in.size() - _at) {
            throw redis_migration_decode_error("migration job record: too many entries");
        }
        return static_cast<std::size_t>(n);
    }
    [[nodiscard]] auto done() const noexcept -> bool { return _at == _in.size(); }

private:
    void need(std::size_t n) const {
        if (n > _in.size() - _at) {
            throw redis_migration_decode_error("migration job record: truncated");
        }
    }
    std::string_view _in;
    std::size_t _at = 0;
};

}  // namespace redis_migration_detail

[[nodiscard]] inline auto encode_redis_migration_job(const redis_migration_job& j) -> std::string {
    using namespace redis_migration_detail;
    std::string out;
    out.push_back(static_cast<char>(k_record_version));
    put_str(out, j._id);
    out.push_back(static_cast<char>(j._kind));
    put_str(out, j._source);
    put_str(out, j._destination);
    put_str(out, j._credentials_ref);
    put_u64(out, j._options.size());
    for (const auto& [k, v] : j._options) {
        put_str(out, k);
        put_str(out, v);
    }
    out.push_back(static_cast<char>(j._state));
    out.push_back(static_cast<char>((j._pause_requested ? 1 : 0) | (j._cancel_requested ? 2 : 0)));
    put_str(out, j._error);
    put_str(out, j._operator);
    put_u64(out, j._created_ms);
    put_u64(out, j._updated_ms);
    put_u64(out, j._position);
    put_u64(out, static_cast<std::uint64_t>(j._db));
    put_str(out, j._last_key);
    put_u64(out, j._counts.size());
    for (const auto& [k, v] : j._counts) {
        put_str(out, k);
        put_u64(out, v);
    }
    put_u64(out, j._refusals.size());
    for (const auto& r : j._refusals) {
        put_str(out, r);
    }
    put_str(out, j._lease._owner);
    put_u64(out, j._lease._epoch);
    put_u64(out, j._lease._expires_ms);
    return out;
}

/// Throws `redis_migration_decode_error` on anything but a whole record.
[[nodiscard]] inline auto decode_redis_migration_job(std::string_view in) -> redis_migration_job {
    using namespace redis_migration_detail;
    reader r(in);
    if (r.u8() != k_record_version) {
        throw redis_migration_decode_error("migration job record: unknown version");
    }
    redis_migration_job j;
    j._id = r.str();
    const auto kind = r.u8();
    if (kind < 1 || kind > 8) {
        throw redis_migration_decode_error("migration job record: unknown kind");
    }
    j._kind = static_cast<redis_migration_kind>(kind);
    j._source = r.str();
    j._destination = r.str();
    j._credentials_ref = r.str();
    for (auto n = r.count(); n > 0; --n) {
        auto k = r.str();
        j._options[std::move(k)] = r.str();
    }
    const auto state = r.u8();
    if (state < 1 || state > 6) {
        throw redis_migration_decode_error("migration job record: unknown state");
    }
    j._state = static_cast<redis_migration_state>(state);
    const auto flags = r.u8();
    if ((flags & ~3U) != 0) {
        throw redis_migration_decode_error("migration job record: unknown flags");
    }
    j._pause_requested = (flags & 1U) != 0;
    j._cancel_requested = (flags & 2U) != 0;
    j._error = r.str();
    j._operator = r.str();
    j._created_ms = r.u64();
    j._updated_ms = r.u64();
    j._position = r.u64();
    j._db = static_cast<std::int64_t>(r.u64());
    j._last_key = r.str();
    for (auto n = r.count(); n > 0; --n) {
        auto k = r.str();
        j._counts[std::move(k)] = r.u64();
    }
    for (auto n = r.count(); n > 0; --n) {
        j._refusals.push_back(r.str());
    }
    j._lease._owner = r.str();
    j._lease._epoch = r.u64();
    j._lease._expires_ms = r.u64();
    if (!r.done()) {
        throw redis_migration_decode_error("migration job record: trailing bytes");
    }
    return j;
}

// ---------------------------------------------------------------------------
// Stores
// ---------------------------------------------------------------------------

/// A record and the store version it was read at.
struct redis_migration_read {
    redis_migration_job _job;
    std::uint64_t _version = 0;
};

/// Where job records live. `put` writes only if the store is still at
/// `expected` (the version a `get` or `list` answered with; `0` for a job
/// that must not exist yet) and answers whether it did.
class redis_migration_store {
public:
    virtual ~redis_migration_store() = default;
    [[nodiscard]] virtual auto get(const std::string& id)
        -> std::optional<redis_migration_read> = 0;
    [[nodiscard]] virtual auto list() -> std::vector<redis_migration_read> = 0;
    [[nodiscard]] virtual auto put(const redis_migration_job& job, std::uint64_t expected)
        -> bool = 0;
};

/// A store in memory, one version per record (the stand-alone tool, tests,
/// and a front end before its cluster has a catalog; see
/// redis_migration_catalog_store.hpp).
class redis_migration_memory_store final : public redis_migration_store {
public:
    [[nodiscard]] auto get(const std::string& id) -> std::optional<redis_migration_read> override {
        std::lock_guard lock(_mutex);
        auto it = _jobs.find(id);
        if (it == _jobs.end()) {
            return std::nullopt;
        }
        return redis_migration_read{decode_redis_migration_job(it->second.first),
                                    it->second.second};
    }
    [[nodiscard]] auto list() -> std::vector<redis_migration_read> override {
        std::lock_guard lock(_mutex);
        std::vector<redis_migration_read> out;
        out.reserve(_jobs.size());
        for (const auto& [id, rec] : _jobs) {
            out.push_back({decode_redis_migration_job(rec.first), rec.second});
        }
        return out;
    }
    [[nodiscard]] auto put(const redis_migration_job& job, std::uint64_t expected)
        -> bool override {
        std::lock_guard lock(_mutex);
        auto it = _jobs.find(job._id);
        const std::uint64_t current = it == _jobs.end() ? 0 : it->second.second;
        if (current != expected) {
            return false;
        }
        _jobs[job._id] = {encode_redis_migration_job(job), ++_version};
        return true;
    }

private:
    std::mutex _mutex;
    std::map<std::string, std::pair<std::string, std::uint64_t>> _jobs;
    std::uint64_t _version = 0;
};

// ---------------------------------------------------------------------------
// Operations
// ---------------------------------------------------------------------------

/// The lease a worker writes under was taken by another, or the job is
/// gone: stop without writing.
class redis_migration_lease_lost : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

namespace redis_migration_detail {

/// Read, change, put-if-unchanged, retried while other writers win.
/// `change` returns false to write nothing; the result is the record as
/// written or as last read.
template<typename Change>
auto update(redis_migration_store& store, const std::string& id, Change change)
    -> std::optional<redis_migration_job> {
    for (int attempt = 0; attempt < 64; ++attempt) {
        auto read = store.get(id);
        if (!read) {
            return std::nullopt;
        }
        auto job = read->_job;
        if (!change(job)) {
            return job;
        }
        if (store.put(job, read->_version)) {
            return job;
        }
    }
    throw std::runtime_error("migration job '" + id + "': the store kept changing; retry");
}

}  // namespace redis_migration_detail

/// Create a pending job; false when the id is taken.
[[nodiscard]] inline auto redis_migration_create(redis_migration_store& store,
                                                 redis_migration_job job, std::uint64_t now_ms)
    -> bool {
    job._state = redis_migration_state::pending;
    job._created_ms = now_ms;
    job._updated_ms = now_ms;
    job._lease = {};
    return store.put(job, 0);
}

/// Claim a job for `owner` until `now + ttl`: a pending job, or a running
/// one whose lease expired (its worker is gone) or that `owner` already
/// holds. Answers the claimed record (with the new epoch) or `nullopt`.
[[nodiscard]] inline auto redis_migration_claim(redis_migration_store& store, const std::string& id,
                                                const std::string& owner, std::uint64_t now_ms,
                                                std::uint64_t ttl_ms)
    -> std::optional<redis_migration_job> {
    bool claimed = false;
    auto job = redis_migration_detail::update(store, id, [&](redis_migration_job& j) {
        claimed = false;
        const bool free =
            j._lease._owner.empty() || j._lease._expires_ms <= now_ms || j._lease._owner == owner;
        if (!free) {
            return false;
        }
        if (j._state != redis_migration_state::pending &&
            j._state != redis_migration_state::running) {
            return false;
        }
        if (j._cancel_requested) {
            // Nobody may start work the operator cancelled.
            j._state = redis_migration_state::cancelled;
            j._cancel_requested = false;
            j._lease._owner.clear();
            j._updated_ms = now_ms;
            return true;
        }
        if (j._pause_requested) {
            j._state = redis_migration_state::paused;
            j._pause_requested = false;
            j._lease._owner.clear();
            j._updated_ms = now_ms;
            return true;
        }
        j._state = redis_migration_state::running;
        j._lease = {owner, j._lease._epoch + 1, now_ms + ttl_ms};
        j._updated_ms = now_ms;
        claimed = true;
        return true;
    });
    if (!job || !claimed) {
        return std::nullopt;
    }
    return job;
}

/// What a worker learns when it records progress.
enum class redis_migration_signal : std::uint8_t {
    carry_on,
    pause,   ///< the job is now paused and the lease released
    cancel,  ///< the job is now cancelled and the lease released
};

/// Record progress under the lease of `epoch`, renewing it to `now + ttl`;
/// `progress` changes the checkpoint and counts. A pause or cancel request
/// is honoured here: the job moves and the lease is released, after the
/// progress is recorded. Throws `redis_migration_lease_lost`.
template<typename Progress>
auto redis_migration_record(redis_migration_store& store, const std::string& id,
                            std::uint64_t epoch, std::uint64_t now_ms, std::uint64_t ttl_ms,
                            Progress progress) -> redis_migration_signal {
    auto signal = redis_migration_signal::carry_on;
    bool lost = false;
    auto job = redis_migration_detail::update(store, id, [&](redis_migration_job& j) {
        signal = redis_migration_signal::carry_on;
        lost = j._lease._epoch != epoch || j._lease._owner.empty() ||
               j._state != redis_migration_state::running;
        if (lost) {
            return false;
        }
        progress(j);
        j._lease._expires_ms = now_ms + ttl_ms;
        j._updated_ms = now_ms;
        if (j._cancel_requested) {
            j._state = redis_migration_state::cancelled;
            j._cancel_requested = false;
            j._lease._owner.clear();
            signal = redis_migration_signal::cancel;
        } else if (j._pause_requested) {
            j._state = redis_migration_state::paused;
            j._pause_requested = false;
            j._lease._owner.clear();
            signal = redis_migration_signal::pause;
        }
        return true;
    });
    if (!job || lost) {
        throw redis_migration_lease_lost("migration job '" + id + "': lease " +
                                         std::to_string(epoch) + " is no longer held");
    }
    return signal;
}

/// End the job under the lease of `epoch`: `done`, or `failed` with
/// `error`. Throws `redis_migration_lease_lost`.
inline void redis_migration_finish(redis_migration_store& store, const std::string& id,
                                   std::uint64_t epoch, std::uint64_t now_ms,
                                   std::optional<std::string> error) {
    bool lost = false;
    auto job = redis_migration_detail::update(store, id, [&](redis_migration_job& j) {
        lost = j._lease._epoch != epoch || j._lease._owner.empty() ||
               j._state != redis_migration_state::running;
        if (lost) {
            return false;
        }
        j._state = error ? redis_migration_state::failed : redis_migration_state::done;
        j._error = error.value_or("");
        j._lease._owner.clear();
        j._pause_requested = false;
        j._cancel_requested = false;
        j._updated_ms = now_ms;
        return true;
    });
    if (!job || lost) {
        throw redis_migration_lease_lost("migration job '" + id + "': lease " +
                                         std::to_string(epoch) + " is no longer held");
    }
}

/// Give the job up without ending it (a draining worker): it goes back to
/// pending for another worker, checkpoint kept. A lost lease is ignored.
inline void redis_migration_release(redis_migration_store& store, const std::string& id,
                                    std::uint64_t epoch, std::uint64_t now_ms) {
    (void)redis_migration_detail::update(store, id, [&](redis_migration_job& j) {
        if (j._lease._epoch != epoch || j._lease._owner.empty() ||
            j._state != redis_migration_state::running) {
            return false;
        }
        j._state = redis_migration_state::pending;
        j._lease._owner.clear();
        j._updated_ms = now_ms;
        return true;
    });
}

/// The operator's controls (`KYTHIRA.MIGRATE PAUSE|RESUME|CANCEL`). Each
/// answers the record after the change, or an error text Redis-style.
struct redis_migration_control_result {
    std::optional<redis_migration_job> _job;
    std::string _error;  ///< empty on success
    /// The state moved now (not just requested of the worker).
    bool _moved = false;
};

enum class redis_migration_control : std::uint8_t {
    pause,
    resume,
    cancel
};

[[nodiscard]] inline auto redis_migration_apply_control(redis_migration_store& store,
                                                        const std::string& id,
                                                        redis_migration_control op,
                                                        std::uint64_t now_ms)
    -> redis_migration_control_result {
    redis_migration_control_result out;
    auto job = redis_migration_detail::update(store, id, [&](redis_migration_job& j) {
        out._error.clear();
        out._moved = false;
        const bool held = !j._lease._owner.empty() && j._lease._expires_ms > now_ms &&
                          j._state == redis_migration_state::running;
        if (redis_migration_finished(j._state)) {
            out._error = "ERR migration job '" + id + "' is already " +
                         std::string(redis_migration_state_name(j._state));
            return false;
        }
        switch (op) {
            case redis_migration_control::pause:
                if (j._state == redis_migration_state::paused) {
                    return false;
                }
                if (held) {
                    if (j._pause_requested) {
                        return false;
                    }
                    j._pause_requested = true;
                } else {
                    j._state = redis_migration_state::paused;
                    j._lease._owner.clear();
                    out._moved = true;
                }
                break;
            case redis_migration_control::resume:
                if (j._state != redis_migration_state::paused && !j._pause_requested) {
                    out._error = "ERR migration job '" + id + "' is not paused";
                    return false;
                }
                j._pause_requested = false;
                if (j._state == redis_migration_state::paused) {
                    j._state = redis_migration_state::pending;
                    out._moved = true;
                }
                break;
            case redis_migration_control::cancel:
                if (held) {
                    if (j._cancel_requested) {
                        return false;
                    }
                    j._cancel_requested = true;
                } else {
                    j._state = redis_migration_state::cancelled;
                    j._lease._owner.clear();
                    j._pause_requested = false;
                    out._moved = true;
                }
                break;
        }
        j._updated_ms = now_ms;
        return true;
    });
    if (!job) {
        out._error = "ERR no such migration job '" + id + "'";
        return out;
    }
    out._job = std::move(job);
    return out;
}

}  // namespace kythira
