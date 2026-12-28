// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file redis_migration_catalog_store.hpp
/// Migration job records in the catalog group's migration section
/// (.kiro/specs/redis-migration-tooling/ task 2 follow-up, Requirement
/// 11.3: "job state SHALL live in the catalog group, so any worker can take
/// over a job").
///
/// One catalog entry per job, named by the job id:
///
///     u8 1 (entry format), varint written-at, bytes job record
///
/// `written-at` is the catalog version the entry was written at. It is the
/// record's version for `redis_migration_store::put`: the catalog's own
/// version moves with every change to any entry (users, settings, other
/// jobs), so comparing it would make every job's writers collide with each
/// other's progress. A put reads the entry, compares its `written-at` with
/// the caller's, and proposes the new entry with the batch expecting the
/// catalog version it read, so nothing can slip in between; a batch that
/// lost to any other change re-reads (after refreshing to the version the
/// leader answered) and tries again, and answers false only once the job's
/// own entry moved. Catalog versions never repeat, so a job that was pruned
/// and created again under the same id never matches an old reader.
///
/// Before the cluster has a catalog (format level below 4) and for jobs
/// created before it did, records stay in a memory store on this front
/// end, as they did before the catalog backing: a job lives in exactly one
/// of the two, the memory store first.
///
/// Finished jobs (done, failed, cancelled) are pruned when a job is
/// created: those finished more than `k_redis_migration_keep_ms` ago, and
/// all but the newest `k_redis_migration_keep_finished`. The catalog is
/// shipped whole to every front end, so it has to stay small.

#include <kythira/redis/redis_catalog.hpp>
#include <kythira/redis/redis_catalog_access.hpp>
#include <kythira/redis/redis_migration_job.hpp>

#include <algorithm>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

namespace kythira {

/// How long a finished job's record is kept (7 days).
inline constexpr std::uint64_t k_redis_migration_keep_ms = 7ULL * 24 * 60 * 60 * 1000;
/// The most finished jobs kept.
inline constexpr std::size_t k_redis_migration_keep_finished = 100;

/// One job's catalog entry, decoded.
struct redis_migration_catalog_entry {
    std::uint64_t _written_at = 0;
    std::string _record;
};

[[nodiscard]] inline auto redis_migration_catalog_encode(std::uint64_t written_at,
                                                         const redis_migration_job& job)
    -> std::string {
    std::string out;
    out.push_back('\1');
    redis_catalog::detail::put_varint(out, written_at);
    redis_catalog::detail::put_bytes(out, encode_redis_migration_job(job));
    return out;
}

/// nullopt for bytes this build does not read.
[[nodiscard]] inline auto redis_migration_catalog_decode(std::string_view in)
    -> std::optional<redis_migration_catalog_entry> {
    redis_catalog::detail::reader r(in);
    const auto format = r.byte();
    if (!format || *format != 1) {
        return std::nullopt;
    }
    auto at = r.varint();
    auto record = r.bytes();
    if (!at || !record || !r.done()) {
        return std::nullopt;
    }
    return redis_migration_catalog_entry{*at, std::move(*record)};
}

/// The job ids a create at `now_ms` prunes from `jobs` (id, record):
/// finished jobs older than the keep time, then the oldest finished ones
/// beyond the keep count. Entries that do not decode are left alone.
[[nodiscard]] inline auto redis_migration_prune(
    const std::vector<std::pair<std::string, std::string>>& jobs, std::uint64_t now_ms,
    std::uint64_t keep_ms = k_redis_migration_keep_ms,
    std::size_t keep_finished = k_redis_migration_keep_finished) -> std::vector<std::string> {
    struct finished {
        std::uint64_t _updated_ms;
        std::string _id;
    };
    std::vector<finished> kept;
    std::vector<std::string> out;
    for (const auto& [id, value] : jobs) {
        auto entry = redis_migration_catalog_decode(value);
        if (!entry) {
            continue;
        }
        redis_migration_job job;
        try {
            job = decode_redis_migration_job(entry->_record);
        } catch (const std::exception&) {
            continue;
        }
        if (!redis_migration_finished(job._state)) {
            continue;
        }
        if (job._updated_ms + keep_ms < now_ms) {
            out.push_back(id);
        } else {
            kept.push_back({job._updated_ms, id});
        }
    }
    if (kept.size() > keep_finished) {
        std::ranges::sort(kept, [](const finished& a, const finished& b) {
            return a._updated_ms != b._updated_ms ? a._updated_ms > b._updated_ms : a._id > b._id;
        });
        for (std::size_t i = keep_finished; i < kept.size(); ++i) {
            out.push_back(kept[i]._id);
        }
    }
    return out;
}

/// The job store of a cluster: the catalog's migration section, with a
/// memory store before there is a catalog. Thread-safe as its hooks are.
class redis_migration_catalog_store final : public redis_migration_store {
public:
    struct hooks {
        /// The catalog, no older than the caller's allowance; nullopt when
        /// the cluster has none (yet).
        std::function<std::optional<redis_catalog::state>()> _read;
        /// Bring this node's copy to at least the version.
        std::function<void(std::uint64_t)> _refresh;
        /// Propose a batch on the leader: its outcome or an error line.
        std::function<std::variant<redis_catalog::write_outcome, std::string>(
            const redis_catalog::batch&)>
            _write;
        /// The clock prunes go by.
        std::function<std::uint64_t()> _now_ms;
        /// Whether the cluster is known to have no catalog at all (every
        /// data node holds no replica). Unset: a failed first read is
        /// taken to mean no catalog, as before.
        std::function<bool()> _absent;
    };

    explicit redis_migration_catalog_store(hooks h,
                                           std::shared_ptr<redis_migration_store> before =
                                               std::make_shared<redis_migration_memory_store>())
        : _hooks(std::move(h)), _before(std::move(before)) {}

    [[nodiscard]] auto get(const std::string& id) -> std::optional<redis_migration_read> override {
        if (auto r = _before->get(id)) {
            return r;
        }
        auto st = read();
        if (!st) {
            return std::nullopt;
        }
        auto value = st->get(redis_catalog::section::migration, id);
        if (!value) {
            return std::nullopt;
        }
        auto entry = redis_migration_catalog_decode(*value);
        if (!entry) {
            throw redis_migration_decode_error("catalog entry for job '" + id +
                                               "' is not one this build reads");
        }
        return redis_migration_read{decode_redis_migration_job(entry->_record), entry->_written_at};
    }

    /// Every job: this front end's pre-catalog ones, then the catalog's.
    /// An entry this build cannot read is left out (a newer build's job
    /// must not stop every other job from being listed).
    [[nodiscard]] auto list() -> std::vector<redis_migration_read> override {
        auto out = _before->list();
        std::set<std::string> seen;
        for (const auto& r : out) {
            seen.insert(r._job._id);
        }
        auto st = read();
        if (!st) {
            return out;
        }
        for (const auto& [id, value] : st->list(redis_catalog::section::migration)) {
            if (seen.contains(id)) {
                continue;
            }
            auto entry = redis_migration_catalog_decode(value);
            if (!entry) {
                continue;
            }
            try {
                out.push_back({decode_redis_migration_job(entry->_record), entry->_written_at});
            } catch (const redis_migration_decode_error&) {
            }
        }
        return out;
    }

    /// @throws std::runtime_error when the catalog could not take the write
    ///         (no leader, or the write timed out: it may still apply, and
    ///         the next read shows whether it did).
    [[nodiscard]] auto put(const redis_migration_job& job, std::uint64_t expected)
        -> bool override {
        if (_before->get(job._id)) {
            return _before->put(job, expected);
        }
        for (int attempt = 0; attempt < k_attempts; ++attempt) {
            auto st = read();
            if (!st) {
                // A new job goes to memory only where the cluster has no
                // catalog. Where it has one this node cannot read yet (it
                // just started, or the catalog was just founded), a job
                // kept here would be seen by no other node: no gateway
                // takes a member over when this one dies, and the others
                // serve the member's slots as plain Kythira.
                if (_hooks._absent && !_hooks._absent()) {
                    throw std::runtime_error("the catalog cannot be read yet; retry");
                }
                return _before->put(job, expected);
            }
            std::uint64_t current = 0;
            if (auto value = st->get(redis_catalog::section::migration, job._id)) {
                auto entry = redis_migration_catalog_decode(*value);
                if (!entry) {
                    return false;  // never overwrite what this build cannot read
                }
                current = entry->_written_at;
            }
            if (current != expected) {
                return false;
            }
            redis_catalog::batch b;
            b._expect = st->_version;
            // The version this batch makes, if it applies.
            b._ops.emplace_back(
                redis_catalog::put_op{redis_catalog::section::migration, job._id,
                                      redis_migration_catalog_encode(st->_version + 1, job)});
            if (expected == 0) {
                const auto now = _hooks._now_ms ? _hooks._now_ms() : job._created_ms;
                for (auto& id :
                     redis_migration_prune(st->list(redis_catalog::section::migration), now)) {
                    b._ops.emplace_back(
                        redis_catalog::delete_op{redis_catalog::section::migration, std::move(id)});
                }
            }
            auto w = _hooks._write(b);
            if (const auto* err = std::get_if<std::string>(&w)) {
                throw std::runtime_error(*err);
            }
            const auto& result = std::get<redis_catalog::write_outcome>(w)._result;
            switch (result._status) {
                case redis_catalog::apply_status::changed:
                case redis_catalog::apply_status::unchanged:
                    return true;
                case redis_catalog::apply_status::conflict:
                    // Something else changed the catalog: catch up and look
                    // again at this job's own entry.
                    if (_hooks._refresh) {
                        _hooks._refresh(result._version);
                    }
                    continue;
                case redis_catalog::apply_status::malformed:
                    throw std::runtime_error("the catalog refused the job record as malformed");
            }
        }
        throw std::runtime_error("the catalog kept changing under job '" + job._id + "'; retry");
    }

private:
    /// The catalog; nullopt only while this store has never read one.
    /// Once it has, no catalog means it cannot be reached now, not that
    /// the cluster has none: answering from the memory store then would
    /// list no job (no gateway claims a member whose holder died, MEMBERS
    /// says there is none, and a gateway told "no member elsewhere"
    /// serves the member's slots itself) and would put a job's record
    /// where no other node reads it.
    ///
    /// @throws std::runtime_error when a catalog was read before and none
    ///         can be read now.
    auto read() -> std::optional<redis_catalog::state> {
        auto st = _hooks._read();
        if (st) {
            _seen.store(true);
        } else if (_seen.load()) {
            throw std::runtime_error("the catalog cannot be read now; retry");
        }
        return st;
    }

    static constexpr int k_attempts = 32;
    hooks _hooks;
    std::shared_ptr<redis_migration_store> _before;
    std::atomic<bool> _seen{false};
};

}  // namespace kythira
