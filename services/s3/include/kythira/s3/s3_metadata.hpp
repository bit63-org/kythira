// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file s3_metadata.hpp
/// @brief How the front end reaches the metadata layer
///        (.kiro/specs/s3-compatible-storage/ task 7; design "Strong
///        consistency from the metadata layer").
///
/// `metadata_access` is what the handlers need: propose an index entry
/// and get what applying it produced, and the reads, each answering at or
/// after every write the caller has seen acknowledged (Requirement 7.2).
/// The handlers are templates over it, so the other deployments plug in
/// without touching them: remote and hybrid access are
/// `s3_remote_metadata.hpp` (task 16), and the multi-Raft host's group is
/// one more implementation.
///
/// `local_metadata` is the in-process form: one state machine over a
/// memory engine, entries applied in order under a mutex with the log
/// index counted here. It is what a single node without Raft amounts to,
/// and what the handler tests run against.

#include <kythira/s3/s3_index_state_machine.hpp>

#include <raft/memory_kv_engine.hpp>
#include <raft/persistent_state_machine.hpp>

#include <algorithm>
#include <chrono>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

namespace kythira::s3 {

/// A `metadata_access` call that no metadata node answered (the remote
/// implementation, `s3_remote_metadata.hpp`). The pipeline answers it with
/// `503 ServiceUnavailable`; a worker's pass stops and is tried again.
class metadata_unavailable : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

/// How long a proposal may still be submitted to the index group
/// (Requirement 16.4).
///
/// A proposal that a hop gave up on (a call that timed out, a connection
/// that dropped, an answer lost on the way back) may still be running on
/// the node it reached, and a node that is slow to submit it would put it
/// in the log after every write acknowledged in the meantime: once the
/// caller has retried and gone on, that late entry overwrites the newer
/// ones, and a read after an acknowledged write sees an older version.
/// So every proposal carries a deadline, `budget` after the front end
/// started it, on the front end's wall clock: no node submits it after the
/// deadline, and a caller that does not know whether a hop submitted it
/// reports the failure only once `clock_skew` more has passed, when no
/// node, its clock up to `clock_skew` behind, can still submit it. An entry
/// submitted in time commits in log order, before anything the caller
/// writes next, so only the submission needs the bound, not the commit.
struct proposal_timing {
    std::chrono::milliseconds budget{10'000};
    /// How far apart two nodes' wall clocks may be (the sweeper's
    /// allowance, `chunk_clock_skew_ms`).
    std::chrono::milliseconds clock_skew{chunk_clock_skew_ms};
    /// Wall clock in Unix milliseconds; empty means the system clock.
    std::function<std::uint64_t()> now_ms;

    [[nodiscard]] auto now() const -> std::uint64_t {
        if (now_ms) {
            return now_ms();
        }
        return static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
                                              std::chrono::system_clock::now().time_since_epoch())
                                              .count());
    }

    /// A new proposal's deadline.
    [[nodiscard]] auto deadline() const -> std::uint64_t {
        return now() + static_cast<std::uint64_t>(budget.count());
    }

    /// Whether a proposal with this deadline may no longer be submitted;
    /// 0 is no deadline (a sender that predates them).
    [[nodiscard]] auto expired(std::uint64_t deadline_ms) const -> bool {
        return deadline_ms != 0 && now() > deadline_ms;
    }

    /// Blocks until no node can submit a proposal with this deadline any
    /// more.
    void settle(std::uint64_t deadline_ms) const {
        if (deadline_ms == 0) {
            return;
        }
        const auto until = deadline_ms + static_cast<std::uint64_t>(clock_skew.count());
        for (auto t = now(); t < until; t = now()) {
            std::this_thread::sleep_for(
                std::chrono::milliseconds{std::min<std::uint64_t>(until - t, 50)});
        }
    }
};

/// A `metadata_access` that takes a proposal's deadline from its caller
/// (`proposal_timing`) instead of starting one.
template<typename M>
concept deadline_propose = requires(M& m, const index_command& c, std::uint64_t deadline_ms) {
    { m.propose_by(c, deadline_ms) } -> std::same_as<index_result>;
};

template<typename M>
concept metadata_access =
    requires(M& m, const M& cm, const index_command& c, std::string_view s, std::uint64_t id,
             const std::optional<std::string>& vid, std::size_t n) {
        { m.propose(c) } -> std::same_as<index_result>;
        { cm.bucket(s) } -> std::same_as<std::optional<bucket_descriptor>>;
        { cm.list_buckets(s) } -> std::same_as<std::vector<bucket_descriptor>>;
        { cm.version(id, s, vid) } -> std::same_as<std::optional<object_version>>;
        { cm.list_objects(id, s, s, s, n) } -> std::same_as<object_listing>;
        { cm.list_versions(id, s, s, s, s, n) } -> std::same_as<version_listing>;
        { cm.upload(id, s, s) } -> std::same_as<std::optional<upload_record>>;
        {
            cm.list_uploads(id, s, s, s, n)
        } -> std::same_as<std::pair<std::vector<upload_record>, bool>>;
    };

/// What the change log's consumers need (task 14): read records after
/// their cursor, and the cursor itself, both at the leader. They advance
/// the cursor with `index_command::kind::advance_change_log`.
template<typename M>
concept change_log_access = metadata_access<M> && requires(const M& cm, std::string_view s,
                                                           std::uint64_t n, std::size_t m) {
    { cm.change_cursor(s) } -> std::same_as<std::uint64_t>;
    { cm.read_changes(n, m) } -> std::same_as<std::vector<sequenced_change>>;
};

/// The placement map in the catalog (task 18): what the data path, the
/// sweeper and the placement mover read (`s3_placement_mover.hpp`). New
/// maps are proposed with `index_command::kind::set_placement`.
template<typename M>
concept placement_access = requires(const M& cm) {
    { cm.placement() } -> std::same_as<placement_state>;
};

/// One state machine in process, entries applied in order.
class local_metadata {
public:
    /// `changes`: where the change log keeps its records; none keeps only
    /// its state (`s3_index_state_machine::set_change_log`).
    explicit local_metadata(index_options options = {}, segment_store* changes = nullptr)
        : _sm(options) {
        _sm.set_change_log(changes);
        _sm.open(_engine, key_range{"", std::nullopt});
    }

    auto propose(const index_command& c) -> index_result {
        const std::scoped_lock lock(_mutex);
        return codec::decode_result(_sm.apply(codec::encode(c), ++_index));
    }

    [[nodiscard]] auto bucket(std::string_view name) const -> std::optional<bucket_descriptor> {
        const std::scoped_lock lock(_mutex);
        return _sm.bucket(name);
    }
    [[nodiscard]] auto list_buckets(std::string_view owner) const
        -> std::vector<bucket_descriptor> {
        const std::scoped_lock lock(_mutex);
        return _sm.list_buckets(owner);
    }
    [[nodiscard]] auto version(std::uint64_t bucket_id, std::string_view key,
                               const std::optional<std::string>& version_id) const
        -> std::optional<object_version> {
        const std::scoped_lock lock(_mutex);
        return _sm.version(bucket_id, key, version_id);
    }
    [[nodiscard]] auto list_objects(std::uint64_t bucket_id, std::string_view prefix,
                                    std::string_view delimiter, std::string_view marker,
                                    std::size_t max_keys) const -> object_listing {
        const std::scoped_lock lock(_mutex);
        return _sm.list_objects(bucket_id, prefix, delimiter, marker, max_keys);
    }
    [[nodiscard]] auto list_versions(std::uint64_t bucket_id, std::string_view prefix,
                                     std::string_view delimiter, std::string_view key_marker,
                                     std::string_view version_id_marker, std::size_t max_keys) const
        -> version_listing {
        const std::scoped_lock lock(_mutex);
        return _sm.list_versions(bucket_id, prefix, delimiter, key_marker, version_id_marker,
                                 max_keys);
    }
    [[nodiscard]] auto upload(std::uint64_t bucket_id, std::string_view key,
                              std::string_view upload_id) const -> std::optional<upload_record> {
        const std::scoped_lock lock(_mutex);
        return _sm.upload(bucket_id, key, upload_id);
    }
    [[nodiscard]] auto list_uploads(std::uint64_t bucket_id, std::string_view prefix,
                                    std::string_view key_marker, std::string_view upload_id_marker,
                                    std::size_t max) const
        -> std::pair<std::vector<upload_record>, bool> {
        const std::scoped_lock lock(_mutex);
        return _sm.list_uploads(bucket_id, prefix, key_marker, upload_id_marker, max);
    }

    [[nodiscard]] auto refcount(const chunk_sha& sha) const -> std::optional<refcount_record> {
        const std::scoped_lock lock(_mutex);
        return _sm.refcount(sha);
    }
    [[nodiscard]] auto pending_deletions(std::size_t max) const -> std::vector<chunk_sha> {
        const std::scoped_lock lock(_mutex);
        return _sm.pending_deletions(max);
    }

    [[nodiscard]] auto pending_restores(std::size_t max) const -> std::vector<pending_restore> {
        const std::scoped_lock lock(_mutex);
        return _sm.pending_restores(max);
    }
    [[nodiscard]] auto tier_garbage_list(std::size_t max) const -> std::vector<tier_garbage_entry> {
        const std::scoped_lock lock(_mutex);
        return _sm.tier_garbage_list(max);
    }

    [[nodiscard]] auto placement() const -> placement_state {
        const std::scoped_lock lock(_mutex);
        return _sm.placement();
    }

    [[nodiscard]] auto change_cursor(std::string_view consumer) const -> std::uint64_t {
        const std::scoped_lock lock(_mutex);
        return _sm.change_cursor(consumer);
    }
    [[nodiscard]] auto read_changes(std::uint64_t after, std::size_t max) const
        -> std::vector<sequenced_change> {
        const std::scoped_lock lock(_mutex);
        return _sm.read_changes(after, max);
    }

    /// The state machine, for tests that look underneath.
    [[nodiscard]] auto state_machine() const -> const s3_index_state_machine<>& { return _sm; }

private:
    mutable std::mutex _mutex;
    memory_kv_engine _engine;
    s3_index_state_machine<> _sm;
    std::uint64_t _index = 0;
};

static_assert(metadata_access<local_metadata>);
static_assert(change_log_access<local_metadata>);
static_assert(placement_access<local_metadata>);

}  // namespace kythira::s3
