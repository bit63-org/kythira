// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file committed_records.hpp
/// @brief A controller's committed state as keyed records, changed one
///        versioned batch at a time.
///
/// A controller that runs on a Raft group's leader (antikythera's hold
/// volume master, khold_controller) decides first and acts only once the
/// decision is committed. Its host exports the controller's state as
/// records after every call, diffs them against what the group has
/// committed and proposes the difference as one batch. A batch applies
/// only at the version it was diffed against (`stale` otherwise) and moves
/// the version on by one, so a batch computed by a deposed leader can never
/// land on state a later leader has changed.
///
/// This header is the shape both sides share: the batch and the view, the
/// rule that applies one to the other (every replica runs it in log order)
/// and the diff a leader proposes. The encoding and the group that commits
/// batches belong to the module that hosts the controller (the EC2 module's
/// volume group); the controller's own records belong to its module. Keys
/// are short (a prefix letter, '/' and 16 hex digits, or less), values
/// opaque.

#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <utility>
#include <vector>

namespace kythira {

/// Longest record key: a prefix, '/' and 16 hex digits.
inline constexpr std::size_t k_max_record_key = 18;

using record_map = std::map<std::string, std::vector<std::byte>>;

/// One commit of a controller's decisions.
struct record_batch {
    std::uint64_t _base{0};  ///< the committed version the leader diffed against
    std::int64_t _taken{0};  ///< the leader's clock at export, milliseconds
    std::vector<std::pair<std::string, std::vector<std::byte>>> _puts;
    std::vector<std::string> _erases;
};

/// The committed records, as a new leader reads them.
struct record_view {
    std::uint64_t _version{0};  ///< batches applied
    std::int64_t _taken{0};     ///< the clock of the leader that wrote the last batch
    record_map _records;
};

enum class record_status : std::uint8_t {
    ok = 0,
    stale = 1,    ///< `_base` is not the committed version
    invalid = 2,  ///< empty, malformed, a key twice, or an erase of a missing key
};
inline constexpr std::uint8_t k_max_record_status = 2;

/// Applies `b` to `v`: all of it or, refused, none of it. Validity is
/// judged before the version, so a malformed batch is `invalid` whatever
/// it was based on.
[[nodiscard]] inline auto apply_record_batch(record_view& v, const record_batch& b)
    -> record_status {
    if (b._puts.empty() && b._erases.empty()) {
        return record_status::invalid;
    }
    std::set<std::string> seen;
    const auto fresh = [&](const std::string& key) {
        return !key.empty() && key.size() <= k_max_record_key && seen.insert(key).second;
    };
    for (const auto& [key, value] : b._puts) {
        if (!fresh(key)) {
            return record_status::invalid;
        }
    }
    for (const auto& key : b._erases) {
        if (!fresh(key) || !v._records.contains(key)) {
            return record_status::invalid;
        }
    }
    if (b._base != v._version) {
        return record_status::stale;
    }
    for (const auto& [key, value] : b._puts) {
        v._records.insert_or_assign(key, value);
    }
    for (const auto& key : b._erases) {
        v._records.erase(key);
    }
    ++v._version;
    v._taken = b._taken;
    return record_status::ok;
}

/// The batch that turns `committed` into `wanted`, or nothing when they
/// are equal (a call that decided nothing commits nothing).
[[nodiscard]] inline auto diff_records(const record_view& committed, const record_map& wanted,
                                       std::int64_t taken) -> std::optional<record_batch> {
    record_batch b{._base = committed._version, ._taken = taken, ._puts = {}, ._erases = {}};
    for (const auto& [key, value] : wanted) {
        const auto it = committed._records.find(key);
        if (it == committed._records.end() || it->second != value) {
            b._puts.emplace_back(key, value);
        }
    }
    for (const auto& [key, value] : committed._records) {
        if (!wanted.contains(key)) {
            b._erases.push_back(key);
        }
    }
    if (b._puts.empty() && b._erases.empty()) {
        return std::nullopt;
    }
    return b;
}

/// Proposes a batch to the group that holds the records: its apply
/// result, or nothing when the proposal failed or its outcome is unknown.
using record_commit = std::function<std::optional<record_status>(const record_batch&)>;
/// The group's committed records on this node (the leader's state), or
/// nothing when this node cannot serve them.
using record_read = std::function<std::optional<record_view>()>;

}  // namespace kythira
