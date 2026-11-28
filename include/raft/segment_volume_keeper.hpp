// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file segment_volume_keeper.hpp
/// @brief Moving volumes off lost segment nodes: the replacement half of a
///        service's volume keeper (.kiro/specs/kinesis-independent-layers/
///        task 10, .kiro/specs/dynamodb-independent-layers/ task 6).
///
/// A service that keeps its data replicas' segments in volumes on segment
/// nodes records each replica's assignment in its own catalog and runs a
/// keeper on the catalog leader. Where the record lives and how a change
/// commits is the service's; when a volume must move, and where to, is the
/// same for every service and is here:
///
/// - Each pass asks every listed segment node for its room
///   (`segment_space_probe`). One that has not answered for
///   `replace_after_ms`, measured from the first silence this keeper saw,
///   is lost.
/// - Each volume on a lost segment node, or on one the settings no longer
///   list, moves to a segment node that answers and holds none of the
///   other replicas' volumes, at the next epoch (`replace_volume`). The
///   caller's `commit` makes it so by an epoch compare-and-set, so keepers
///   racing each other move a volume once.
/// - A record naming `k_local_volume` (a replica whose segments a store
///   move took back to its own disk) has no volume to lose.
///
/// A keeper that stops leading calls `forget`: whoever leads next starts
/// its own clocks, since a silence seen here proves nothing to it.

#include <raft/segment_volume_placement.hpp>

#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace kythira {

/// A segment node's `{capacity, available}` bytes, or nullopt when it does
/// not answer.
using segment_space_probe =
    std::function<std::optional<std::pair<std::uint64_t, std::uint64_t>>(const segment_node_info&)>;

/// The `_segment_node` (and `_volume`) of a record whose replica keeps its
/// segments on its own disk. `@` cannot start a segment node id
/// (`parse_segment_nodes`).
inline constexpr std::string_view k_local_volume = "@local";

/// What one replacement pass did.
struct volume_replacement_pass {
    /// Volumes moved off a lost (or unlisted) segment node.
    std::size_t _replaced = 0;
    /// Volumes on a lost segment node with nowhere to go.
    std::size_t _unplaceable = 0;
    /// Moves whose commit failed (no leader, timeout, a rival won).
    std::size_t _failures = 0;
    /// The segment nodes that answered, with the room they reported.
    std::vector<segment_node_info> _answering;
};

class volume_replacer {
public:
    /// Commits `next` in place of a record at `expected_epoch`; whether it
    /// committed.
    using commit_fn = std::function<bool(const volume_assignment& next, std::uint64_t expected)>;

    volume_replacer(std::vector<segment_node_info> nodes, std::int64_t replace_after_ms,
                    segment_space_probe probe)
        : _nodes(std::move(nodes)), _replace_after_ms(replace_after_ms), _probe(std::move(probe)) {}

    /// One pass over `current`, every record the catalog holds.
    auto pass(std::int64_t now_ms, std::vector<volume_assignment> current, const commit_fn& commit)
        -> volume_replacement_pass {
        volume_replacement_pass out;
        std::set<std::string> lost;
        for (const auto& n : _nodes) {
            if (auto space = _probe ? _probe(n) : std::nullopt) {
                _silent_since.erase(n._id);
                auto ranked = n;
                ranked._capacity_bytes = space->first;
                ranked._available_bytes = space->second;
                out._answering.push_back(std::move(ranked));
                continue;
            }
            const auto [it, first] = _silent_since.try_emplace(n._id, now_ms);
            if (now_ms - it->second >= _replace_after_ms) {
                lost.insert(n._id);
            }
        }
        // `current` follows each move, so two volumes leaving one lost node
        // in the same pass never land on the same segment node.
        for (auto& a : current) {
            if (a._segment_node == k_local_volume) {
                continue;
            }
            const bool listed = segment_node_of(_nodes, a._segment_node).has_value();
            if (listed && !lost.contains(a._segment_node)) {
                continue;
            }
            std::vector<volume_assignment> peers;
            for (const auto& p : current) {
                if (p._replica != a._replica) {
                    peers.push_back(p);
                }
            }
            auto next = replace_volume(a, peers, out._answering);
            if (!next) {
                ++out._unplaceable;
                continue;
            }
            if (commit(*next, a._epoch)) {
                a = *next;
                ++out._replaced;
            } else {
                ++out._failures;
            }
        }
        return out;
    }

    /// This keeper stopped leading: its silences mean nothing to the next.
    void forget() { _silent_since.clear(); }

    [[nodiscard]] auto nodes() const -> const std::vector<segment_node_info>& { return _nodes; }

private:
    std::vector<segment_node_info> _nodes;
    std::int64_t _replace_after_ms;
    segment_space_probe _probe;
    /// When each silent segment node was first seen silent, by this keeper.
    std::map<std::string, std::int64_t> _silent_since;
};

}  // namespace kythira
