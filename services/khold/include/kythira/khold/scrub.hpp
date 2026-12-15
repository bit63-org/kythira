// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// Scrub scheduling on one drive (.kiro/specs/khold-block-service/ task 12,
// Requirement 8.4 and design "Failure cases", latent bad block): every
// replica on the drive is read end to end at least once per `period`
// (14 days by default), one replica at a time, paced so that the drive's
// whole set of columns fits the period with room to spare.
//
//   order      the replica whose last full pass is oldest goes next (a new
//              replica counts from when it was added, so a drive full of
//              new replicas does not starve the old ones); a pass, once
//              started, runs to its end before another replica starts.
//   pace       rate = clamp(total column bytes / (period x fill), min_rate,
//              max_rate), handed out in chunks of `chunk_bytes`: after a
//              chunk, the next waits chunk / rate.
//   who reads  the node calls RaftLocalGroup::scrub(range) for each chunk
//              next() hands out and reports it back with done(); a chunk
//              whose group went away is skipped.
//
// Single-threaded: the node's driving thread owns it. Time is passed in.

#include "kythira/khold/block_store.hpp"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <map>
#include <optional>

namespace kythira::khold {

struct ScrubOptions {
    std::chrono::seconds period{std::chrono::hours{24} * 14};
    // Share of the period a full round is planned to take, so a round
    // slowed by restarts or yielding still ends inside it.
    double fill{0.7};
    std::uint64_t min_rate{std::uint64_t{1} << 20U};     // bytes per second
    std::uint64_t max_rate{std::uint64_t{64} << 20U};    // bytes per second
    std::uint64_t chunk_bytes{std::uint64_t{1} << 20U};  // per scrub() call
};

class ScrubScheduler {
public:
    using clock = std::chrono::steady_clock;

    struct Task {
        std::uint64_t group_id{0};
        BlockRange range;
    };

    explicit ScrubScheduler(ScrubOptions options = {}) : _options{options} {}

    // A replica on this drive: `column_blocks` blocks of `block_size`.
    auto add(std::uint64_t group_id, std::uint64_t column_blocks, std::uint32_t block_size,
             clock::time_point now) -> void {
        auto& r = _replicas[group_id];
        r.column_blocks = column_blocks;
        r.block_size = std::max<std::uint32_t>(block_size, 1);
        if (!r.last_pass) {
            r.since = now;
        }
    }
    auto remove(std::uint64_t group_id) -> void {
        _replicas.erase(group_id);
        if (_active == group_id) {
            _active.reset();
        }
    }

    // The next chunk to scrub, if its turn has come.
    [[nodiscard]] auto next(clock::time_point now) -> std::optional<Task> {
        if (_replicas.empty() || now < _next_at) {
            return std::nullopt;
        }
        if (!_active) {
            _active = oldest();
            _replicas.at(*_active).cursor = 0;
        }
        auto& r = _replicas.at(*_active);
        const auto chunk_blocks = std::max<std::uint64_t>(_options.chunk_bytes / r.block_size, 1);
        const auto blocks = std::min(chunk_blocks, r.column_blocks - r.cursor);
        const auto bytes = blocks * r.block_size;
        _next_at = now + std::chrono::duration_cast<clock::duration>(std::chrono::duration<double>(
                             static_cast<double>(bytes) / static_cast<double>(rate())));
        return Task{*_active, {r.cursor, blocks}};
    }

    // `task` was scrubbed (found: blocks that read bad).
    auto done(const Task& task, std::size_t found, clock::time_point now) -> void {
        const auto it = _replicas.find(task.group_id);
        if (it == _replicas.end()) {
            return;
        }
        auto& r = it->second;
        r.found += found;
        r.cursor = std::max(r.cursor, task.range.end());
        if (r.cursor >= r.column_blocks) {
            r.last_pass = now;
            r.cursor = 0;
            ++r.passes;
            if (_active == task.group_id) {
                _active.reset();
            }
        }
    }

    // Bytes per second for the drive's columns to fit the period.
    [[nodiscard]] auto rate() const -> std::uint64_t {
        double bytes = 0;
        for (const auto& [_, r] : _replicas) {
            bytes += static_cast<double>(r.column_blocks) * r.block_size;
        }
        const auto seconds =
            std::max(static_cast<double>(_options.period.count()) * _options.fill, 1.0);
        const auto want = static_cast<std::uint64_t>(bytes / seconds);
        return std::clamp(want, std::max<std::uint64_t>(_options.min_rate, 1),
                          std::max(_options.max_rate, _options.min_rate));
    }

    [[nodiscard]] auto last_pass(std::uint64_t group_id) const -> std::optional<clock::time_point> {
        const auto it = _replicas.find(group_id);
        return it == _replicas.end() ? std::nullopt : it->second.last_pass;
    }
    [[nodiscard]] auto passes(std::uint64_t group_id) const -> std::uint64_t {
        const auto it = _replicas.find(group_id);
        return it == _replicas.end() ? 0 : it->second.passes;
    }
    [[nodiscard]] auto found(std::uint64_t group_id) const -> std::uint64_t {
        const auto it = _replicas.find(group_id);
        return it == _replicas.end() ? 0 : it->second.found;
    }
    [[nodiscard]] auto active() const -> std::optional<std::uint64_t> { return _active; }

private:
    struct Replica {
        std::uint64_t column_blocks{0};
        std::uint32_t block_size{1};
        std::uint64_t cursor{0};
        clock::time_point since{};
        std::optional<clock::time_point> last_pass;
        std::uint64_t passes{0};
        std::uint64_t found{0};
    };

    // Oldest last pass (or time added) first; ties by group ID.
    [[nodiscard]] auto oldest() const -> std::uint64_t {
        std::optional<std::uint64_t> best;
        clock::time_point best_at{};
        for (const auto& [id, r] : _replicas) {
            const auto at = r.last_pass.value_or(r.since);
            if (!best || at < best_at) {
                best = id;
                best_at = at;
            }
        }
        return *best;
    }

    ScrubOptions _options;
    std::map<std::uint64_t, Replica> _replicas;
    std::optional<std::uint64_t> _active;
    clock::time_point _next_at{};
};

}  // namespace kythira::khold
