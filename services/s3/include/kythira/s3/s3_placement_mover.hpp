// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file s3_placement_mover.hpp
/// @brief Following the placement map, and moving chunks when it changes
///        (.kiro/specs/s3-compatible-storage/ task 18, design "Placement";
///        Requirements 15.2-15.4).
///
/// **`placement_view`** is a process's copy of the catalog's
/// `placement_state` (`s3_placement.hpp`). The data path asks it where a
/// chunk is written (the current map) and where a read looks (the current
/// map's nodes, then the old map's while a move is under way). It reads the
/// catalog again once its copy is `refresh_ms` old; one caller fetches while
/// the others keep using the copy they have, and a failed fetch keeps the
/// old copy (the read that needs the catalog for the object's version fails
/// on its own). Before it has ever read the catalog a failed fetch throws,
/// which the pipeline answers with 503. Epochs never go back: an answer
/// older than the copy is ignored.
///
/// **`placement_mover`** is the leader's worker for the map. Each `run()`:
///
/// 1. reads the map from the catalog (a leader read);
/// 2. if the catalog has never been given a map (epoch 0) and this node
///    was configured with a layout (`initial`) that differs from the
///    default, proposes it (`set_placement`, compared against the epoch
///    just read), which starts a move;
/// 3. runs one sweeper pass (`s3_sweeps.hpp`) pinned to the map it read, so
///    every live chunk is copied to the nodes of the current map, verified,
///    and its copies elsewhere are released;
/// 4. ends the move (`finish_placement_move`) after a pass that found every
///    live chunk placed.
///
/// **When releasing is safe.** Front ends read by their own view, which may
/// be up to a refresh interval old. A copy on an old node is released only
/// once every view has seen the move, `settle_ms` after the map was set
/// (`placement_state::set_ms`); until then the pass copies but keeps. The
/// move ends only after a pass that began once `settle_ms`, the longest
/// write (`max_write_ms`) and the clock allowance had passed since the map
/// was set: a front end that wrote under the old map has committed or been
/// refused by then, so its chunks were in the index for that pass to see.
/// Only a node that has the chunk on every node of the new map, each
/// confirmed by a verified read or written this pass, releases a copy, so a
/// pass under a stale map (a leader that lost its lease mid-pass) can only
/// copy chunks back to nodes they were leaving; the next pass moves them
/// again.
///
/// A configured layout (`KYTHIRA_S3_PLACEMENT` and the blob pool settings,
/// `s3_node_config.hpp`) is a new cluster's first layout only. Once the
/// catalog holds a map, it changes only through the `placement` admin call
/// (`s3_migration.hpp`, task 19), which proposes the new map itself; the
/// mover then carries out the move. Settings therefore never fight an
/// operator's change, and metadata nodes configured differently cannot
/// take turns setting their layouts as leadership moves.

#include <kythira/s3/s3_index_state_machine.hpp>
#include <kythira/s3/s3_metadata.hpp>
#include <kythira/s3/s3_placement.hpp>
#include <kythira/s3/s3_sweeps.hpp>

#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace kythira::s3 {

namespace detail {

[[nodiscard]] inline auto system_ms() -> std::uint64_t {
    return static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
                                          std::chrono::system_clock::now().time_since_epoch())
                                          .count());
}

}  // namespace detail

/// A process's copy of the catalog's placement map.
class placement_view {
public:
    using fetch_fn = std::function<placement_state()>;
    /// The owning group's metadata nodes now, for the co-located rule:
    /// they change when a member joins or is evacuated (task 19).
    using replicas_fn = std::function<std::vector<std::string>()>;

    /// `fetch` reads the catalog; `replicas` names the owning group's
    /// metadata nodes, read again with the catalog. `clock` (ms) is for
    /// tests.
    placement_view(fetch_fn fetch, replicas_fn replicas, std::uint64_t refresh_ms = 5000,
                   std::function<std::uint64_t()> clock = {})
        : _fetch(std::move(fetch)),
          _replicas_now(std::move(replicas)),
          _refresh_ms(refresh_ms),
          _clock(std::move(clock)) {
        if (!_fetch || !_replicas_now) {
            throw std::invalid_argument(
                "s3 placement view: needs a way to read the catalog and the replicas");
        }
    }

    /// A fixed set of replicas.
    placement_view(fetch_fn fetch, std::vector<std::string> replicas,
                   std::uint64_t refresh_ms = 5000, std::function<std::uint64_t()> clock = {})
        : placement_view(
              std::move(fetch), [r = std::move(replicas)] { return r; }, refresh_ms,
              std::move(clock)) {}

    /// The map, read again when the copy is `refresh_ms` old.
    [[nodiscard]] auto state() -> placement_state { return get(false).first; }

    /// The map, read now. Throws what the catalog read throws.
    auto refresh() -> placement_state { return get(true).first; }

    /// Where a chunk is written: the current map.
    [[nodiscard]] auto write_placement(const chunk_sha& sha) -> chunk_placement {
        const auto [st, replicas] = get(false);
        return place(st.current, sha, replicas);
    }

    /// Where a read looks: the current map's nodes, then the old map's.
    [[nodiscard]] auto read_placement(const chunk_sha& sha) -> chunk_placement {
        const auto [st, replicas] = get(false);
        return read_nodes(st, sha, replicas);
    }

    [[nodiscard]] auto writes() -> placement_fn {
        return [this](const chunk_sha& sha) { return write_placement(sha); };
    }
    [[nodiscard]] auto reads() -> placement_fn {
        return [this](const chunk_sha& sha) { return read_placement(sha); };
    }

    /// The replicas as last read (what the co-located rule places on).
    [[nodiscard]] auto replicas() -> std::vector<std::string> { return get(false).second; }
    [[nodiscard]] auto refresh_ms() const noexcept -> std::uint64_t { return _refresh_ms; }

private:
    [[nodiscard]] auto now() const -> std::uint64_t {
        return _clock ? _clock() : detail::system_ms();
    }

    auto get(bool force) -> std::pair<placement_state, std::vector<std::string>> {
        std::unique_lock lock(_mutex);
        for (;;) {
            const bool fresh = _have && now() < _fetched_ms + _refresh_ms;
            if (_have && !force && (fresh || _fetching)) {
                return {_state, _replicas};
            }
            if (!_fetching) {
                break;
            }
            _done.wait(lock);
        }
        _fetching = true;
        lock.unlock();
        std::optional<placement_state> got;
        std::vector<std::string> replicas;
        std::exception_ptr failure;
        try {
            got = _fetch();
            replicas = _replicas_now();
        } catch (...) {
            got.reset();
            failure = std::current_exception();
        }
        lock.lock();
        _fetching = false;
        _done.notify_all();
        if (!got) {
            if (_have && !force) {
                _fetched_ms = now();  // try again a refresh interval later
                return {_state, _replicas};
            }
            std::rethrow_exception(failure);
        }
        if (!_have || got->current.epoch >= _state.current.epoch) {
            _state = std::move(*got);
            _have = true;
        }
        if (!replicas.empty()) {
            _replicas = std::move(replicas);
        }
        _fetched_ms = now();
        return {_state, _replicas};
    }

    fetch_fn _fetch;
    replicas_fn _replicas_now;
    std::uint64_t _refresh_ms;
    std::function<std::uint64_t()> _clock;

    std::mutex _mutex;
    std::condition_variable _done;
    placement_state _state;
    std::vector<std::string> _replicas;
    bool _have = false;
    bool _fetching = false;
    std::uint64_t _fetched_ms = 0;
};

struct placement_mover_options {
    /// The layout this node was configured with, proposed only while the
    /// catalog has never been given a map; none leaves the catalog alone.
    std::optional<placement_map> initial;
    /// How long after a map is set every view has seen it: at least the
    /// longest `placement_view` refresh interval, plus the clock allowance.
    std::uint64_t settle_ms = std::uint64_t{2} * 5000 + chunk_clock_skew_ms;
    /// The front end's `service_options::max_write_ms`.
    std::uint64_t max_write_ms = std::uint64_t{15} * 60 * 1000;
    /// The clock (ms), for tests.
    std::function<std::uint64_t()> clock;
};

/// What one `run()` did.
struct placement_move_report {
    /// The epoch after the run, and whether a move is still under way.
    std::uint64_t epoch = 0;
    bool moving = false;
    /// This run proposed the configured first layout (a move began).
    bool proposed = false;
    /// This run ended the move.
    bool finished = false;
    /// Copies outside the placement may be released yet (settled).
    bool releasing = false;
    /// Why a proposal was refused (another map, a move under way).
    std::string refused;
    /// The map's rule and the replicas the pass placed co-located chunks
    /// on, so a replica's evacuation can wait for its chunks (task 19).
    placement_rule rule = placement_rule::co_located;
    std::vector<std::string> replicas;
    sweep_report sweep;
};

template<typename M>
requires chunk_metadata_access<M> && placement_access<M>
class placement_mover {
public:
    placement_mover(M& meta, chunk_sweeper<M>& sweeper, placement_view& view,
                    placement_mover_options options = {})
        : _meta(meta), _sweeper(sweeper), _view(view), _options(std::move(options)) {
        if (_options.initial) {
            validate(*_options.initial);
        }
    }

    auto run() -> placement_move_report {
        placement_move_report r;
        auto st = _view.refresh();
        if (_options.initial && st.current.epoch == 0 && !st.moving() &&
            !same_layout(*_options.initial, st.current)) {
            index_command c;
            c.op = index_command::kind::set_placement;
            c.document = codec::encode_placement_map(*_options.initial);
            c.change_seq = st.current.epoch;
            c.now_ms = now();
            const auto res = _meta.propose(c);
            if (res.ok()) {
                r.proposed = true;
            } else {
                r.refused = res.message;
            }
            st = _view.refresh();
        }
        const auto start = now();
        const bool settled = !st.moving() || start >= st.set_ms + _options.settle_ms;
        r.releasing = settled;
        // The pass keeps to the map and replicas read above, whatever a
        // refresh brings.
        r.rule = st.current.rule;
        r.replicas = _view.replicas();
        const placement_fn pinned = [&st, &replicas = r.replicas](const chunk_sha& sha) {
            return place(st.current, sha, replicas);
        };
        r.sweep = _sweeper.sweep(pinned, settled);
        const bool writes_done =
            start >= st.set_ms + _options.settle_ms + _options.max_write_ms + chunk_clock_skew_ms;
        if (st.moving() && settled && writes_done && r.sweep.placed()) {
            index_command c;
            c.op = index_command::kind::finish_placement_move;
            c.change_seq = st.current.epoch;
            c.now_ms = now();
            if (_meta.propose(c).ok()) {
                r.finished = true;
            }
            st = _view.refresh();
        }
        r.epoch = st.current.epoch;
        r.moving = st.moving();
        return r;
    }

    [[nodiscard]] auto options() const noexcept -> const placement_mover_options& {
        return _options;
    }

private:
    [[nodiscard]] auto now() const -> std::uint64_t {
        return _options.clock ? _options.clock() : detail::system_ms();
    }

    M& _meta;
    chunk_sweeper<M>& _sweeper;
    placement_view& _view;
    placement_mover_options _options;
};

}  // namespace kythira::s3
