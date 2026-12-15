// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// The mirror migration's copier (.kiro/specs/khold-block-service/ task 18,
// Requirement 15.3; design "Mirror migration between backends", step 3):
// reads the source volume in chunks and writes each chunk to the target as
// a `hydrate` write, which fills only blocks the guest has not written
// there. A guest write racing the copy therefore wins whichever order the
// two arrive in: written before the copier's read, the copier reads it;
// after, the target's written bit refuses the older bytes.
//
// Progress is a mark: every block below it is on the target. Chunks finish
// out of order, so the mark moves only over a run of finished chunks; the
// controller commits it (Controller::copy_progress) and a copier started
// by a new leader resumes there. Hydrate is idempotent, so re-copying what
// lies past the mark is harmless.
//
// Holes: with `next_allocated`, chunks with no allocated block on the
// source are skipped (an unwritten block reads as zeroes on both sides).
//
// Threading: single-threaded. The Io callbacks may be called from inside
// the Io call or later, but on the thread that calls tick() (post them).

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <utility>
#include <vector>

namespace kythira::khold {

struct CopierIo {
    using ReadDone = std::function<void(std::optional<std::vector<std::byte>>)>;
    using WriteDone = std::function<void(bool ok)>;
    // Reads [lba, lba + blocks) of the source; nullopt: try again later.
    std::function<void(std::uint64_t lba, std::uint32_t blocks, ReadDone)> read;
    // Hydrates the target; false: try again later.
    std::function<void(std::uint64_t lba, std::uint32_t blocks, std::vector<std::byte> data,
                       WriteDone)>
        hydrate;
    // Optional: the source's first allocated block at or after `lba`
    // (nullopt: none left).
    std::function<std::optional<std::uint64_t>(std::uint64_t lba)> next_allocated;
};

struct CopierOptions {
    std::uint32_t chunk_blocks{256};  // 1 MiB of 4 KiB blocks
    std::size_t in_flight{4};
    std::chrono::milliseconds retry{100};
    // Report the mark when it moved this far (and always at the end).
    std::uint64_t progress_every{4096};
};

struct CopierStats {
    std::uint64_t chunks{0};
    std::uint64_t skipped{0};  // chunks with nothing allocated
    std::uint64_t retries{0};
};

class Copier {
public:
    using clock = std::chrono::steady_clock;
    using Progress = std::function<void(std::uint64_t mark)>;
    using Done = std::function<void()>;

    Copier(std::uint64_t capacity_blocks, std::uint64_t from_mark, CopierIo io,
           CopierOptions options, Progress progress, Done done)
        : _capacity{capacity_blocks},
          _mark{std::min(from_mark, capacity_blocks)},
          _cursor{_mark},
          _reported{_mark},
          _io{std::move(io)},
          _options{options},
          _progress{std::move(progress)},
          _done{std::move(done)} {
        if (_options.chunk_blocks == 0) {
            _options.chunk_blocks = 1;
        }
        _options.in_flight = std::max<std::size_t>(_options.in_flight, 1);
    }

    Copier(const Copier&) = delete;
    auto operator=(const Copier&) -> Copier& = delete;
    Copier(Copier&&) = delete;
    auto operator=(Copier&&) -> Copier& = delete;
    ~Copier() { *_alive = false; }

    // Starts chunks up to the in-flight bound and retries failed ones.
    auto tick() -> void {
        const auto now = clock::now();
        while (_busy < _options.in_flight) {
            std::optional<std::uint64_t> lba;
            const auto due =
                std::ranges::find_if(_retry, [&](const auto& kv) { return kv.second <= now; });
            if (due != _retry.end()) {
                lba = due->first;
                _retry.erase(due);
                ++_stats.retries;
            } else if (_cursor < _capacity) {
                lba = _cursor;
                _cursor = std::min(_capacity, _cursor + _options.chunk_blocks);
            } else {
                break;
            }
            start(*lba);
        }
        finish_if_done();
    }

    [[nodiscard]] auto mark() const noexcept -> std::uint64_t { return _mark; }
    [[nodiscard]] auto done() const noexcept -> bool { return _finished; }
    [[nodiscard]] auto stats() const noexcept -> const CopierStats& { return _stats; }

private:
    [[nodiscard]] auto blocks_at(std::uint64_t lba) const -> std::uint32_t {
        return static_cast<std::uint32_t>(
            std::min<std::uint64_t>(_options.chunk_blocks, _capacity - lba));
    }

    auto start(std::uint64_t lba) -> void {
        const auto n = blocks_at(lba);
        if (_io.next_allocated) {
            const auto next = _io.next_allocated(lba);
            if (!next || *next >= lba + n) {
                ++_stats.skipped;
                finished(lba);
                return;
            }
        }
        ++_busy;
        _io.read(lba, n, [this, alive = _alive, lba, n](std::optional<std::vector<std::byte>> d) {
            if (!*alive) {
                return;
            }
            if (!d) {
                failed(lba);
                return;
            }
            _io.hydrate(lba, n, std::move(*d), [this, alive, lba](bool ok) {
                if (!*alive) {
                    return;
                }
                --_busy;
                if (!ok) {
                    _retry.emplace(lba, clock::now() + _options.retry);
                    return;
                }
                ++_stats.chunks;
                finished(lba);
                finish_if_done();
            });
        });
    }

    auto failed(std::uint64_t lba) -> void {
        --_busy;
        _retry.emplace(lba, clock::now() + _options.retry);
    }

    // The mark moves over every finished chunk that starts at it.
    auto finished(std::uint64_t lba) -> void {
        _complete.insert(lba);
        while (!_complete.empty() && *_complete.begin() == _mark) {
            _mark = std::min(_capacity, _mark + blocks_at(_mark));
            _complete.erase(_complete.begin());
        }
        if (_mark - _reported >= _options.progress_every ||
            (_mark == _capacity && _mark != _reported)) {
            _reported = _mark;
            if (_progress) {
                _progress(_mark);
            }
        }
    }

    auto finish_if_done() -> void {
        if (!_finished && _mark == _capacity && _busy == 0) {
            _finished = true;
            if (_done) {
                _done();
            }
        }
    }

    std::uint64_t _capacity;
    std::uint64_t _mark;
    std::uint64_t _cursor;
    std::uint64_t _reported;
    CopierIo _io;
    CopierOptions _options;
    Progress _progress;
    Done _done;
    std::size_t _busy{0};
    bool _finished{false};
    std::multimap<std::uint64_t, clock::time_point> _retry;  // chunk start -> not before
    std::set<std::uint64_t> _complete;                       // finished chunks past the mark
    std::shared_ptr<bool> _alive{std::make_shared<bool>(true)};
    CopierStats _stats;
};

}  // namespace kythira::khold
