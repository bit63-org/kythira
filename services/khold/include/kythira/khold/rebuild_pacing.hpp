// Copyright (c) 2027 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// Rebuild and region-copy pacing (.kiro/specs/khold-block-service/ task
// 10; Requirement 10.3: "rate-limited per server and per volume and SHALL
// yield to tenant I/O"; Requirement 13.2: tenant I/O has priority over
// rebuild).
//
// A group leader reconciles suspect ranges one round at a time and paces
// the rounds by the payload they carry (RaftLocalGroup::lead). Two things
// here decide that pace:
//
//   - rebuild_rate_now(): the group's own rate. While the group has served
//     tenant I/O within `quiet` it reconciles at the busy rate, otherwise
//     at the idle one; a group that goes quiet returns to the idle rate
//     once `quiet` has passed. Copier reads and hydrate writes during a
//     migration are not tenant I/O.
//   - RebuildBudget: one per server, shared by every group it hosts, so a
//     server loss that makes many groups rebuild onto one server cannot
//     add up to many times the per-group rate. A token bucket that may go
//     into debt: a round is charged after it is planned (its size is known
//     only then), and the next round on any group waits until the debt is
//     paid back.
//
// Everything is plain arithmetic on the caller's clock, so the tests drive
// time themselves.

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <mutex>
#include <optional>

namespace kythira::khold {

using rebuild_clock = std::chrono::steady_clock;

/// The rate a group reconciles at: `busy` while tenant I/O was served
/// within `quiet` of `now` (never above `idle`), else `idle`. No tenant
/// I/O yet (`last_tenant` empty) is idle.
[[nodiscard]] inline auto rebuild_rate_now(std::uint64_t idle, std::uint64_t busy,
                                           std::optional<rebuild_clock::time_point> last_tenant,
                                           rebuild_clock::duration quiet,
                                           rebuild_clock::time_point now) -> std::uint64_t {
    if (last_tenant && now - *last_tenant < quiet) {
        return std::min(idle, busy);
    }
    return idle;
}

/// A server's rebuild budget: `rate` bytes per second, up to `burst`
/// bytes saved while idle. Thread-safe.
class RebuildBudget {
public:
    RebuildBudget(std::uint64_t rate, std::uint64_t burst)
        : _rate{std::max<std::uint64_t>(rate, 1)},
          _burst{static_cast<double>(burst)},
          _tokens{static_cast<double>(burst)} {}

    /// How long a round must wait before it may start: nothing when the
    /// budget is not in debt.
    [[nodiscard]] auto wait(rebuild_clock::time_point now)
        -> std::optional<rebuild_clock::duration> {
        const std::lock_guard lock{_mu};
        refill(now);
        if (_tokens >= 0) {
            return std::nullopt;
        }
        return std::chrono::duration_cast<rebuild_clock::duration>(
            std::chrono::duration<double>(-_tokens / static_cast<double>(_rate)));
    }

    /// Charge a planned round's payload.
    auto charge(std::uint64_t bytes, rebuild_clock::time_point now) -> void {
        const std::lock_guard lock{_mu};
        refill(now);
        _tokens -= static_cast<double>(bytes);
    }

    [[nodiscard]] auto rate() const -> std::uint64_t { return _rate; }

private:
    auto refill(rebuild_clock::time_point now) -> void {
        if (_last) {
            const auto dt = std::chrono::duration<double>(now - *_last).count();
            if (dt > 0) {
                _tokens = std::min(_burst, _tokens + (dt * static_cast<double>(_rate)));
            }
        }
        if (!_last || now > *_last) {
            _last = now;
        }
    }

    std::mutex _mu;
    std::uint64_t _rate;
    double _burst;
    double _tokens;
    std::optional<rebuild_clock::time_point> _last;
};

}  // namespace kythira::khold
