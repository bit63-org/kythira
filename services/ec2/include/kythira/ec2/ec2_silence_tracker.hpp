// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file ec2_silence_tracker.hpp
/// @brief Brakes on silence-driven actions (`.kiro/specs/ec2-controller-scale/`
///        task 11, Requirement 8): a per-cell rate limit on every action the
///        controller takes because a server went quiet, and mass silence,
///        which stops them all when too many servers go quiet at once.
///
/// A partitioned server and a crashed fleet tier look the same from the
/// data layer; the difference is how many servers go quiet together. The
/// tracker runs on each cell's catalog leader. The fleet layer tells it
/// when a server's link goes quiet (`silent`) and when it is heard again
/// (`heard`); every silence-driven action (hold failover, an instance
/// status change, a khold resync window, declaring a server lost) asks it
/// for a token first (`request`) and waits in its workflow when refused.
///
/// - **Rate limit.** Each cell has a token bucket of `_rate_fraction` of
///   its servers per minute (default 1%, at least one token), refilled
///   continuously. A server's first token covers every action for it until
///   it is heard again, so one silent server never takes several tokens.
/// - **Mass silence.** When more than `_mass_fraction` of the cell's
///   servers (default 5%) went quiet within the last `_window_ms` (default
///   60 s) and are still quiet, the cell enters mass silence: every
///   request is refused, an alarm fires, and the servers whose actions wait
///   are listed. The cell leaves when the servers quiet now, of any age,
///   fall below half the threshold, or when an operator resumes it; after a
///   resume only servers that go quiet later count toward entering again.
/// - **Planned fleet drains** (Requirement 8.3) keep their own
///   reconnection deadline: a server that goes quiet while its cell's
///   drain is open is not counted toward mass silence, and its actions are
///   the drain's to time, so the tracker answers them `planned`.
/// - **A new leader** does not know who went quiet in the last window, so
///   for one window after it starts the tracker answers `warming` (refused)
///   to everything. The brake errs toward doing nothing, which is the
///   safe side: a silence-driven action that waits a minute is late, one
///   taken in a stampede is an outage.
///
/// khold's own rule (act only when group members also lose the server)
/// still applies before any of this; the tracker only ever says no.
///
/// `describe` gives a cell's state, counts and pending servers for describe
/// calls and the admin endpoint (`to_json`), and `metrics` gives the
/// counters as Prometheus text (Requirement 8.4).
///
/// Time is the caller's (`now_ms`), so the tracker is deterministic and
/// tests own the clock. It is not thread-safe; its owner serializes calls.

#include <algorithm>
#include <array>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace kythira::ec2 {

/// What a silence-driven action is, for the pending lists and metrics.
enum class silence_action : std::uint8_t {
    hold_failover,
    instance_status,
    khold_resync,
    declare_lost,
};
inline constexpr std::size_t k_silence_actions = 4;

[[nodiscard]] constexpr auto silence_action_name(silence_action a) -> std::string_view {
    switch (a) {
        case silence_action::hold_failover:
            return "hold_failover";
        case silence_action::instance_status:
            return "instance_status";
        case silence_action::khold_resync:
            return "khold_resync";
        case silence_action::declare_lost:
            return "declare_lost";
    }
    return "unknown";
}

enum class silence_answer : std::uint8_t {
    granted,       ///< go ahead
    rate_limited,  ///< the cell's bucket is empty; ask again later
    mass_silence,  ///< the cell is in mass silence; wait for it to end
    warming,       ///< the tracker started within the last window
    planned,       ///< a planned fleet drain owns this server's timing
    not_silent,    ///< the server is not quiet (heard again, or never reported quiet)
};

[[nodiscard]] constexpr auto silence_answer_name(silence_answer a) -> std::string_view {
    switch (a) {
        case silence_answer::granted:
            return "granted";
        case silence_answer::rate_limited:
            return "rate_limited";
        case silence_answer::mass_silence:
            return "mass_silence";
        case silence_answer::warming:
            return "warming";
        case silence_answer::planned:
            return "planned";
        case silence_answer::not_silent:
            return "not_silent";
    }
    return "unknown";
}

struct silence_config {
    std::int64_t _window_ms = 60'000;
    double _rate_fraction = 0.01;  ///< of the cell's servers, per minute
    double _mass_fraction = 0.05;  ///< of the cell's servers, within the window
    /// Leaves mass silence below this fraction quiet now; default half the
    /// threshold (Requirement 8.2).
    double _exit_fraction = 0.025;
};

enum class cell_silence_state : std::uint8_t {
    normal,
    mass_silence
};

/// A cell's state, for describe calls and the admin endpoint.
struct cell_silence_status {
    std::uint32_t _cell = 0;
    cell_silence_state _state = cell_silence_state::normal;
    std::uint64_t _servers = 0;           ///< the cell's size
    std::uint64_t _silent_now = 0;        ///< quiet, of any age, not drained
    std::uint64_t _silent_in_window = 0;  ///< went quiet within the window, still quiet
    double _tokens = 0;                   ///< left in the bucket
    std::int64_t _entered_ms = 0;         ///< when mass silence began (0: not in it)
    bool _warming = false;
    bool _draining = false;
    std::uint64_t _granted = 0;
    std::uint64_t _refused = 0;
    std::uint64_t _entered = 0;  ///< times mass silence began
    /// Servers whose actions wait, with the actions.
    std::map<std::uint64_t, std::set<silence_action>> _pending{};
};

/// Raised when a cell enters (`true`) or leaves (`false`) mass silence.
using silence_alarm = std::function<void(const cell_silence_status&, bool entered)>;

class silence_tracker {
public:
    explicit silence_tracker(silence_config config = {}, std::int64_t started_ms = 0,
                             silence_alarm alarm = {})
        : _config{config}, _started_ms{started_ms}, _alarm{std::move(alarm)} {}

    /// The cell's server count, from its server groups (enrolled, not
    /// decommissioned). Rates and fractions are of this.
    auto set_cell_size(std::uint32_t cell, std::uint64_t servers, std::int64_t now_ms) -> void {
        auto& c = cell_of(cell, now_ms);
        refill(c, now_ms);
        c._servers = servers;
        evaluate(cell, c, now_ms);
    }

    /// The server's link went quiet (the fleet layer saw it close, or saw
    /// nothing within the heartbeat deadline).
    auto silent(std::uint32_t cell, std::uint64_t server, std::int64_t now_ms) -> void {
        auto& c = cell_of(cell, now_ms);
        if (c._quiet.contains(server)) {
            return;  // the first moment it went quiet is what counts
        }
        c._quiet.emplace(server, quiet{._since_ms = now_ms, ._drained = c._draining});
        evaluate(cell, c, now_ms);
    }

    /// The server was heard again: its token and pending actions go.
    auto heard(std::uint32_t cell, std::uint64_t server, std::int64_t now_ms) -> void {
        auto& c = cell_of(cell, now_ms);
        c._quiet.erase(server);
        c._pending.erase(server);
        c._tokened.erase(server);
        evaluate(cell, c, now_ms);
    }

    /// May a silence-driven action for `server` go ahead now?
    auto request(std::uint32_t cell, std::uint64_t server, silence_action action,
                 std::int64_t now_ms) -> silence_answer {
        auto& c = cell_of(cell, now_ms);
        refill(c, now_ms);
        evaluate(cell, c, now_ms);
        const auto q = c._quiet.find(server);
        const auto answer = [&]() {
            if (q == c._quiet.end()) {
                return silence_answer::not_silent;
            }
            if (q->second._drained) {
                return silence_answer::planned;
            }
            if (c._state == cell_silence_state::mass_silence) {
                return silence_answer::mass_silence;
            }
            if (now_ms - _started_ms < _config._window_ms) {
                return silence_answer::warming;
            }
            if (c._tokened.contains(server)) {
                return silence_answer::granted;
            }
            if (c._tokens < 1.0) {
                return silence_answer::rate_limited;
            }
            c._tokens -= 1.0;
            c._tokened.insert(server);
            return silence_answer::granted;
        }();
        auto& counts = c._answers[static_cast<std::size_t>(action)];
        if (answer == silence_answer::granted) {
            ++counts.first;
            ++c._granted;
            if (const auto p = c._pending.find(server); p != c._pending.end()) {
                p->second.erase(action);
                if (p->second.empty()) {
                    c._pending.erase(p);
                }
            }
        } else if (answer != silence_answer::not_silent && answer != silence_answer::planned) {
            ++counts.second;
            ++c._refused;
            c._pending[server].insert(action);
        }
        return answer;
    }

    /// An operator ends the cell's mass silence. Servers already quiet no
    /// longer count toward entering it again; tokens are still rate limited.
    auto resume(std::uint32_t cell, std::int64_t now_ms) -> bool {
        auto& c = cell_of(cell, now_ms);
        if (c._state != cell_silence_state::mass_silence) {
            return false;
        }
        c._resumed_ms = now_ms;
        leave(cell, c, now_ms);
        return true;
    }

    /// A planned fleet drain of the cell begins or ends (Requirement 8.3).
    auto set_draining(std::uint32_t cell, bool draining, std::int64_t now_ms) -> void {
        auto& c = cell_of(cell, now_ms);
        c._draining = draining;
        if (!draining) {
            // Servers that never came back after the drain become ordinary
            // quiet servers, counted from now: their deadline was the
            // drain's, so the window starts at its end.
            for (auto& [server, q] : c._quiet) {
                if (q._drained) {
                    q = quiet{._since_ms = now_ms, ._drained = false};
                }
            }
        }
        evaluate(cell, c, now_ms);
    }

    [[nodiscard]] auto describe(std::uint32_t cell, std::int64_t now_ms) -> cell_silence_status {
        auto& c = cell_of(cell, now_ms);
        refill(c, now_ms);
        evaluate(cell, c, now_ms);
        return status(cell, c, now_ms);
    }

    [[nodiscard]] auto cells() const -> std::vector<std::uint32_t> {
        std::vector<std::uint32_t> out;
        for (const auto& [id, c] : _cells) {
            out.push_back(id);
        }
        return out;
    }

    /// The tracker's counters, as Prometheus text (Requirement 8.4).
    [[nodiscard]] auto metrics(std::int64_t now_ms) -> std::string {
        std::string out;
        out += "# TYPE kythira_ec2_silence_mass gauge\n";
        out += "# TYPE kythira_ec2_silence_silent_servers gauge\n";
        out += "# TYPE kythira_ec2_silence_pending_servers gauge\n";
        out += "# TYPE kythira_ec2_silence_entered_total counter\n";
        out += "# TYPE kythira_ec2_silence_answers_total counter\n";
        for (const auto id : cells()) {
            const auto s = describe(id, now_ms);
            const auto cell = "cell=\"" + std::to_string(id) + "\"";
            out += "kythira_ec2_silence_mass{" + cell + "} " +
                   (s._state == cell_silence_state::mass_silence ? "1\n" : "0\n");
            out += "kythira_ec2_silence_silent_servers{" + cell + "} " +
                   std::to_string(s._silent_now) + "\n";
            out += "kythira_ec2_silence_pending_servers{" + cell + "} " +
                   std::to_string(s._pending.size()) + "\n";
            out += "kythira_ec2_silence_entered_total{" + cell + "} " + std::to_string(s._entered) +
                   "\n";
            const auto& c = _cells.at(id);
            for (std::size_t a = 0; a < k_silence_actions; ++a) {
                const auto name = silence_action_name(static_cast<silence_action>(a));
                const auto& [granted, refused] = c._answers.at(a);
                out += "kythira_ec2_silence_answers_total{" + cell + ",action=\"" +
                       std::string{name} + "\",answer=\"granted\"} " + std::to_string(granted) +
                       "\n";
                out += "kythira_ec2_silence_answers_total{" + cell + ",action=\"" +
                       std::string{name} + "\",answer=\"refused\"} " + std::to_string(refused) +
                       "\n";
            }
        }
        return out;
    }

private:
    struct quiet {
        std::int64_t _since_ms = 0;
        bool _drained = false;  ///< went quiet during a planned drain
    };

    struct cell_state {
        std::uint64_t _servers = 0;
        cell_silence_state _state = cell_silence_state::normal;
        std::map<std::uint64_t, quiet> _quiet{};
        std::set<std::uint64_t> _tokened{};
        std::map<std::uint64_t, std::set<silence_action>> _pending{};
        double _tokens = 0;
        std::int64_t _refilled_ms = 0;
        std::int64_t _entered_ms = 0;
        std::int64_t _resumed_ms = -1;
        bool _draining = false;
        std::uint64_t _granted = 0;
        std::uint64_t _refused = 0;
        std::uint64_t _entered = 0;
        std::array<std::pair<std::uint64_t, std::uint64_t>, k_silence_actions> _answers{};
    };

    auto cell_of(std::uint32_t cell, std::int64_t now_ms) -> cell_state& {
        auto [it, fresh] = _cells.try_emplace(cell);
        if (fresh) {
            it->second._refilled_ms = now_ms;
        }
        return it->second;
    }

    [[nodiscard]] auto per_minute(const cell_state& c) const -> double {
        return std::max(1.0, std::floor(_config._rate_fraction * static_cast<double>(c._servers)));
    }

    auto refill(cell_state& c, std::int64_t now_ms) -> void {
        const auto cap = per_minute(c);
        const auto dt = static_cast<double>(std::max<std::int64_t>(now_ms - c._refilled_ms, 0));
        c._tokens = std::min(cap, c._tokens + cap * dt / 60'000.0);
        c._refilled_ms = std::max(c._refilled_ms, now_ms);
    }

    [[nodiscard]] auto counts(const cell_state& c, std::int64_t now_ms) const
        -> std::pair<std::uint64_t, std::uint64_t> {
        std::uint64_t now = 0;
        std::uint64_t window = 0;
        for (const auto& [server, q] : c._quiet) {
            if (q._drained) {
                continue;
            }
            ++now;
            if (now_ms - q._since_ms <= _config._window_ms && q._since_ms > c._resumed_ms) {
                ++window;
            }
        }
        return {now, window};
    }

    auto evaluate(std::uint32_t cell, cell_state& c, std::int64_t now_ms) -> void {
        const auto [now, window] = counts(c, now_ms);
        const auto size = static_cast<double>(c._servers);
        if (c._state == cell_silence_state::normal) {
            if (c._servers > 0 && static_cast<double>(window) > _config._mass_fraction * size) {
                c._state = cell_silence_state::mass_silence;
                c._entered_ms = now_ms;
                ++c._entered;
                if (_alarm) {
                    _alarm(status(cell, c, now_ms), true);
                }
            }
        } else if (static_cast<double>(now) < _config._exit_fraction * size) {
            leave(cell, c, now_ms);
        }
    }

    auto leave(std::uint32_t cell, cell_state& c, std::int64_t now_ms) -> void {
        c._state = cell_silence_state::normal;
        c._entered_ms = 0;
        if (_alarm) {
            _alarm(status(cell, c, now_ms), false);
        }
    }

    [[nodiscard]] auto status(std::uint32_t cell, const cell_state& c, std::int64_t now_ms) const
        -> cell_silence_status {
        const auto [now, window] = counts(c, now_ms);
        return {._cell = cell,
                ._state = c._state,
                ._servers = c._servers,
                ._silent_now = now,
                ._silent_in_window = window,
                ._tokens = c._tokens,
                ._entered_ms = c._entered_ms,
                ._warming = now_ms - _started_ms < _config._window_ms,
                ._draining = c._draining,
                ._granted = c._granted,
                ._refused = c._refused,
                ._entered = c._entered,
                ._pending = c._pending};
    }

    silence_config _config;
    std::int64_t _started_ms;
    silence_alarm _alarm;
    std::map<std::uint32_t, cell_state> _cells{};
};

/// A cell's status as JSON, for the admin endpoint and describe calls.
[[nodiscard]] inline auto to_json(const cell_silence_status& s) -> std::string {
    std::string out = "{\"cell\":" + std::to_string(s._cell) + ",\"state\":\"" +
                      (s._state == cell_silence_state::mass_silence ? "mass_silence" : "normal") +
                      "\",\"servers\":" + std::to_string(s._servers) +
                      ",\"silent_now\":" + std::to_string(s._silent_now) +
                      ",\"silent_in_window\":" + std::to_string(s._silent_in_window) +
                      ",\"tokens\":" + std::to_string(static_cast<std::uint64_t>(s._tokens)) +
                      ",\"entered_ms\":" + std::to_string(s._entered_ms) +
                      ",\"warming\":" + (s._warming ? "true" : "false") +
                      ",\"draining\":" + (s._draining ? "true" : "false") +
                      ",\"granted\":" + std::to_string(s._granted) +
                      ",\"refused\":" + std::to_string(s._refused) +
                      ",\"entered\":" + std::to_string(s._entered) + ",\"pending\":[";
    bool first = true;
    for (const auto& [server, actions] : s._pending) {
        out += first ? "" : ",";
        first = false;
        out += "{\"server\":" + std::to_string(server) + ",\"actions\":[";
        bool a1 = true;
        for (const auto a : actions) {
            out += a1 ? "\"" : ",\"";
            a1 = false;
            out += std::string{silence_action_name(a)} + "\"";
        }
        out += "]}";
    }
    out += "]}";
    return out;
}

}  // namespace kythira::ec2
