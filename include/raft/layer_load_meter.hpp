// Copyright (c) 2027 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file layer_load_meter.hpp
/// @brief The load a stateless layer member reports to the layer membership
///        group (.kiro/specs/kinesis-independent-layers/ task 12,
///        Requirement 10.4): requests per second, open streams, bytes served
///        per second and its share of the machine's CPUs, each measured
///        between two samples of the member's own running counters.
///
/// (Redis's `redis_membership::load_meter` is the same meter, written
/// before this header.)

#include <raft/layer_membership.hpp>

#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <fstream>
#include <optional>
#include <sstream>
#include <string>

namespace kythira::layers {

/// The CPU seconds this process has used (user + system), from
/// /proc/self/stat; nullopt where there is no such file.
[[nodiscard]] inline auto process_cpu_seconds() -> std::optional<double> {
    std::ifstream in("/proc/self/stat");
    std::string line;
    if (!in || !std::getline(in, line)) {
        return std::nullopt;
    }
    // The command name is in parentheses and may hold spaces: count fields
    // from the last ')'. utime and stime are fields 14 and 15, so the 12th
    // and 13th after it.
    const auto close = line.rfind(')');
    if (close == std::string::npos) {
        return std::nullopt;
    }
    std::istringstream rest(line.substr(close + 1));
    std::string field;
    double utime = 0;
    double stime = 0;
    for (int i = 1; i <= 13 && rest >> field; ++i) {
        if (i == 12) {
            utime = std::stod(field);
        } else if (i == 13) {
            stime = std::stod(field);
        }
    }
    const auto ticks = ::sysconf(_SC_CLK_TCK);
    if (ticks <= 0) {
        return std::nullopt;
    }
    return (utime + stime) / static_cast<double>(ticks);
}

/// Turns a member's running counters into the rates it reports.
class load_meter {
public:
    struct counters {
        /// Open now (a gauge, reported as it is).
        std::uint64_t open_streams = 0;
        /// Running totals.
        std::uint64_t requests = 0;
        std::uint64_t bytes_out = 0;
        /// CPU seconds used so far, or nullopt where it cannot be read.
        std::optional<double> cpu_seconds;
    };

    /// The load since the previous sample; the first sample has rates of 0.
    [[nodiscard]] auto sample(const counters& now, std::chrono::steady_clock::time_point at)
        -> layer_load {
        layer_load out;
        out.open_streams = now.open_streams;
        if (_last) {
            const auto secs = std::chrono::duration<double>(at - _last_at).count();
            if (secs > 0) {
                out.requests_per_second =
                    static_cast<double>(now.requests - std::min(now.requests, _last->requests)) /
                    secs;
                out.bytes_served_per_second = static_cast<std::uint64_t>(
                    static_cast<double>(now.bytes_out - std::min(now.bytes_out, _last->bytes_out)) /
                    secs);
                if (now.cpu_seconds && _last->cpu_seconds) {
                    const auto cpus = std::max<long>(1, ::sysconf(_SC_NPROCESSORS_ONLN));
                    out.cpu = std::clamp((*now.cpu_seconds - *_last->cpu_seconds) /
                                             (secs * static_cast<double>(cpus)),
                                         0.0, 1.0);
                }
            }
        }
        _last = now;
        _last_at = at;
        return out;
    }

private:
    std::optional<counters> _last;
    std::chrono::steady_clock::time_point _last_at{};
};

}  // namespace kythira::layers
