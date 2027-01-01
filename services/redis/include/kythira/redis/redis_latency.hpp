// Copyright (c) 2027 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file redis_latency.hpp
/// @brief The latency monitor behind `LATENCY LATEST|HISTORY|RESET|GRAPH|
///        DOCTOR|HISTOGRAM` (.kiro/specs/redis-general-data-types/ task 45,
///        Requirement 45.6), ported by algorithm from Redis 7's latency.c
///        and sparkline.c.
///
/// A front end records one sample per command slower than the
/// `latency-monitor-threshold` (milliseconds; 0, the default, turns the
/// monitor off, as in Redis): event `command` for commands Redis does not
/// flag `fast`, `fast-command` for the rest. Each event keeps Redis's 160
/// one-second slots, the worst latency of each second. The events Redis
/// records for its own fork, AOF and eviction work do not exist here
/// (durability is the Raft log), so the doctor's advice covers only the
/// two command events.
///
/// `LATENCY HISTOGRAM` reads each command's power-of-two microsecond
/// buckets (`histogram`, below): Redis's HDR histogram reported with its
/// log iterator from 1 µs doubling, so the buckets and their cumulative
/// counts have the same shape.

#include <algorithm>
#include <array>
#include <atomic>
#include <bit>
#include <cctype>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <map>
#include <mutex>
#include <string>
#include <string_view>
#include <vector>

namespace kythira::redis_latency {

/// Samples kept per event (LATENCY_TS_LEN).
inline constexpr std::size_t k_samples = 160;

struct sample {
    std::int64_t _time = 0;      ///< unix seconds; 0: an unused slot
    std::uint32_t _latency = 0;  ///< milliseconds
};

/// One event's samples (latencyTimeSeries).
struct series {
    std::size_t _idx = 0;
    std::uint32_t _max = 0;
    std::array<sample, k_samples> _samples{};

    /// latencyAddSample: one slot per second, the worst of that second.
    auto add(std::int64_t now, std::uint32_t latency) -> void {
        _max = std::max(_max, latency);
        const auto prev = (_idx + k_samples - 1) % k_samples;
        if (_samples[prev]._time == now) {
            _samples[prev]._latency = std::max(_samples[prev]._latency, latency);
            return;
        }
        _samples[_idx] = sample{._time = now, ._latency = latency};
        _idx = (_idx + 1) % k_samples;
    }

    /// The used slots, oldest first.
    [[nodiscard]] auto in_order() const -> std::vector<sample> {
        std::vector<sample> out;
        for (std::size_t j = 0; j < k_samples; ++j) {
            const auto& s = _samples[(_idx + j) % k_samples];
            if (s._time != 0) {
                out.push_back(s);
            }
        }
        return out;
    }

    [[nodiscard]] auto latest() const -> const sample& {
        return _samples[(_idx + k_samples - 1) % k_samples];
    }
};

/// analyzeLatencyForEvent's numbers.
struct stats {
    std::uint32_t _all_time_high = 0;
    std::uint32_t _avg = 0;
    std::uint32_t _min = 0;
    std::uint32_t _max = 0;
    std::uint32_t _mad = 0;
    std::uint32_t _samples = 0;
    std::int64_t _period = 0;
};

[[nodiscard]] inline auto analyze(const series& ts, std::int64_t now) -> stats {
    stats ls;
    ls._all_time_high = ts._max;
    std::uint64_t sum = 0;
    for (const auto& s : ts._samples) {
        if (s._time == 0) {
            continue;
        }
        ++ls._samples;
        if (ls._samples == 1) {
            ls._min = ls._max = s._latency;
        } else {
            ls._min = std::min(ls._min, s._latency);
            ls._max = std::max(ls._max, s._latency);
        }
        sum += s._latency;
        if (ls._period == 0 || s._time < ls._period) {
            ls._period = s._time;
        }
    }
    if (ls._samples != 0) {
        ls._avg = static_cast<std::uint32_t>(sum / ls._samples);
        ls._period = now - ls._period;
        if (ls._period == 0) {
            ls._period = 1;
        }
    }
    sum = 0;
    for (const auto& s : ts._samples) {
        if (s._time == 0) {
            continue;
        }
        const auto delta = static_cast<std::int64_t>(ls._avg) - s._latency;
        sum += static_cast<std::uint64_t>(delta < 0 ? -delta : delta);
    }
    if (ls._samples != 0) {
        ls._mad = static_cast<std::uint32_t>(sum / ls._samples);
    }
    return ls;
}

/// sparkline.c: `samples` as `rows` rows of `_-\`` (filled: `_o#`, with
/// `|` below the top), each sample's label printed downwards under it.
struct spark_sample {
    double _value = 0;
    std::string _label;
};

[[nodiscard]] inline auto sparkline_range(const std::vector<spark_sample>& seq, double min,
                                          double max, int rows, std::size_t offset, std::size_t len,
                                          bool fill) -> std::string {
    static constexpr std::string_view charset = "_-`";
    static constexpr std::string_view charset_fill = "_o#";
    constexpr int charset_len = 3;
    constexpr int label_margin_top = 1;
    const bool labels = std::ranges::any_of(seq, [](const auto& s) { return !s._label.empty(); });
    double relmax = max - min;
    if (relmax == 0) {
        relmax = 1;
    }
    const int steps = charset_len * rows;
    std::string out;
    int row = 0;
    bool loop = true;
    while (loop) {
        loop = false;
        std::string chars(len, ' ');
        for (std::size_t j = 0; j < len; ++j) {
            const auto& s = seq[j + offset];
            const double relval = s._value - min;
            // `(int) (relval*steps)/relmax`: the cast binds to the product.
            int step =
                static_cast<int>(static_cast<double>(static_cast<int>(relval * steps)) / relmax);
            step = std::clamp(step, 0, steps - 1);
            if (row < rows) {
                const int charidx = step - ((rows - row - 1) * charset_len);
                loop = true;
                if (charidx >= 0 && charidx < charset_len) {
                    chars[j] = fill ? charset_fill[static_cast<std::size_t>(charidx)]
                                    : charset[static_cast<std::size_t>(charidx)];
                } else if (fill && charidx >= charset_len) {
                    chars[j] = '|';
                }
            } else {
                if (labels && row - rows < label_margin_top) {
                    loop = true;
                    break;
                }
                if (!s._label.empty()) {
                    const int label_char = row - rows - label_margin_top;
                    if (static_cast<int>(s._label.size()) > label_char) {
                        loop = true;
                        chars[j] = s._label[static_cast<std::size_t>(label_char)];
                    }
                }
            }
        }
        if (loop) {
            ++row;
            out += chars;
            out += '\n';
        }
    }
    return out;
}

[[nodiscard]] inline auto sparkline(const std::vector<spark_sample>& seq, std::size_t columns,
                                    int rows, bool fill) -> std::string {
    double min = 0;
    double max = 0;
    for (std::size_t i = 0; i < seq.size(); ++i) {
        // sparklineSequenceAddSample's `else if`: a new low never also
        // raises the high.
        if (i == 0) {
            min = max = seq[i]._value;
        } else if (seq[i]._value < min) {
            min = seq[i]._value;
        } else if (seq[i]._value > max) {
            max = seq[i]._value;
        }
    }
    std::string out;
    for (std::size_t j = 0; j < seq.size(); j += columns) {
        const auto sublen = std::min(columns, seq.size() - j);
        if (j != 0) {
            out += '\n';
        }
        out += sparkline_range(seq, min, max, rows, j, sublen, fill);
    }
    return out;
}

/// `LATENCY GRAPH event` (latencyCommandGenSparkeline).
[[nodiscard]] inline auto graph(std::string_view event, const series& ts, std::int64_t now)
    -> std::string {
    std::vector<spark_sample> seq;
    std::uint32_t min = 0;
    std::uint32_t max = 0;
    for (const auto& s : ts.in_order()) {
        if (seq.empty()) {
            min = max = s._latency;
        } else {
            max = std::max(max, s._latency);
            min = std::min(min, s._latency);
        }
        const auto elapsed = now - s._time;
        std::string label;
        if (elapsed < 60) {
            label = std::to_string(elapsed) + "s";
        } else if (elapsed < 3600) {
            label = std::to_string(elapsed / 60) + "m";
        } else if (elapsed < 3600 * 24) {
            label = std::to_string(elapsed / 3600) + "h";
        } else {
            label = std::to_string(elapsed / (3600 * 24)) + "d";
        }
        seq.push_back(spark_sample{._value = static_cast<double>(s._latency), ._label = label});
    }
    std::string out = std::string(event) + " - high " + std::to_string(max) + " ms, low " +
                      std::to_string(min) + " ms (all time high " + std::to_string(ts._max) +
                      " ms)\n";
    out += std::string(80, '-');
    out += '\n';
    out += sparkline(seq, 80, 4, true);
    return out;
}

/// `LATENCY DOCTOR` (createLatencyReport), for Kythira's two events.
/// `slowlog_slower_than_us` and `slowlog_max_len` are the slow log's
/// settings, which the advice names as Redis's does.
[[nodiscard]] inline auto doctor(const std::map<std::string, series, std::less<>>& events,
                                 std::uint64_t threshold_ms, std::int64_t slowlog_slower_than_us,
                                 std::size_t slowlog_max_len, std::int64_t now) -> std::string {
    if (events.empty() && threshold_ms == 0) {
        return "I'm sorry, Dave, I can't do that. Latency monitoring is disabled in this Redis "
               "instance. You may use \"CONFIG SET latency-monitor-threshold <milliseconds>.\" in "
               "order to enable it. If we weren't in a deep space mission I'd suggest to take a "
               "look at https://redis.io/topics/latency-monitor.\n";
    }
    std::string report;
    bool slowlog_enabled = false;
    bool slowlog_tuning = false;
    bool slowlog_inspect = false;
    bool scheduler = false;
    bool large_objects = false;
    int advices = 0;
    int eventnum = 0;
    for (const auto& [event, ts] : events) {
        ++eventnum;
        if (eventnum == 1) {
            report +=
                "Dave, I have observed latency spikes in this Redis instance. You don't "
                "mind talking about it, do you Dave?\n\n";
        }
        const auto ls = analyze(ts, now);
        std::array<char, 512> line{};
        std::snprintf(line.data(), line.size(),
                      "%d. %s: %u latency spikes (average %lums, mean deviation %lums, period "
                      "%.2f sec). Worst all time event %lums.",
                      eventnum, event.c_str(), ls._samples, static_cast<unsigned long>(ls._avg),
                      static_cast<unsigned long>(ls._mad),
                      static_cast<double>(ls._period) / ls._samples,
                      static_cast<unsigned long>(ts._max));
        report += line.data();
        if (event == "command") {
            if (slowlog_slower_than_us < 0 || slowlog_max_len == 0) {
                slowlog_enabled = true;
                ++advices;
            } else if (static_cast<std::uint64_t>(slowlog_slower_than_us / 1000) > threshold_ms) {
                slowlog_tuning = true;
                ++advices;
            }
            slowlog_inspect = true;
            large_objects = true;
            advices += 2;
        }
        if (event == "fast-command") {
            scheduler = true;
            ++advices;
        }
        report += '\n';
    }
    if (eventnum == 0 && advices == 0) {
        report +=
            "Dave, no latency spike was observed during the lifetime of this Redis "
            "instance, not in the slightest bit. I honestly think you ought to sit down "
            "calmly, take a stress pill, and think things over.\n";
        return report;
    }
    if (advices == 0) {
        report +=
            "\nWhile there are latency events logged, I'm not able to suggest any easy fix. "
            "Please use the Redis community to get some help, providing this report in "
            "your help request.\n";
        return report;
    }
    report += "\nI have a few advices for you:\n\n";
    const auto threshold_us = std::to_string(threshold_ms * 1000);
    if (slowlog_enabled) {
        report +=
            "- There are latency issues with potentially slow commands you are using. Try "
            "to enable the Slow Log Redis feature using the command 'CONFIG SET "
            "slowlog-log-slower-than " +
            threshold_us +
            "'. If the Slow log is disabled Redis is not able to log slow commands "
            "execution for you.\n";
    }
    if (slowlog_tuning) {
        report +=
            "- Your current Slow Log configuration only logs events that are slower than "
            "your configured latency monitor threshold. Please use 'CONFIG SET "
            "slowlog-log-slower-than " +
            threshold_us + "'.\n";
    }
    if (slowlog_inspect) {
        report +=
            "- Check your Slow Log to understand what are the commands you are running "
            "which are too slow to execute. Please check https://redis.io/commands/slowlog "
            "for more information.\n";
    }
    if (scheduler) {
        report +=
            "- The system is slow to execute Redis code paths not containing system calls. "
            "This usually means the system does not provide Redis CPU time to run for long "
            "periods. You should try to:\n"
            "  1) Lower the system load.\n"
            "  2) Use a computer / VM just for Redis if you are running other software in "
            "the same system.\n"
            "  3) Check if you have a \"noisy neighbour\" problem.\n"
            "  4) Check with 'redis-cli --intrinsic-latency 100' what is the intrinsic "
            "latency in your system.\n"
            "  5) Check if the problem is allocator-related by recompiling Redis with "
            "MALLOC=libc, if you are using Jemalloc. However this may create fragmentation "
            "problems.\n";
    }
    if (large_objects) {
        report +=
            "- Deleting, expiring or evicting (because of maxmemory policy) large objects "
            "is a blocking operation. If you have very large objects that are often "
            "deleted, expired, or evicted, try to fragment those objects into multiple "
            "smaller objects.\n";
    }
    return report;
}

/// The events of one front end, guarded by their own mutex.
class monitor {
public:
    auto add(std::string_view event, std::int64_t now, std::uint32_t latency_ms) -> void {
        std::lock_guard lock(_mu);
        auto it = _events.find(event);
        if (it == _events.end()) {
            it = _events.emplace(std::string(event), series{}).first;
        }
        it->second.add(now, latency_ms);
    }

    /// latencyResetEvent: the events reset (all of them for an empty
    /// name list), matched without case.
    auto reset(const std::vector<std::string>& names) -> std::int64_t {
        std::lock_guard lock(_mu);
        if (names.empty()) {
            const auto n = static_cast<std::int64_t>(_events.size());
            _events.clear();
            return n;
        }
        std::int64_t n = 0;
        for (const auto& name : names) {
            for (auto it = _events.begin(); it != _events.end();) {
                if (iequals(it->first, name)) {
                    it = _events.erase(it);
                    ++n;
                } else {
                    ++it;
                }
            }
        }
        return n;
    }

    [[nodiscard]] auto snapshot() const -> std::map<std::string, series, std::less<>> {
        std::lock_guard lock(_mu);
        return _events;
    }

private:
    static auto iequals(std::string_view a, std::string_view b) -> bool {
        return a.size() == b.size() && std::ranges::equal(a, b, [](char x, char y) {
                   return std::tolower(static_cast<unsigned char>(x)) ==
                          std::tolower(static_cast<unsigned char>(y));
               });
    }

    mutable std::mutex _mu;
    std::map<std::string, series, std::less<>> _events;
};

/// A command's latency distribution: bucket `k` counts the calls of
/// `u` whole microseconds with `bit_width(u) == k`, reported as the
/// bucket's bound `2^k` µs (a call of under 1 µs is in bucket 0, "1").
struct histogram {
    static constexpr std::size_t k_buckets = 64;
    std::array<std::atomic<std::uint64_t>, k_buckets> _counts{};

    auto add(std::uint64_t usec) -> void {
        const auto k = std::min<std::size_t>(std::bit_width(usec), k_buckets - 1);
        _counts[k].fetch_add(1, std::memory_order_relaxed);
    }

    /// `CONFIG RESETSTAT`.
    auto clear() -> void {
        for (auto& c : _counts) {
            c.store(0, std::memory_order_relaxed);
        }
    }

    /// The (bound µs, cumulative count) pairs of the non-empty buckets,
    /// and the total: fillCommandCDF's `histogram_usec` and `calls`.
    [[nodiscard]] auto cumulative() const
        -> std::pair<std::uint64_t, std::vector<std::pair<std::uint64_t, std::uint64_t>>> {
        std::vector<std::pair<std::uint64_t, std::uint64_t>> out;
        std::uint64_t total = 0;
        for (std::size_t k = 0; k < k_buckets; ++k) {
            const auto c = _counts[k].load(std::memory_order_relaxed);
            if (c == 0) {
                continue;
            }
            total += c;
            out.emplace_back(std::uint64_t{1} << k, total);
        }
        return {total, out};
    }
};

}  // namespace kythira::redis_latency
