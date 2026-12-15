// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// Fail-slow detection for one stripe group's leader
// (.kiro/specs/khold-block-service/ Requirement 9.5, design "Failure
// detection inputs"): a disk or NIC that still works, only slowly, never
// trips an error path, yet under `all_in_sync` every write waits for it.
//
// The leader feeds durable-write latencies per member: its own block store
// syncs, and each follower's acknowledgement of a data-carrying
// AppendEntries (node::set_append_ack_observer). A member is slow while
// the 99th percentile of its samples over `sample_window` stays above
// both `slow_floor` and `slow_factor` times the median of its peers' 99th
// percentiles. The verdict turns on once a member has been slow for
// `slow_window` without a break, and off once it has been fine for as
// long, so a member near the line does not flap.
//
// Samples are leader-local evidence: the owner clears the detector when
// its term changes. Every member function is thread-safe; record() is
// cheap enough to call from a Raft callback that holds the node's lock.

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <map>
#include <mutex>
#include <optional>
#include <utility>
#include <vector>

namespace kythira::khold {

struct FailSlowOptions {
    double slow_factor{4.0};
    std::chrono::milliseconds slow_window{60'000};
    std::chrono::milliseconds sample_window{10'000};
    // A p99 below this is never slow: fast media and a quiet network
    // make tiny medians, and four times a few microseconds is noise.
    std::chrono::microseconds slow_floor{2'000};
    // Fewer samples than this in the window: the member is not judged.
    std::size_t min_samples{20};
    // At most this many samples are kept per member (newest win).
    std::size_t max_samples{4096};
};

class FailSlowDetector {
public:
    using clock = std::chrono::steady_clock;

    explicit FailSlowDetector(FailSlowOptions options = {}) : _options(options) {}

    auto record(std::uint64_t member, clock::duration latency, clock::time_point now) -> void {
        const std::lock_guard lock{_mu};
        auto& m = _members[member];
        m.samples.emplace_back(now, latency);
        while (m.samples.size() > _options.max_samples) {
            m.samples.pop_front();
        }
    }

    // The members whose verdict is slow as of `now`, in id order.
    [[nodiscard]] auto slow(clock::time_point now) -> std::vector<std::uint64_t> {
        const std::lock_guard lock{_mu};
        std::map<std::uint64_t, clock::duration> p99s;
        for (auto& [id, m] : _members) {
            while (!m.samples.empty() && m.samples.front().first + _options.sample_window < now) {
                m.samples.pop_front();
            }
            if (auto p = percentile_99(m)) {
                p99s.emplace(id, *p);
            }
        }
        std::vector<std::uint64_t> out;
        for (auto& [id, m] : _members) {
            const auto it = p99s.find(id);
            std::optional<bool> slow_now;  // nothing: not judged this time
            if (it != p99s.end()) {
                std::vector<clock::duration> peers;
                for (const auto& [other, p] : p99s) {
                    if (other != id) {
                        peers.push_back(p);
                    }
                }
                if (!peers.empty()) {
                    const auto line = std::chrono::duration_cast<clock::duration>(
                        median(peers) * _options.slow_factor);
                    slow_now = it->second > line && it->second > _options.slow_floor;
                }
            }
            if (slow_now) {
                if (*slow_now != m.state) {
                    if (!m.changing_since) {
                        m.changing_since = now;
                    }
                    if (now - *m.changing_since >= _options.slow_window) {
                        m.state = *slow_now;
                        m.changing_since.reset();
                    }
                } else {
                    m.changing_since.reset();
                }
            }
            if (m.state) {
                out.push_back(id);
            }
        }
        return out;
    }

    // The member's current 99th percentile, if it has enough samples.
    [[nodiscard]] auto p99(std::uint64_t member) const -> std::optional<clock::duration> {
        const std::lock_guard lock{_mu};
        const auto it = _members.find(member);
        return it == _members.end() ? std::nullopt : percentile_99(it->second);
    }

    auto clear() -> void {
        const std::lock_guard lock{_mu};
        _members.clear();
    }

private:
    struct Member {
        std::deque<std::pair<clock::time_point, clock::duration>> samples;
        bool state{false};  // the verdict: slow
        std::optional<clock::time_point> changing_since;
    };

    [[nodiscard]] auto percentile_99(const Member& m) const -> std::optional<clock::duration> {
        if (m.samples.size() < std::max<std::size_t>(_options.min_samples, 1)) {
            return std::nullopt;
        }
        std::vector<clock::duration> v;
        v.reserve(m.samples.size());
        for (const auto& s : m.samples) {
            v.push_back(s.second);
        }
        const auto k = (v.size() * 99 + 99) / 100 - 1;  // nearest rank
        std::ranges::nth_element(v, v.begin() + static_cast<std::ptrdiff_t>(k));
        return v[k];
    }

    [[nodiscard]] static auto median(std::vector<clock::duration> v) -> clock::duration {
        std::ranges::sort(v);
        const auto n = v.size();
        return n % 2 == 1 ? v[n / 2] : (v[(n / 2) - 1] + v[n / 2]) / 2;
    }

    FailSlowOptions _options;
    mutable std::mutex _mu;
    std::map<std::uint64_t, Member> _members;
};

}  // namespace kythira::khold
