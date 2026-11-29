// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file sns_archive.hpp
/// @brief FIFO message archiving and replay policies
///        (`.kiro/specs/sns-compatible-notifications/` task 8, design
///        "Archive and replay").
///
/// A FIFO topic's `ArchivePolicy` (`{"MessageRetentionPeriod":"30"}`, in
/// days, 1 to 365) keeps its published messages in the publish log for that
/// long, delivered or not. Without one, a sealed segment goes as soon as
/// every subscription has passed it. The trim itself is the state
/// machine's `trim_log_command`, which a delivery worker sends.
///
/// A subscription's `ReplayPolicy`
/// (`{"PointType":"Timestamp","StartingPoint":"<ISO 8601>","EndingPoint":
/// "<ISO 8601>"}`, the ending point optional) delivers the archived
/// messages published in that window again, then picks up where the
/// subscription stood. Setting a different policy starts a new replay.

#include <kythira/sns/sns_topic_state_machine.hpp>

#include <boost/json.hpp>

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <ctime>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace kythira::sns {

inline constexpr std::int64_t k_ms_per_day = 86'400'000;
inline constexpr std::int64_t k_max_archive_days = 365;

/// An ISO 8601 UTC time (`2026-11-29T08:00:00Z`, with optional
/// fractional seconds, `Z` or `+00:00`) in milliseconds since the epoch;
/// nullopt when it is not one.
[[nodiscard]] inline auto parse_sns_timestamp(std::string_view s) -> std::optional<std::int64_t> {
    const auto digits = [&](std::size_t at, std::size_t n) -> std::optional<int> {
        if (at + n > s.size()) {
            return std::nullopt;
        }
        int v = 0;
        for (std::size_t i = at; i < at + n; ++i) {
            if (std::isdigit(static_cast<unsigned char>(s[i])) == 0) {
                return std::nullopt;
            }
            v = v * 10 + (s[i] - '0');
        }
        return v;
    };
    const auto at = [&](std::size_t i, char c) { return i < s.size() && s[i] == c; };
    const auto year = digits(0, 4);
    const auto month = digits(5, 2);
    const auto day = digits(8, 2);
    const auto hour = digits(11, 2);
    const auto minute = digits(14, 2);
    const auto second = digits(17, 2);
    if (!year || !month || !day || !hour || !minute || !second || !at(4, '-') || !at(7, '-') ||
        !(at(10, 'T') || at(10, 't')) || !at(13, ':') || !at(16, ':') || *month < 1 ||
        *month > 12 || *day < 1 || *day > 31 || *hour > 23 || *minute > 59 || *second > 60) {
        return std::nullopt;
    }
    std::size_t i = 19;
    std::int64_t ms = 0;
    if (at(i, '.')) {
        ++i;
        int scale = 100;
        const auto start = i;
        while (i < s.size() && std::isdigit(static_cast<unsigned char>(s[i])) != 0) {
            ms += (s[i] - '0') * scale;
            scale /= 10;
            ++i;
        }
        if (i == start) {
            return std::nullopt;
        }
    }
    const auto rest = s.substr(i);
    if (rest != "Z" && rest != "z" && rest != "+00:00" && rest != "-00:00") {
        return std::nullopt;
    }
    std::tm tm{};
    tm.tm_year = *year - 1900;
    tm.tm_mon = *month - 1;
    tm.tm_mday = *day;
    tm.tm_hour = *hour;
    tm.tm_min = *minute;
    tm.tm_sec = *second;
    return static_cast<std::int64_t>(timegm(&tm)) * 1000 + ms;
}

/// An `ArchivePolicy`'s retention in milliseconds; nullopt when the text
/// is not a valid policy. `MessageRetentionPeriod` may be a string or a
/// number of whole days.
[[nodiscard]] inline auto archive_retention_ms(std::string_view policy)
    -> std::optional<std::int64_t> {
    boost::system::error_code ec;
    const auto v = boost::json::parse(policy, ec);
    if (ec || !v.is_object()) {
        return std::nullopt;
    }
    const auto* p = v.as_object().if_contains("MessageRetentionPeriod");
    if (p == nullptr) {
        return std::nullopt;
    }
    std::int64_t days = 0;
    if (p->is_int64()) {
        days = p->as_int64();
    } else if (p->is_uint64()) {
        days = static_cast<std::int64_t>(std::min<std::uint64_t>(p->as_uint64(), 1'000'000));
    } else if (p->is_string()) {
        const auto& s = p->as_string();
        if (s.empty() || s.size() > 6 || !std::all_of(s.begin(), s.end(), [](unsigned char c) {
                return std::isdigit(c) != 0;
            })) {
            return std::nullopt;
        }
        days = std::stoll(std::string(s));
    } else {
        return std::nullopt;
    }
    if (days < 1 || days > k_max_archive_days) {
        return std::nullopt;
    }
    return days * k_ms_per_day;
}

/// The retention a topic's archive policy asks for: 0 when it has none
/// (or it is not FIFO), so trims keep only what is undelivered.
[[nodiscard]] inline auto topic_retention_ms(const topic_record& t) -> std::int64_t {
    if (!t._fifo) {
        return 0;
    }
    const auto it = t._attributes.find("ArchivePolicy");
    if (it == t._attributes.end() || it->second.empty()) {
        return 0;
    }
    return archive_retention_ms(it->second).value_or(0);
}

struct replay_policy {
    std::int64_t _start_ms = 0;
    std::optional<std::int64_t> _end_ms;
};

/// A `ReplayPolicy`; nullopt when the text is not a valid one.
[[nodiscard]] inline auto parse_replay_policy(std::string_view text)
    -> std::optional<replay_policy> {
    boost::system::error_code ec;
    const auto v = boost::json::parse(text, ec);
    if (ec || !v.is_object()) {
        return std::nullopt;
    }
    const auto& o = v.as_object();
    const auto* type = o.if_contains("PointType");
    const auto* start = o.if_contains("StartingPoint");
    if (type == nullptr || !type->is_string() || type->as_string() != "Timestamp" ||
        start == nullptr || !start->is_string()) {
        return std::nullopt;
    }
    replay_policy out;
    const auto s = parse_sns_timestamp(start->as_string());
    if (!s) {
        return std::nullopt;
    }
    out._start_ms = *s;
    if (const auto* end = o.if_contains("EndingPoint"); end != nullptr) {
        const auto e = end->is_string() ? parse_sns_timestamp(end->as_string()) : std::nullopt;
        if (!e || *e < *s) {
            return std::nullopt;
        }
        out._end_ms = e;
    }
    for (const auto& kv : o) {
        if (kv.key() != "PointType" && kv.key() != "StartingPoint" && kv.key() != "EndingPoint") {
            return std::nullopt;
        }
    }
    return out;
}

/// Names a replay policy's text, so a changed policy starts a new replay.
/// Never 0, which no replay record carries.
[[nodiscard]] inline auto replay_policy_id(std::string_view text) -> std::uint64_t {
    std::uint64_t h = 14695981039346656037ULL;
    for (const char c : text) {
        h = (h ^ static_cast<unsigned char>(c)) * 1099511628211ULL;
    }
    return h == 0 ? 1 : h;
}

/// `ReplayStatus` for a subscription whose policy is `policy_text`, given
/// its replay records in every log partition: `Pending` until each
/// partition has started this policy's replay, `In progress` while one
/// runs, then `Completed`. Empty when the subscription has no policy.
[[nodiscard]] inline auto replay_status(std::string_view policy_text, std::uint32_t partitions,
                                        const std::vector<replay_record>& replays) -> std::string {
    if (policy_text.empty()) {
        return {};
    }
    const auto id = replay_policy_id(policy_text);
    std::uint32_t started = 0;
    bool running = false;
    for (const auto& r : replays) {
        if (r._policy_id == id) {
            ++started;
            running = running || !r._done;
        }
    }
    if (started < partitions) {
        return "Pending";
    }
    return running ? "In progress" : "Completed";
}

}  // namespace kythira::sns
