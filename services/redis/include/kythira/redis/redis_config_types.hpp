// Copyright (c) 2027 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// CONFIG GET|SET's parameter table and the rules that check and print a
// value (.kiro/specs/redis-general-data-types/ task 45, Requirement 45.1).
// The table itself is generated into redis_config_params.hpp from
// services/redis/tools/redis_config_params.yaml; this header holds the
// row type and the value rules, which follow Redis 7.4's config.c:
//
// - A value is checked as Redis checks it (numericParseString, memtoull,
//   string2ll, yesnotoi, configEnumGetValue and the special setters for
//   `save`, `client-output-buffer-limit`, `oom-score-adj-values`,
//   `latency-tracking-info-percentiles` and `notify-keyspace-events`), with
//   Redis's error texts.
// - normalize() answers the text CONFIG GET prints for the value (a memory
//   value as bytes, a percentage as `n%`, an enum in the table's spelling),
//   which is also what the catalog stores, so every node prints the same.

#include <kythira/redis/redis_notify.hpp>

#include <algorithm>
#include <cerrno>
#include <charconv>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <limits>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace kythira {

enum class redis_config_type : std::uint8_t {
    boolean,
    integer,
    memory,
    percent,
    octal,
    enumeration,
    string,
};

/// What Kythira does with a parameter (the yaml's `class` column).
enum class redis_config_class : std::uint8_t {
    /// A Kythira setting: CONFIG GET reports the node's own value until a
    /// CONFIG SET stores one in the catalog.
    mapped,
    /// Stored in the catalog and honoured (where `_kythira` says).
    emulated,
    /// Stored in the catalog and reported, with no effect.
    inert,
};

namespace redis_config_flag {
inline constexpr std::uint32_t immutable = 1U << 0U;
inline constexpr std::uint32_t sensitive = 1U << 1U;
inline constexpr std::uint32_t hidden = 1U << 2U;
inline constexpr std::uint32_t multi_arg = 1U << 3U;
inline constexpr std::uint32_t protected_ = 1U << 4U;
inline constexpr std::uint32_t debug = 1U << 5U;
inline constexpr std::uint32_t deny_loading = 1U << 6U;
}  // namespace redis_config_flag

/// One row of the table. Bounds apply to the numeric types; `_values` is
/// an enum's names, space-separated, in Redis's order.
struct redis_config_param {
    std::string_view _name;
    std::string_view _alias;
    redis_config_type _type;
    std::int64_t _min;
    std::uint64_t _max;
    std::string_view _values;
    bool _multi;
    std::string_view _default;
    std::uint32_t _flags;
    redis_config_class _class;
    /// False where Redis could change the value at run time but Kythira
    /// cannot (a node's listener, its files, limits fixed at start).
    bool _settable;
    std::string_view _kythira;
};

namespace redis_config {

/// The outcome of checking one CONFIG SET value: the text to store and
/// print, or Redis's error text (what follows "CONFIG SET failed ... - ").
struct checked {
    std::optional<std::string> _value;
    std::string _error;
};

namespace detail {

inline auto iequal(std::string_view a, std::string_view b) -> bool {
    return a.size() == b.size() && std::equal(a.begin(), a.end(), b.begin(), [](char x, char y) {
               const auto lx = static_cast<unsigned char>(x);
               const auto ly = static_cast<unsigned char>(y);
               return (lx >= 'A' && lx <= 'Z' ? lx + 32 : lx) ==
                      (ly >= 'A' && ly <= 'Z' ? ly + 32 : ly);
           });
}

inline auto fail(std::string text) -> checked {
    return checked{std::nullopt, std::move(text)};
}

inline auto ok(std::string text) -> checked {
    return checked{std::move(text), {}};
}

/// Redis's sdssplitlen(value, " "): every single space separates, so two
/// spaces give an empty word, and the empty string gives no words.
inline auto split_spaces(std::string_view text) -> std::vector<std::string> {
    std::vector<std::string> out;
    if (text.empty()) {
        return out;
    }
    std::size_t start = 0;
    for (;;) {
        const auto at = text.find(' ', start);
        if (at == std::string_view::npos) {
            out.emplace_back(text.substr(start));
            return out;
        }
        out.emplace_back(text.substr(start, at - start));
        start = at + 1;
    }
}

/// Redis's string2ll: an optional '-', then digits with no leading zero
/// (a lone "0" aside), no spaces, no '+', and no overflow.
inline auto string2ll(std::string_view s) -> std::optional<std::int64_t> {
    if (s.empty() || s.size() > 20) {
        return std::nullopt;
    }
    if (s == "0") {
        return 0;
    }
    std::size_t i = 0;
    const bool negative = s[0] == '-';
    if (negative) {
        i = 1;
    }
    if (i >= s.size() || s[i] < '1' || s[i] > '9') {
        return std::nullopt;
    }
    std::uint64_t v = 0;
    for (; i < s.size(); ++i) {
        if (s[i] < '0' || s[i] > '9') {
            return std::nullopt;
        }
        const auto d = static_cast<std::uint64_t>(s[i] - '0');
        if (v > (std::numeric_limits<std::uint64_t>::max() - d) / 10) {
            return std::nullopt;
        }
        v = v * 10 + d;
    }
    constexpr auto limit = static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max());
    if (negative) {
        if (v > limit + 1) {
            return std::nullopt;
        }
        return v == limit + 1 ? std::numeric_limits<std::int64_t>::min()
                              : -static_cast<std::int64_t>(v);
    }
    if (v > limit) {
        return std::nullopt;
    }
    return static_cast<std::int64_t>(v);
}

/// Redis's memtoull: digits, then an optional unit (b, k, kb, m, mb, g,
/// gb, any case). No sign. strtoull saturates a number too long for 64
/// bits (Redis does not check ERANGE), and the unit's multiply wraps.
inline auto memtoull(std::string_view s) -> std::optional<std::uint64_t> {
    if (!s.empty() && s[0] == '-') {
        return std::nullopt;
    }
    std::size_t u = 0;
    while (u < s.size() && s[u] >= '0' && s[u] <= '9') {
        ++u;
    }
    const auto unit = s.substr(u);
    std::uint64_t mul = 0;
    if (unit.empty() || iequal(unit, "b")) {
        mul = 1;
    } else if (iequal(unit, "k")) {
        mul = 1000;
    } else if (iequal(unit, "kb")) {
        mul = 1024;
    } else if (iequal(unit, "m")) {
        mul = 1000ULL * 1000;
    } else if (iequal(unit, "mb")) {
        mul = 1024ULL * 1024;
    } else if (iequal(unit, "g")) {
        mul = 1000ULL * 1000 * 1000;
    } else if (iequal(unit, "gb")) {
        mul = 1024ULL * 1024 * 1024;
    } else {
        return std::nullopt;
    }
    if (u >= 128) {
        return std::nullopt;
    }
    std::uint64_t val = 0;
    for (std::size_t i = 0; i < u; ++i) {
        const auto d = static_cast<std::uint64_t>(s[i] - '0');
        if (val > (std::numeric_limits<std::uint64_t>::max() - d) / 10) {
            val = std::numeric_limits<std::uint64_t>::max();  // strtoull's ERANGE
            break;
        }
        val = val * 10 + d;
    }
    return val * mul;  // wraps, as Redis's unsigned multiply does
}

/// C's strtoll(s, &end, 10) with `*end == '\0'` required: leading white
/// space and a sign are allowed, overflow saturates.
inline auto strtoll_whole(const std::string& s) -> std::optional<long long> {
    char* end = nullptr;
    errno = 0;
    const long long v = std::strtoll(s.c_str(), &end, 10);
    if (*end != '\0') {
        return std::nullopt;
    }
    return v;
}

inline auto bounds_error(const redis_config_param& p) -> std::string {
    if (p._type == redis_config_type::octal) {
        char buf[96];
        (void)std::snprintf(buf, sizeof buf, "argument must be between %llo and %llo inclusive",
                            static_cast<unsigned long long>(p._min),
                            static_cast<unsigned long long>(p._max));
        return buf;
    }
    if (p._max > static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max())) {
        return "argument must be between " + std::to_string(p._min) + " and " +
               std::to_string(p._max) + " inclusive";
    }
    return "argument must be between " + std::to_string(p._min) + " and " +
           std::to_string(static_cast<std::int64_t>(p._max)) + " inclusive";
}

/// numericBoundaryCheck. Bounds wider than a signed 64-bit value belong to
/// Redis's unsigned types, which compare the value as unsigned.
inline auto in_bounds(const redis_config_param& p, std::int64_t v) -> bool {
    if (p._max > static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max())) {
        const auto u = static_cast<std::uint64_t>(v);
        return u <= p._max && u >= static_cast<std::uint64_t>(p._min);
    }
    return v >= p._min && v <= static_cast<std::int64_t>(p._max);
}

inline auto numeric(const redis_config_param& p, const std::string& value) -> checked {
    std::optional<std::int64_t> v;
    if (p._type == redis_config_type::memory || p._type == redis_config_type::percent) {
        if (const auto m = memtoull(value)) {
            v = static_cast<std::int64_t>(*m);
        }
    }
    if (!v && p._type == redis_config_type::percent && value.size() > 1 && value.back() == '%') {
        if (const auto n = string2ll(std::string_view(value).substr(0, value.size() - 1));
            n && *n >= 0) {
            v = -*n;
        }
    }
    if (!v && p._type == redis_config_type::octal) {
        char* end = nullptr;
        errno = 0;
        const long long n = std::strtoll(value.c_str(), &end, 8);
        if (errno == 0 && *end == '\0') {
            v = n;
        }
    }
    if (!v && p._type == redis_config_type::integer) {
        v = string2ll(value);
    }
    if (!v) {
        switch (p._type) {
            case redis_config_type::percent:
                return fail("argument must be a memory or percent value");
            case redis_config_type::memory:
                return fail("argument must be a memory value");
            case redis_config_type::octal:
                return fail("argument couldn't be parsed as an octal number");
            default:
                return fail("argument couldn't be parsed into an integer");
        }
    }
    if (p._type == redis_config_type::percent && *v < 0) {
        if (*v < p._min) {
            return fail("percentage argument must be less or equal to " + std::to_string(-p._min));
        }
    } else if (!in_bounds(p, *v)) {
        return fail(bounds_error(p));
    }
    if (p._type == redis_config_type::percent && *v < 0) {
        return ok(std::to_string(-*v) + "%");
    }
    if (p._type == redis_config_type::octal) {
        char buf[32];
        (void)std::snprintf(buf, sizeof buf, "%llo", static_cast<unsigned long long>(*v));
        return ok(buf);
    }
    if (p._max > static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max())) {
        return ok(std::to_string(static_cast<std::uint64_t>(*v)));
    }
    // Setters that keep another value than the one given, as Redis prints
    // it afterwards: `hz` clamps into 1..500, a watchdog period is at least
    // 200 ms, and the replication backlog at least 16 KiB.
    if (p._name == "hz") {
        return ok(std::to_string(std::clamp<std::int64_t>(*v, 1, 500)));
    }
    if (p._name == "watchdog-period" && *v > 0 && *v < 200) {
        return ok("200");
    }
    if (p._name == "repl-backlog-size" && *v < 16384) {
        return ok("16384");
    }
    return ok(std::to_string(*v));
}

inline auto enum_names(const redis_config_param& p) -> std::vector<std::string> {
    return split_spaces(p._values);
}

inline auto enumeration(const redis_config_param& p, const std::string& value) -> checked {
    const auto names = enum_names(p);
    const auto refuse = [&] {
        std::string text = "argument(s) must be one of the following: ";
        for (std::size_t i = 0; i < names.size(); ++i) {
            text += (i == 0 ? "" : ", ") + names[i];
        }
        return fail(text);
    };
    const auto index_of = [&](std::string_view word) -> std::optional<std::size_t> {
        for (std::size_t i = 0; i < names.size(); ++i) {
            if (iequal(names[i], word)) {
                return i;
            }
        }
        return std::nullopt;
    };
    if (!p._multi) {
        const auto i = index_of(value);
        if (!i) {
            return refuse();
        }
        // oom-score-adj's "relative" is Redis's second name for "yes", and
        // configEnumGetName prints the first name of a value.
        if (p._name == "oom-score-adj" && names[*i] == "relative") {
            return ok("yes");
        }
        return ok(names[*i]);
    }
    // shutdown-on-sig*: bit flags, "default" the empty set. Printed in the
    // table's order, as configEnumGetName prints them.
    const auto words = split_spaces(value);
    if (words.empty()) {
        return refuse();
    }
    std::vector<bool> on(names.size(), false);
    for (const auto& word : words) {
        const auto i = index_of(word);
        if (!i) {
            return refuse();
        }
        on[*i] = true;
    }
    std::string out;
    for (std::size_t i = 1; i < names.size(); ++i) {
        if (on[i]) {
            out += (out.empty() ? "" : " ") + names[i];
        }
    }
    const auto has = [&](std::string_view n) {
        const auto i = index_of(n);
        return i && on[*i];
    };
    if (has("save") && has("nosave")) {
        return fail("shutdown options SAVE and NOSAVE can't be used simultaneously");
    }
    return ok(out.empty() ? names.front() : out);
}

inline auto save(const std::string& value) -> checked {
    auto words = split_spaces(value);
    if (words.size() == 1 && words[0].empty()) {
        words.clear();
    }
    if (words.size() % 2 != 0) {
        return fail("Invalid save parameters");
    }
    std::string out;
    for (std::size_t j = 0; j < words.size(); ++j) {
        const auto v = strtoll_whole(words[j]);
        if (!v || ((j & 1U) == 0 && *v < 1) || ((j & 1U) == 1 && *v < 0)) {
            return fail("Invalid save parameters");
        }
    }
    for (std::size_t j = 0; j < words.size(); j += 2) {
        const auto seconds = *strtoll_whole(words[j]);
        // `changes` is an int in Redis.
        const auto changes = static_cast<std::int32_t>(*strtoll_whole(words[j + 1]));
        out += (out.empty() ? "" : " ") + std::to_string(seconds) + " " + std::to_string(changes);
    }
    return ok(out);
}

/// updateClientOutputBufferLimit: classes given replace theirs, the rest
/// keep their value in `current`.
inline auto output_buffer_limit(const std::string& value, std::string_view current) -> checked {
    const auto words = split_spaces(value);
    if (words.size() % 4 != 0) {
        return fail("Wrong number of arguments in buffer limit configuration.");
    }
    constexpr std::string_view classes[] = {"normal", "slave", "pubsub"};
    std::string parts[3];
    {
        const auto cur = split_spaces(current);
        for (std::size_t j = 0; j + 3 < cur.size(); j += 4) {
            for (std::size_t c = 0; c < 3; ++c) {
                if (cur[j] == classes[c]) {
                    parts[c] = cur[j + 1] + " " + cur[j + 2] + " " + cur[j + 3];
                }
            }
        }
    }
    std::string next[3];
    for (std::size_t j = 0; j < words.size(); j += 4) {
        std::optional<std::size_t> cls;
        if (iequal(words[j], "normal")) {
            cls = 0;
        } else if (iequal(words[j], "slave") || iequal(words[j], "replica")) {
            cls = 1;
        } else if (iequal(words[j], "pubsub")) {
            cls = 2;
        }
        if (!cls) {
            return fail("Invalid client class specified in buffer limit configuration.");
        }
        const auto hard = memtoull(words[j + 1]);
        const auto soft = memtoull(words[j + 2]);
        const auto secs = strtoll_whole(words[j + 3]);
        // soft_seconds is an int in Redis: the cast is what it checks.
        if (!hard || !soft || !secs || static_cast<std::int32_t>(*secs) < 0) {
            return fail(
                "Error in hard, soft or soft_seconds setting in buffer limit "
                "configuration.");
        }
        next[*cls] = std::to_string(*hard) + " " + std::to_string(*soft) + " " +
                     std::to_string(static_cast<std::int32_t>(*secs));
    }
    std::string out;
    for (std::size_t c = 0; c < 3; ++c) {
        const auto& v = next[c].empty() ? parts[c] : next[c];
        out += (c == 0 ? "" : " ") + std::string(classes[c]) + " " + (v.empty() ? "0 0 0" : v);
    }
    return ok(out);
}

inline auto oom_score_adj_values(const std::string& value) -> checked {
    const auto words = split_spaces(value);
    if (words.size() != 3) {
        return fail("wrong number of arguments");
    }
    std::string out;
    for (const auto& w : words) {
        const auto v = strtoll_whole(w);
        if (!v || *v < -2000 || *v > 2000) {
            return fail("Invalid oom-score-adj-values, elements must be between -2000 and 2000.");
        }
        out += (out.empty() ? "" : " ") + std::to_string(*v);
    }
    return ok(out);
}

/// Redis's trimDoubleString over "%f": trailing zeros go, then a trailing
/// point.
inline auto trimmed_double(double v) -> std::string {
    char buf[128];
    const int n = std::snprintf(buf, sizeof buf, "%f", v);
    std::string s(buf, n > 0 ? static_cast<std::size_t>(n) : 0);
    if (s.find('.') != std::string::npos) {
        while (!s.empty() && s.back() == '0') {
            s.pop_back();
        }
        if (!s.empty() && s.back() == '.') {
            s.pop_back();
        }
    }
    return s;
}

/// Redis's string2d: strtod over the whole text, no leading space, no
/// NaN, and no overflow.
inline auto string2d(const std::string& s) -> std::optional<double> {
    if (s.empty() || std::isspace(static_cast<unsigned char>(s[0])) != 0) {
        return std::nullopt;
    }
    char* end = nullptr;
    errno = 0;
    const double v = std::strtod(s.c_str(), &end);
    if (*end != '\0' || std::isnan(v) || (errno == ERANGE && (std::isinf(v) || v == 0.0))) {
        return std::nullopt;
    }
    return v;
}

inline auto percentiles(const std::string& value) -> checked {
    auto words = split_spaces(value);
    if (words.size() == 1 && words[0].empty()) {
        words.clear();
    }
    std::string out;
    for (const auto& w : words) {
        const auto v = string2d(w);
        if (!v) {
            return fail("Invalid latency-tracking-info-percentiles parameters");
        }
        if (*v > 100.0 || *v < 0.0) {
            return fail(
                "latency-tracking-info-percentiles parameters should sit between "
                "[0.0,100.0]");
        }
        out += (out.empty() ? "" : " ") + trimmed_double(*v);
    }
    return ok(out);
}

inline auto base_name(std::string_view v) -> bool {
    return v.find('/') == std::string_view::npos;
}

inline auto string(const redis_config_param& p, const std::string& value, std::string_view current)
    -> checked {
    const auto n = p._name;
    if (n == "save") {
        return save(value);
    }
    if (n == "client-output-buffer-limit") {
        return output_buffer_limit(value, current);
    }
    if (n == "oom-score-adj-values") {
        return oom_score_adj_values(value);
    }
    if (n == "latency-tracking-info-percentiles") {
        return percentiles(value);
    }
    if (n == redis_notify::k_setting) {
        const auto flags = redis_notify::parse_flags(value);
        if (!flags) {
            return fail("Invalid event class character. Use 'Ag$lshzxeKEtmdn'.");
        }
        return ok(redis_notify::format_flags(*flags));
    }
    if (n == "dbfilename" && !base_name(value)) {
        return fail("dbfilename can't be a path, just a filename");
    }
    if (n == "appendfilename" || n == "appenddirname") {
        const std::string what(n);
        if (value.empty()) {
            return fail(what + " can't be empty");
        }
        if (!base_name(value)) {
            return fail(what + (n == "appendfilename" ? " can't be a path, just a filename"
                                                      : " can't be a path, just a dirname"));
        }
    }
    if (n == "cluster-announce-hostname") {
        if (value.size() >= 256) {
            return fail("Hostnames must be less than 256 characters");
        }
        for (const char c : value) {
            const bool allowed = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                                 (c >= '0' && c <= '9') || c == '-' || c == '.';
            if (!allowed) {
                return fail("Hostnames may only contain alphanumeric characters, hyphens or dots");
            }
        }
    }
    return ok(value);
}

}  // namespace detail

/// Checks a CONFIG SET value for `p`. `current` is the value in force,
/// which `client-output-buffer-limit` merges into.
[[nodiscard]] inline auto check(const redis_config_param& p, const std::string& value,
                                std::string_view current) -> checked {
    switch (p._type) {
        case redis_config_type::boolean:
            if (detail::iequal(value, "yes")) {
                return detail::ok("yes");
            }
            if (detail::iequal(value, "no")) {
                return detail::ok("no");
            }
            return detail::fail("argument must be 'yes' or 'no'");
        case redis_config_type::integer:
        case redis_config_type::memory:
        case redis_config_type::percent:
        case redis_config_type::octal:
            return detail::numeric(p, value);
        case redis_config_type::enumeration:
            return detail::enumeration(p, value);
        case redis_config_type::string:
            return detail::string(p, value, current);
    }
    return detail::fail("Invalid argument");
}

/// Finds a parameter by its name or alias, in any case (Redis's config
/// dictionary compares names case-insensitively). `Table` is the generated
/// k_redis_config_params, a template so this header needs no table.
template<typename Table>
[[nodiscard]] auto find(const Table& table, std::string_view name) -> const redis_config_param* {
    for (const auto& p : table) {
        if (detail::iequal(p._name, name) ||
            (!p._alias.empty() && detail::iequal(p._alias, name))) {
            return &p;
        }
    }
    return nullptr;
}

}  // namespace redis_config
}  // namespace kythira
