// Copyright (c) 2027 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file redis_lcs.hpp
/// `LCS` (.kiro/specs/redis-general-data-types/ task 42, Requirement
/// 42.1): the longest common subsequence of two strings, as Redis 7.4's
/// `lcsCommand` (t_string.c) computes and reports it.
///
/// The reply is a pure function of the two values and the options, so the
/// front end reads both keys (here or from their nodes, in one group or
/// two) and evaluates it where it stands; nothing is written. The table
/// and the walk back through it are Redis's, step for step, because the
/// `IDX` ranges depend on the walk's tie-breaking (it prefers `j--` on a
/// tie) and on one quirk: a match that cannot extend the current range
/// closes the range and starts none, so that byte is in no reported
/// range. Both are kept.
///
/// Errors, in Redis's order: a key holding another type, then each option
/// left to right (an unknown one or `MINMATCHLEN` without a number is a
/// syntax error, a bad number the integer error), then `LEN` with `IDX`,
/// then the table's size: Redis refuses a table (4 bytes a cell) larger
/// than `proto-max-bulk-len`, 512 MiB by default, and so does this.

#include <kythira/redis/redis_reply.hpp>

#include <charconv>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace kythira {

/// One `LCS` key as the front end read it: absent (`nullopt`), a string
/// with its bytes, or another type.
struct redis_lcs_operand {
    bool _is_string = true;
    std::string_view _bytes;
};

namespace redis_lcs_detail {

/// Redis's default `proto-max-bulk-len`: the largest table `LCS` builds.
inline constexpr std::uint64_t k_max_table_bytes = 512ULL * 1024 * 1024;

[[nodiscard]] inline auto equals_ignoring_case(std::string_view a, std::string_view b) -> bool {
    if (a.size() != b.size()) {
        return false;
    }
    for (std::size_t i = 0; i < a.size(); ++i) {
        auto lower = [](char c) { return c >= 'A' && c <= 'Z' ? static_cast<char>(c + 32) : c; };
        if (lower(a[i]) != lower(b[i])) {
            return false;
        }
    }
    return true;
}

/// Redis's string2ll: an optional '-', digits, no leading '+', spaces or
/// leading zeros but "0" itself, within int64.
[[nodiscard]] inline auto parse_long_long(std::string_view s) -> std::optional<std::int64_t> {
    if (s.empty() || s.size() > 20 || s.front() == '+' || (s.size() > 1 && s.front() == '0') ||
        s.starts_with("-0") || s == "-") {
        return std::nullopt;
    }
    std::int64_t v = 0;
    const auto* end = s.data() + s.size();
    auto [ptr, ec] = std::from_chars(s.data(), end, v);
    if (ec != std::errc{} || ptr != end) {
        return std::nullopt;
    }
    return v;
}

}  // namespace redis_lcs_detail

/// `LCS key1 key2 [LEN] [IDX] [MINMATCHLEN n] [WITHMATCHLEN]`: `a` and `b`
/// are the two keys as read, `options` the arguments after them.
[[nodiscard]] inline auto evaluate_redis_lcs(const std::optional<redis_lcs_operand>& a,
                                             const std::optional<redis_lcs_operand>& b,
                                             std::span<const std::string> options) -> redis_reply {
    using redis_lcs_detail::equals_ignoring_case;
    if ((a && !a->_is_string) || (b && !b->_is_string)) {
        return redis_reply::error("ERR The specified keys must contain string values");
    }
    bool get_len = false;
    bool get_idx = false;
    bool with_match_len = false;
    std::int64_t min_match_len = 0;
    for (std::size_t j = 0; j < options.size(); ++j) {
        const std::string_view opt = options[j];
        const bool more = j + 1 < options.size();
        if (equals_ignoring_case(opt, "IDX")) {
            get_idx = true;
        } else if (equals_ignoring_case(opt, "LEN")) {
            get_len = true;
        } else if (equals_ignoring_case(opt, "WITHMATCHLEN")) {
            with_match_len = true;
        } else if (equals_ignoring_case(opt, "MINMATCHLEN") && more) {
            auto n = redis_lcs_detail::parse_long_long(options[j + 1]);
            if (!n) {
                return redis_reply::error("ERR value is not an integer or out of range");
            }
            min_match_len = *n < 0 ? 0 : *n;
            ++j;
        } else {
            return redis_reply::error("ERR syntax error");
        }
    }
    if (get_len && get_idx) {
        return redis_reply::error(
            "ERR If you want both the length and indexes, please just use IDX.");
    }
    const std::string_view x = a ? a->_bytes : std::string_view{};
    const std::string_view y = b ? b->_bytes : std::string_view{};
    if (x.size() >= 0xFFFFFFFEULL || y.size() >= 0xFFFFFFFEULL) {
        return redis_reply::error("ERR String too long for LCS");
    }
    const auto alen = static_cast<std::uint32_t>(x.size());
    const auto blen = static_cast<std::uint32_t>(y.size());
    const auto cells = static_cast<std::uint64_t>(alen + 1ULL) * (blen + 1ULL);
    if (cells * sizeof(std::uint32_t) > redis_lcs_detail::k_max_table_bytes) {
        return redis_reply::error(
            "ERR Insufficient memory, transient memory for LCS exceeds proto-max-bulk-len");
    }

    // LCS(i, j): the length of the LCS of x[0..i) and y[0..j).
    std::vector<std::uint32_t> table(static_cast<std::size_t>(cells), 0);
    auto at = [&](std::uint32_t i, std::uint32_t j) -> std::uint32_t& {
        return table[static_cast<std::size_t>(j) + static_cast<std::size_t>(i) * (blen + 1)];
    };
    for (std::uint32_t i = 1; i <= alen; ++i) {
        for (std::uint32_t j = 1; j <= blen; ++j) {
            if (x[i - 1] == y[j - 1]) {
                at(i, j) = at(i - 1, j - 1) + 1;
            } else {
                const auto l1 = at(i - 1, j);
                const auto l2 = at(i, j - 1);
                at(i, j) = l1 > l2 ? l1 : l2;
            }
        }
    }
    const std::uint32_t total = at(alen, blen);
    if (get_len) {
        return redis_reply::integer(total);
    }

    // The walk back from (alen, blen), as Redis does it: the string
    // backwards, and the ranges from the end of both strings.
    std::string result(total, '\0');
    std::uint32_t idx = total;
    std::vector<redis_reply> matches;
    std::uint32_t a_start = alen;  // alen: no range open
    std::uint32_t a_end = 0;
    std::uint32_t b_start = 0;
    std::uint32_t b_end = 0;
    std::uint32_t i = alen;
    std::uint32_t j = blen;
    while (i > 0 && j > 0) {
        bool emit = false;
        if (x[i - 1] == y[j - 1]) {
            result[idx - 1] = x[i - 1];
            if (a_start == alen) {
                a_start = i - 1;
                a_end = i - 1;
                b_start = j - 1;
                b_end = j - 1;
            } else if (a_start == i && b_start == j) {
                --a_start;
                --b_start;
            } else {
                emit = true;
            }
            if (a_start == 0 || b_start == 0) {
                emit = true;
            }
            --idx;
            --i;
            --j;
        } else {
            const auto l1 = at(i - 1, j);
            const auto l2 = at(i, j - 1);
            if (l1 > l2) {
                --i;
            } else {
                --j;
            }
            if (a_start != alen) {
                emit = true;
            }
        }
        const std::uint32_t match_len = a_end - a_start + 1;
        if (emit) {
            if (get_idx && (min_match_len == 0 || match_len >= min_match_len)) {
                std::vector<redis_reply> m{redis_reply::array({redis_reply::integer(a_start),
                                                               redis_reply::integer(a_end)}),
                                           redis_reply::array({redis_reply::integer(b_start),
                                                               redis_reply::integer(b_end)})};
                if (with_match_len) {
                    m.push_back(redis_reply::integer(match_len));
                }
                matches.push_back(redis_reply::array(std::move(m)));
            }
            a_start = alen;
        }
    }
    if (get_idx) {
        return redis_reply::map({redis_reply::bulk("matches"),
                                 redis_reply::array(std::move(matches)), redis_reply::bulk("len"),
                                 redis_reply::integer(total)});
    }
    return redis_reply::bulk(std::move(result));
}

}  // namespace kythira
