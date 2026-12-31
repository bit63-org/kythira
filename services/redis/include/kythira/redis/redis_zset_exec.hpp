// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file redis_zset_exec.hpp
/// Sorted sets as `exec` records apply them and as reads see them
/// (.kiro/specs/redis-general-data-types/ task 37, Requirement 38).
///
/// | command id          | arguments after the name                        | reply           |
/// |---------------------|-------------------------------------------------|-----------------|
/// | `ZADD`              | key max-bytes max-count flags (score member)... | count or score  |
/// | `ZINCRBY`           | key max-bytes max-count increment member        | the new score   |
/// | `ZREM`              | key member [...]                                | members removed |
/// | `ZPOPMIN`/`ZPOPMAX` | key count (-1: none given)                      | the popped pairs|
/// | `ZREMRANGEBYRANK`   | key start stop                                  | members removed |
/// | `ZREMRANGEBYSCORE`  | key min max (normalized bounds)                 | members removed |
/// | `ZREMRANGEBYLEX`    | key min max                                     | members removed |
///
/// The front end checks every argument before it proposes, so a syntax
/// error wins over `WRONGTYPE` as in Redis, and it writes scores and score
/// bounds as the 16 hex digits of the double's bits (`score_arg`): text to
/// double happens once, on the front end, with Redis's `strtod` rules, and
/// `apply()` only decodes bits, which is the same on every platform.
/// Increments are added in binary64 in `apply()` (Requirement 38.4).
///
/// Replies are built in their RESP3 shape (scores as doubles, pairs of
/// member and score as two-element arrays); the gateway flattens the pairs
/// for a RESP2 client (`redis_flatten_pairs`), which is what Redis sends.
///
/// Reads parse their arguments with `parse_zset_read` on the front end
/// (errors before the key lookup, as Redis orders them) and evaluate them
/// with `evaluate_redis_zset_read` where the key lives.
///
/// Scores print as Redis prints them (redis_double_text.hpp). A score of
/// -0 is stored as 0 while the set is small enough for Redis's listpack
/// encoding (Redis 7.2+ stores an integral listpack score as an integer)
/// and as -0 beyond it, so `ZSCORE` answers as Redis does either side.

#include <kythira/redis/redis_command_ids.hpp>
#include <kythira/redis/redis_double_text.hpp>
#include <kythira/redis/redis_hash_exec.hpp>
#include <kythira/redis/redis_kv_commands.hpp>
#include <kythira/redis/redis_reply.hpp>
#include <kythira/redis/redis_string_exec.hpp>
#include <kythira/redis/redis_value.hpp>
#include <kythira/redis/resp_protocol.hpp>

#include <algorithm>
#include <bit>
#include <cerrno>
#include <charconv>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <limits>
#include <memory>
#include <optional>
#include <random>
#include <span>
#include <string>
#include <string_view>
#include <type_traits>
#include <variant>
#include <vector>

namespace kythira {

namespace redis_zset_detail {

inline constexpr std::string_view k_not_float = "ERR value is not a valid float";
inline constexpr std::string_view k_not_integer = "ERR value is not an integer or out of range";
inline constexpr std::string_view k_bad_score_range = "ERR min or max is not a float";
inline constexpr std::string_view k_bad_lex_range = "ERR min or max not valid string range item";
inline constexpr std::string_view k_nan_result = "ERR resulting score is not a number (NaN)";

/// ZADD's option bits, as the record carries them.
inline constexpr unsigned k_nx = 1U;
inline constexpr unsigned k_xx = 2U;
inline constexpr unsigned k_gt = 4U;
inline constexpr unsigned k_lt = 8U;
inline constexpr unsigned k_ch = 16U;
inline constexpr unsigned k_incr = 32U;

/// Redis's `zset-max-listpack-entries` and `zset-max-listpack-value`.
inline constexpr std::size_t k_listpack_entries = 128;
inline constexpr std::size_t k_listpack_value = 64;

[[nodiscard]] inline auto is_zset_write(redis_command_id id) noexcept -> bool {
    switch (id) {
        case redis_command_id::zadd:
        case redis_command_id::zincrby:
        case redis_command_id::zrem:
        case redis_command_id::zpopmin:
        case redis_command_id::zpopmax:
        case redis_command_id::zremrangebyrank:
        case redis_command_id::zremrangebyscore:
        case redis_command_id::zremrangebylex:
            return true;
        default:
            return false;
    }
}

/// Single-key sorted-set reads the data side evaluates.
[[nodiscard]] inline auto is_zset_read(redis_command_id id) noexcept -> bool {
    switch (id) {
        case redis_command_id::zcard:
        case redis_command_id::zscore:
        case redis_command_id::zmscore:
        case redis_command_id::zrank:
        case redis_command_id::zrevrank:
        case redis_command_id::zcount:
        case redis_command_id::zlexcount:
        case redis_command_id::zrange:
        case redis_command_id::zrangebyscore:
        case redis_command_id::zrevrangebyscore:
        case redis_command_id::zrangebylex:
        case redis_command_id::zrevrangebylex:
        case redis_command_id::zrevrange:
        case redis_command_id::zrandmember:
            return true;
        default:
            return false;
    }
}

/// `text` as a C string would read it: up to its first NUL. Redis hands its
/// range parsers `sds` buffers as C strings, so a NUL ends the argument.
[[nodiscard]] inline auto c_string(std::string_view text) -> std::string {
    return std::string(text.substr(0, text.find('\0')));
}

/// A score as `ZADD` and `ZINCRBY` read it (Redis's getDoubleFromObject):
/// all of `text` must be a `strtod` number, no leading space, no NaN, and
/// no overflow to infinity or underflow to zero.
[[nodiscard]] inline auto parse_score(std::string_view text) -> std::optional<double> {
    if (text.empty() || text.find('\0') != std::string_view::npos) {
        return std::nullopt;
    }
    const std::string s(text);
    if (s[0] == ' ' || (s[0] >= '\t' && s[0] <= '\r')) {
        return std::nullopt;
    }
    errno = 0;
    char* end = nullptr;
    const double v = std::strtod(s.c_str(), &end);
    if (end != s.c_str() + s.size() || std::isnan(v) ||
        (errno == ERANGE && (std::isinf(v) || v == 0))) {
        return std::nullopt;
    }
    return v;
}

/// The record's form of a score: the 16 hex digits of its bits.
[[nodiscard]] inline auto score_arg(double v) -> std::string {
    static constexpr std::string_view digits = "0123456789abcdef";
    auto bits = std::bit_cast<std::uint64_t>(v);
    std::string out(16, '0');
    for (std::size_t i = 16; i-- > 0;) {
        out[i] = digits[bits & 0xFU];
        bits >>= 4U;
    }
    return out;
}

/// A score `score_arg` wrote; never NaN.
[[nodiscard]] inline auto parse_score_arg(std::string_view text) -> std::optional<double> {
    std::uint64_t bits = 0;
    if (text.size() != 16) {
        return std::nullopt;
    }
    const auto [p, ec] = std::from_chars(text.data(), text.data() + text.size(), bits, 16);
    if (ec != std::errc{} || p != text.data() + text.size()) {
        return std::nullopt;
    }
    const auto v = std::bit_cast<double>(bits);
    return std::isnan(v) ? std::nullopt : std::optional(v);
}

/// One end of a score range.
struct score_bound {
    double _value = 0;
    bool _exclusive = false;
};

/// A client's score bound (Redis's zslParseRange): an optional `(` for an
/// open end, then `strtod` up to the end of the C string, never NaN. Redis
/// checks nothing else here, so an empty bound is 0 and `1e999` is inf.
[[nodiscard]] inline auto parse_score_bound(std::string_view text) -> std::optional<score_bound> {
    auto s = c_string(text);
    score_bound out;
    std::size_t at = 0;
    if (!s.empty() && s[0] == '(') {
        out._exclusive = true;
        at = 1;
    }
    char* end = nullptr;
    out._value = std::strtod(s.c_str() + at, &end);
    if (*end != '\0' || std::isnan(out._value)) {
        return std::nullopt;
    }
    return out;
}

/// The record's form of a score bound: `[` or `(`, then `score_arg`.
[[nodiscard]] inline auto bound_arg(const score_bound& b) -> std::string {
    return (b._exclusive ? "(" : "[") + score_arg(b._value);
}

[[nodiscard]] inline auto parse_bound_arg(std::string_view text) -> std::optional<score_bound> {
    if (text.size() != 17 || (text[0] != '(' && text[0] != '[')) {
        return std::nullopt;
    }
    const auto v = parse_score_arg(text.substr(1));
    if (!v) {
        return std::nullopt;
    }
    return score_bound{*v, text[0] == '('};
}

/// One end of a lex range: `-`, `+`, or a member, open or closed.
struct lex_bound {
    enum class kind : std::uint8_t {
        min,
        max,
        value
    };
    kind _kind = kind::value;
    std::string _value;
    bool _exclusive = false;
};

/// A client's lex bound (Redis's zslParseLexRangeItem), read as a C string.
[[nodiscard]] inline auto parse_lex_bound(std::string_view text) -> std::optional<lex_bound> {
    if (text.empty()) {
        return std::nullopt;
    }
    lex_bound out;
    switch (text[0]) {
        case '+':
        case '-':
            if (text.size() > 1 && text[1] != '\0') {
                return std::nullopt;
            }
            out._kind = text[0] == '+' ? lex_bound::kind::max : lex_bound::kind::min;
            out._exclusive = true;
            return out;
        case '(':
        case '[':
            out._exclusive = text[0] == '(';
            out._value = std::string(text.substr(1));
            return out;
        default:
            return std::nullopt;
    }
}

[[nodiscard]] inline auto above_min(const score_bound& min, double score) noexcept -> bool {
    return min._exclusive ? score > min._value : score >= min._value;
}
[[nodiscard]] inline auto below_max(const score_bound& max, double score) noexcept -> bool {
    return max._exclusive ? score < max._value : score <= max._value;
}
[[nodiscard]] inline auto above_min(const lex_bound& min, std::string_view member) -> bool {
    switch (min._kind) {
        case lex_bound::kind::min:
            return true;
        case lex_bound::kind::max:
            return false;
        default:
            return min._exclusive ? member > min._value : member >= min._value;
    }
}
[[nodiscard]] inline auto below_max(const lex_bound& max, std::string_view member) -> bool {
    switch (max._kind) {
        case lex_bound::kind::max:
            return true;
        case lex_bound::kind::min:
            return false;
        default:
            return max._exclusive ? member < max._value : member <= max._value;
    }
}

/// The ranks `[first, last)` of the elements inside a score range.
[[nodiscard]] inline auto score_span(const redis_zset& z, const score_bound& min,
                                     const score_bound& max)
    -> std::pair<std::size_t, std::size_t> {
    const auto first =
        z.partition([&](const redis_zset_entry& e) { return !above_min(min, e._score); });
    const auto last =
        z.partition([&](const redis_zset_entry& e) { return below_max(max, e._score); });
    return {first, std::max(first, last)};
}

/// The ranks `[first, last)` of the elements inside a lex range. As in
/// Redis, lex ranges assume every element has the same score; the answer
/// for a set with several scores is whatever the walk finds.
[[nodiscard]] inline auto lex_span(const redis_zset& z, const lex_bound& min, const lex_bound& max)
    -> std::pair<std::size_t, std::size_t> {
    const auto first =
        z.partition([&](const redis_zset_entry& e) { return !above_min(min, e._member); });
    const auto last =
        z.partition([&](const redis_zset_entry& e) { return below_max(max, e._member); });
    return {first, std::max(first, last)};
}

/// Redis's rank window: negative indexes from the end, clamped. Empty when
/// `first > last`.
[[nodiscard]] inline auto rank_window(std::int64_t start, std::int64_t stop, std::size_t size)
    -> std::pair<std::size_t, std::size_t> {
    const auto n = static_cast<std::int64_t>(size);
    if (start < 0) {
        start += n;
    }
    if (stop < 0) {
        stop += n;
    }
    start = std::max<std::int64_t>(start, 0);
    if (start > stop || start >= n) {
        return {1, 0};
    }
    stop = std::min(stop, n - 1);
    return {static_cast<std::size_t>(start), static_cast<std::size_t>(stop)};
}

/// The score reply.
[[nodiscard]] inline auto score_reply(double v) -> redis_reply {
    return redis_reply::double_value(redis_double_text(v));
}

/// A member and its score as a pair.
[[nodiscard]] inline auto pair_reply(const redis_zset_entry& e) -> redis_reply {
    return redis_reply::array({redis_reply::bulk(e._member), score_reply(e._score)});
}

/// What `OBJECT ENCODING` would say for a set of `size` members whose
/// longest is `longest` bytes.
[[nodiscard]] inline auto listpack_sized(std::size_t size, std::size_t longest) noexcept -> bool {
    return size <= k_listpack_entries && longest <= k_listpack_value;
}

[[nodiscard]] inline auto longest_member(const redis_zset& z) -> std::size_t {
    std::size_t out = 0;
    z.for_each([&](const redis_zset_entry& e) { out = std::max(out, e._member.size()); });
    return out;
}

/// The score a set stores for `v` once it holds `size` members, the
/// longest `longest` bytes: -0 becomes 0 in a listpack-sized set.
[[nodiscard]] inline auto stored_score(double v, std::size_t size, std::size_t longest) noexcept
    -> double {
    return v == 0 && std::signbit(v) && listpack_sized(size, longest) ? 0.0 : v;
}

/// What a sorted-set read asks, as `parse_zset_read` reads it.
struct read_query {
    enum class kind : std::uint8_t {
        rank,
        score,
        lex
    };
    kind _kind = kind::rank;
    bool _reverse = false;
    bool _with_scores = false;
    std::int64_t _start = 0;
    std::int64_t _stop = 0;
    score_bound _score_min;
    score_bound _score_max;
    lex_bound _lex_min;
    lex_bound _lex_max;
    std::int64_t _offset = 0;
    std::int64_t _limit = -1;
    /// ZRANDMEMBER's count, when given.
    std::optional<std::int64_t> _count;
};

/// Reads a range command's arguments after the key, as
/// zrangeGenericCommand does: options first, then the range. `id` fixes
/// the range kind and direction for the legacy forms.
[[nodiscard]] inline auto parse_range(redis_command_id id, std::span<const std::string> args)
    -> std::variant<read_query, redis_reply> {
    using kind = read_query::kind;
    const auto error = [](std::string_view text) { return redis_reply::error(std::string(text)); };
    read_query q;
    std::optional<kind> fixed_kind;
    std::optional<bool> fixed_reverse;
    switch (id) {
        case redis_command_id::zrangebyscore:
            fixed_kind = kind::score;
            fixed_reverse = false;
            break;
        case redis_command_id::zrevrangebyscore:
            fixed_kind = kind::score;
            fixed_reverse = true;
            break;
        case redis_command_id::zrangebylex:
            fixed_kind = kind::lex;
            fixed_reverse = false;
            break;
        case redis_command_id::zrevrangebylex:
            fixed_kind = kind::lex;
            fixed_reverse = true;
            break;
        case redis_command_id::zrevrange:
            fixed_kind = kind::rank;
            fixed_reverse = true;
            break;
        default:
            break;
    }
    if (args.size() < 2) {
        return error(redis_string_detail::k_syntax);
    }
    std::optional<kind> chosen = fixed_kind;
    std::optional<bool> reverse = fixed_reverse;
    bool limited = false;
    for (std::size_t j = 2; j < args.size(); ++j) {
        const auto opt = resp_to_upper(args[j]);
        const auto left = args.size() - j - 1;
        if (opt == "WITHSCORES") {
            q._with_scores = true;
        } else if (opt == "LIMIT" && left >= 2) {
            const auto off = redis_string_detail::parse_int64(args[j + 1]);
            const auto lim = redis_string_detail::parse_int64(args[j + 2]);
            if (!off || !lim) {
                return error(k_not_integer);
            }
            q._offset = *off;
            q._limit = *lim;
            limited = true;
            j += 2;
        } else if (!fixed_reverse && !reverse && opt == "REV") {
            reverse = true;
        } else if (!fixed_kind && !chosen && opt == "BYLEX") {
            chosen = kind::lex;
        } else if (!fixed_kind && !chosen && opt == "BYSCORE") {
            chosen = kind::score;
        } else {
            return error(redis_string_detail::k_syntax);
        }
    }
    q._kind = chosen.value_or(kind::rank);
    q._reverse = reverse.value_or(false);
    // Redis's own test is `limit != -1`, so `LIMIT 0 -1` with a rank range
    // passes.
    if (limited && q._limit != -1 && q._kind == kind::rank) {
        return error(
            "ERR syntax error, LIMIT is only supported in combination with either BYSCORE or "
            "BYLEX");
    }
    if (q._with_scores && q._kind == kind::lex) {
        return error("ERR syntax error, WITHSCORES not supported in combination with BYLEX");
    }
    // Reversed score and lex ranges name the maximum first.
    const bool swap = q._reverse && q._kind != kind::rank;
    const auto& lo = swap ? args[1] : args[0];
    const auto& hi = swap ? args[0] : args[1];
    switch (q._kind) {
        case kind::rank: {
            const auto a = redis_string_detail::parse_int64(lo);
            const auto b = redis_string_detail::parse_int64(hi);
            if (!a || !b) {
                return error(k_not_integer);
            }
            q._start = *a;
            q._stop = *b;
            break;
        }
        case kind::score: {
            const auto a = parse_score_bound(lo);
            const auto b = parse_score_bound(hi);
            if (!a || !b) {
                return error(k_bad_score_range);
            }
            q._score_min = *a;
            q._score_max = *b;
            break;
        }
        case kind::lex: {
            auto a = parse_lex_bound(lo);
            auto b = parse_lex_bound(hi);
            if (!a || !b) {
                return error(k_bad_lex_range);
            }
            q._lex_min = std::move(*a);
            q._lex_max = std::move(*b);
            break;
        }
    }
    return q;
}

/// Checks a single-key read's arguments after the key, in Redis's order;
/// the query, or the error the client gets before the key is looked up.
[[nodiscard]] inline auto parse_zset_read(redis_command_id id, std::span<const std::string> args)
    -> std::variant<read_query, redis_reply> {
    const auto error = [](std::string_view text) { return redis_reply::error(std::string(text)); };
    read_query q;
    switch (id) {
        case redis_command_id::zrank:
        case redis_command_id::zrevrank:
            if (args.size() == 2) {
                if (resp_to_upper(args[1]) != "WITHSCORE") {
                    return error(redis_string_detail::k_syntax);
                }
                q._with_scores = true;
            }
            return q;
        case redis_command_id::zcount: {
            const auto a = parse_score_bound(args[0]);
            const auto b = parse_score_bound(args[1]);
            if (!a || !b) {
                return error(k_bad_score_range);
            }
            q._kind = read_query::kind::score;
            q._score_min = *a;
            q._score_max = *b;
            return q;
        }
        case redis_command_id::zlexcount: {
            auto a = parse_lex_bound(args[0]);
            auto b = parse_lex_bound(args[1]);
            if (!a || !b) {
                return error(k_bad_lex_range);
            }
            q._kind = read_query::kind::lex;
            q._lex_min = std::move(*a);
            q._lex_max = std::move(*b);
            return q;
        }
        case redis_command_id::zrange:
        case redis_command_id::zrangebyscore:
        case redis_command_id::zrevrangebyscore:
        case redis_command_id::zrangebylex:
        case redis_command_id::zrevrangebylex:
        case redis_command_id::zrevrange:
            return parse_range(id, args);
        case redis_command_id::zrandmember: {
            if (args.empty()) {
                return q;
            }
            const auto n = redis_string_detail::parse_int64(args[0]);
            if (!n) {
                return error(k_not_integer);
            }
            if (*n == std::numeric_limits<std::int64_t>::min()) {
                return error("ERR value is out of range");
            }
            if (args.size() > 2 || (args.size() == 2 && resp_to_upper(args[1]) != "WITHSCORES")) {
                return error(redis_string_detail::k_syntax);
            }
            if (args.size() == 2) {
                q._with_scores = true;
                constexpr auto half = std::numeric_limits<std::int64_t>::max() / 2;
                if (*n < -half || *n > half) {
                    return error("ERR value is out of range");
                }
            }
            q._count = n;
            return q;
        }
        default:
            return q;
    }
}

/// The elements of a range query, in reply order.
inline auto range_entries(const redis_zset& z, const read_query& q)
    -> std::vector<const redis_zset_entry*> {
    std::vector<const redis_zset_entry*> out;
    const auto push = [&](std::size_t, const redis_zset_entry& e) {
        out.push_back(&e);
        return true;
    };
    if (q._kind == read_query::kind::rank) {
        const auto [first, last] = rank_window(q._start, q._stop, z.size());
        if (first > last) {
            return out;
        }
        if (q._reverse) {
            const auto n = z.size();
            z.visit_backwards(n - 1 - first, n - 1 - last, push);
        } else {
            z.visit(first, last, push);
        }
        return out;
    }
    const auto [first, end] = q._kind == read_query::kind::score
                                  ? score_span(z, q._score_min, q._score_max)
                                  : lex_span(z, q._lex_min, q._lex_max);
    // A negative offset skips everything (Redis's `while (offset--)`), and
    // an offset past the end finds nothing; a negative limit is no limit.
    if (q._offset < 0 || first >= end || static_cast<std::uint64_t>(q._offset) >= end - first) {
        return out;
    }
    const auto skip = static_cast<std::size_t>(q._offset);
    const auto available = end - first - skip;
    const auto count =
        q._limit < 0 ? available : std::min(available, static_cast<std::size_t>(q._limit));
    if (count == 0) {
        return out;
    }
    if (q._reverse) {
        const auto top = end - 1 - skip;
        z.visit_backwards(top, top + 1 - count, push);
    } else {
        z.visit(first + skip, first + skip + count - 1, push);
    }
    return out;
}

}  // namespace redis_zset_detail

/// Applies one sorted-set `exec` record at command time `t`. `Store` is the
/// interface `apply_redis_hash_exec` takes. Returns `nullopt` for a command
/// id this file does not apply.
template<typename Store>
auto apply_redis_zset_exec(Store& store, const redis_kv_exec_command& c, std::uint64_t t)
    -> std::optional<redis_reply> {
    using namespace redis_string_detail;
    using namespace redis_zset_detail;
    const auto id = static_cast<redis_command_id>(c._command_id);
    if (!is_zset_write(id)) {
        return std::nullopt;
    }
    const auto& a = c._args;
    const auto syntax = [] { return redis_reply::error(std::string(k_syntax)); };
    const auto wrongtype = [] { return redis_reply::error(std::string(k_redis_wrongtype)); };
    const auto conflict = [] { return redis_reply::error(std::string(k_conflict)); };
    const auto live = [&](const std::string& key) {
        auto e = store.find(key);
        if (e && e->_expire_at_ms != 0 && e->_expire_at_ms <= t) {
            e = nullptr;
        }
        return e;
    };
    using handle_type = decltype(live(std::string{}));
    using entry_type = std::remove_cvref_t<decltype(*std::declval<handle_type>())>;
    if constexpr (!requires(entry_type e) { e._zset; }) {
        return redis_reply::error("ERR sorted sets are not supported on this store");
    } else {
        const auto is_zset = [](const handle_type& e) {
            return !e || redis_entry_type(*e) == redis_value_type::zset;
        };
        // Installs `next` under `key` with `expire`, or deletes the key when
        // it emptied.
        const auto install = [&](const std::string& key, redis_zset next, std::uint64_t expire) {
            if (next.empty()) {
                (void)store.erase(key);
                return;
            }
            auto e = std::make_shared<entry_type>();
            e->_type = redis_value_type::zset;
            e->_expire_at_ms = expire;
            e->_zset = std::make_shared<const redis_zset>(std::move(next));
            store.put_entry(key, std::move(e));
        };
        const auto over_limits = [](const redis_zset& z, std::uint64_t max_bytes,
                                    std::uint64_t max_count) -> std::optional<redis_reply> {
            if (z.size() > max_count) {
                return redis_hash_detail::limit_error(max_count, "elements");
            }
            if (z.bytes() > max_bytes) {
                return redis_hash_detail::limit_error(max_bytes, "bytes");
            }
            return std::nullopt;
        };
        // Removes ranks `[first, end)` from `key`'s set.
        const auto remove_ranks = [&](const handle_type& e, std::size_t first,
                                      std::size_t end) -> redis_reply {
            if (first >= end) {
                return redis_reply::integer(0);
            }
            if (!may_mutate_key(c, 0)) {
                return conflict();
            }
            redis_zset next = *e->_zset;
            std::vector<std::string> doomed;
            doomed.reserve(end - first);
            e->_zset->visit(first, end - 1, [&](std::size_t, const redis_zset_entry& x) {
                doomed.push_back(x._member);
                return true;
            });
            for (const auto& m : doomed) {
                next.erase(m);
            }
            install(a[0], std::move(next), e->_expire_at_ms);
            return redis_reply::integer(static_cast<std::int64_t>(doomed.size()));
        };

        if (a.empty()) {
            return syntax();
        }

        switch (id) {
            case redis_command_id::zadd:
            case redis_command_id::zincrby: {
                const bool zincrby = id == redis_command_id::zincrby;
                const std::size_t first_pair = zincrby ? 3 : 4;
                if (a.size() < first_pair + 2 || (a.size() - first_pair) % 2 != 0) {
                    return syntax();
                }
                const auto max_bytes = parse_u64(a[1]);
                const auto max_count = parse_u64(a[2]);
                const auto flags = zincrby ? std::optional<std::uint64_t>(k_incr) : parse_u64(a[3]);
                if (!max_bytes || !max_count || !flags) {
                    return syntax();
                }
                const bool nx = (*flags & k_nx) != 0;
                const bool xx = (*flags & k_xx) != 0;
                const bool gt = (*flags & k_gt) != 0;
                const bool lt = (*flags & k_lt) != 0;
                const bool ch = (*flags & k_ch) != 0;
                const bool incr = (*flags & k_incr) != 0;
                std::vector<double> scores;
                for (std::size_t i = first_pair; i < a.size(); i += 2) {
                    const auto v = parse_score_arg(a[i]);
                    if (!v) {
                        return syntax();
                    }
                    scores.push_back(*v);
                }
                if (incr && scores.size() != 1) {
                    return syntax();
                }
                const auto e = live(a[0]);
                if (!is_zset(e)) {
                    return wrongtype();
                }
                const auto no_change = [&] {
                    return incr ? redis_reply::null() : redis_reply::integer(0);
                };
                if (!e && xx) {
                    return no_change();
                }
                redis_zset next = e ? *e->_zset : redis_zset{};
                std::size_t longest = e ? longest_member(next) : 0;
                std::int64_t added = 0;
                std::int64_t updated = 0;
                std::int64_t processed = 0;
                double last_score = 0;
                for (std::size_t j = 0; j < scores.size(); ++j) {
                    const auto& member = a[first_pair + 1 + 2 * j];
                    double score = scores[j];
                    const auto old = next.score(member);
                    if (old) {
                        if (nx) {
                            continue;
                        }
                        if (incr) {
                            score += *old;
                            if (std::isnan(score)) {
                                return redis_reply::error(std::string(k_nan_result));
                            }
                        }
                        if ((lt && score >= *old) || (gt && score <= *old)) {
                            continue;
                        }
                        ++processed;
                        last_score = score;
                        if (score != *old) {
                            bool fresh = false;
                            next.put(member, stored_score(score, next.size(), longest), fresh);
                            ++updated;
                        }
                        continue;
                    }
                    if (xx) {
                        continue;
                    }
                    longest = std::max(longest, member.size());
                    const auto stored = stored_score(score, next.size() + 1, longest);
                    bool fresh = false;
                    next.put(member, stored, fresh);
                    ++added;
                    ++processed;
                    last_score = stored;
                }
                if (added + updated != 0) {
                    if (added != 0) {
                        if (auto over = over_limits(next, *max_bytes, *max_count)) {
                            return over;
                        }
                    }
                    if (e && !may_mutate_key(c, 0)) {
                        return conflict();
                    }
                    install(a[0], std::move(next), e ? e->_expire_at_ms : 0);
                }
                if (incr) {
                    return processed != 0 ? score_reply(last_score) : redis_reply::null();
                }
                return redis_reply::integer(ch ? added + updated : added);
            }
            case redis_command_id::zrem: {
                if (a.size() < 2) {
                    return syntax();
                }
                const auto e = live(a[0]);
                if (!is_zset(e)) {
                    return wrongtype();
                }
                if (!e) {
                    return redis_reply::integer(0);
                }
                redis_zset next = *e->_zset;
                std::int64_t removed = 0;
                for (std::size_t i = 1; i < a.size(); ++i) {
                    removed += next.erase(a[i]) ? 1 : 0;
                }
                if (removed != 0) {
                    if (!may_mutate_key(c, 0)) {
                        return conflict();
                    }
                    install(a[0], std::move(next), e->_expire_at_ms);
                }
                return redis_reply::integer(removed);
            }
            case redis_command_id::zpopmin:
            case redis_command_id::zpopmax: {
                if (a.size() != 2) {
                    return syntax();
                }
                const auto count = parse_int64(a[1]);
                if (!count || *count < -1) {
                    return syntax();
                }
                const auto e = live(a[0]);
                if (!is_zset(e)) {
                    return wrongtype();
                }
                if (!e || *count == 0) {
                    return redis_reply::array({});
                }
                const auto n = *count < 0
                                   ? std::size_t{1}
                                   : static_cast<std::size_t>(std::min<std::uint64_t>(
                                         static_cast<std::uint64_t>(*count), e->_zset->size()));
                if (!may_mutate_key(c, 0)) {
                    return conflict();
                }
                const auto& z = *e->_zset;
                std::vector<redis_zset_entry> popped;
                popped.reserve(n);
                const auto take = [&](std::size_t, const redis_zset_entry& x) {
                    popped.push_back(x);
                    return true;
                };
                if (id == redis_command_id::zpopmin) {
                    z.visit(0, n - 1, take);
                } else {
                    z.visit_backwards(z.size() - 1, z.size() - n, take);
                }
                redis_zset next = z;
                for (const auto& x : popped) {
                    next.erase(x._member);
                }
                install(a[0], std::move(next), e->_expire_at_ms);
                std::vector<redis_reply> out;
                if (*count < 0) {
                    out.push_back(redis_reply::bulk(popped.front()._member));
                    out.push_back(score_reply(popped.front()._score));
                    return redis_reply::array(std::move(out));
                }
                out.reserve(popped.size());
                for (const auto& x : popped) {
                    out.push_back(pair_reply(x));
                }
                return redis_reply::array(std::move(out));
            }
            case redis_command_id::zremrangebyrank:
            case redis_command_id::zremrangebyscore:
            case redis_command_id::zremrangebylex: {
                if (a.size() != 3) {
                    return syntax();
                }
                std::optional<std::int64_t> start;
                std::optional<std::int64_t> stop;
                std::optional<score_bound> smin;
                std::optional<score_bound> smax;
                std::optional<lex_bound> lmin;
                std::optional<lex_bound> lmax;
                if (id == redis_command_id::zremrangebyrank) {
                    start = parse_int64(a[1]);
                    stop = parse_int64(a[2]);
                    if (!start || !stop) {
                        return syntax();
                    }
                } else if (id == redis_command_id::zremrangebyscore) {
                    smin = parse_bound_arg(a[1]);
                    smax = parse_bound_arg(a[2]);
                    if (!smin || !smax) {
                        return syntax();
                    }
                } else {
                    lmin = parse_lex_bound(a[1]);
                    lmax = parse_lex_bound(a[2]);
                    if (!lmin || !lmax) {
                        return syntax();
                    }
                }
                const auto e = live(a[0]);
                if (!is_zset(e)) {
                    return wrongtype();
                }
                if (!e) {
                    return redis_reply::integer(0);
                }
                const auto& z = *e->_zset;
                if (start) {
                    const auto [first, last] = rank_window(*start, *stop, z.size());
                    return first > last ? redis_reply::integer(0)
                                        : remove_ranks(e, first, last + 1);
                }
                const auto [first, end] =
                    smin ? score_span(z, *smin, *smax) : lex_span(z, *lmin, *lmax);
                return remove_ranks(e, first, end);
            }
            default:
                return std::nullopt;
        }
    }
}

/// The read of `id` on a sorted set (`zset` null when absent). `args` are
/// the arguments after the key, already accepted by `parse_zset_read`.
[[nodiscard]] inline auto evaluate_redis_zset_read(const redis_zset* zset, redis_command_id id,
                                                   std::span<const std::string> args)
    -> std::optional<redis_reply> {
    using namespace redis_zset_detail;
    if (!is_zset_read(id)) {
        return std::nullopt;
    }
    auto parsed = parse_zset_read(id, args);
    if (auto* error = std::get_if<redis_reply>(&parsed)) {
        return std::move(*error);
    }
    const auto& q = std::get<read_query>(parsed);
    const redis_zset empty;
    const redis_zset& z = zset != nullptr ? *zset : empty;
    switch (id) {
        case redis_command_id::zcard:
            return redis_reply::integer(static_cast<std::int64_t>(z.size()));
        case redis_command_id::zscore: {
            const auto v = args.empty() ? std::nullopt : z.score(args[0]);
            return v ? score_reply(*v) : redis_reply::null();
        }
        case redis_command_id::zmscore: {
            std::vector<redis_reply> out;
            out.reserve(args.size());
            for (const auto& m : args) {
                const auto v = z.score(m);
                out.push_back(v ? score_reply(*v) : redis_reply::null());
            }
            return redis_reply::array(std::move(out));
        }
        case redis_command_id::zrank:
        case redis_command_id::zrevrank: {
            const auto v = args.empty() ? std::nullopt : z.score(args[0]);
            if (!v) {
                return q._with_scores ? redis_reply::null_array() : redis_reply::null();
            }
            auto rank = z.rank_of(*v, args[0]);
            if (id == redis_command_id::zrevrank) {
                rank = z.size() - 1 - rank;
            }
            if (!q._with_scores) {
                return redis_reply::integer(static_cast<std::int64_t>(rank));
            }
            return redis_reply::array(
                {redis_reply::integer(static_cast<std::int64_t>(rank)), score_reply(*v)});
        }
        case redis_command_id::zcount: {
            const auto [first, end] = score_span(z, q._score_min, q._score_max);
            return redis_reply::integer(static_cast<std::int64_t>(end - first));
        }
        case redis_command_id::zlexcount: {
            const auto [first, end] = lex_span(z, q._lex_min, q._lex_max);
            return redis_reply::integer(static_cast<std::int64_t>(end - first));
        }
        case redis_command_id::zrandmember: {
            auto& engine = redis_hash_detail::random_engine();
            if (!q._count) {
                if (z.empty()) {
                    return redis_reply::null();
                }
                std::uniform_int_distribution<std::size_t> pick(0, z.size() - 1);
                return redis_reply::bulk(z.at(pick(engine))._member);
            }
            const auto emit = [&](const redis_zset_entry& e) {
                return q._with_scores ? pair_reply(e) : redis_reply::bulk(e._member);
            };
            std::vector<redis_reply> out;
            const auto count = *q._count;
            if (count == 0 || z.empty()) {
                return redis_reply::array({});
            }
            if (count < 0) {
                std::uniform_int_distribution<std::size_t> pick(0, z.size() - 1);
                const auto n = static_cast<std::size_t>(-count);
                out.reserve(n);
                for (std::size_t i = 0; i < n; ++i) {
                    out.push_back(emit(z.at(pick(engine))));
                }
            } else if (static_cast<std::uint64_t>(count) >= z.size()) {
                z.for_each([&](const redis_zset_entry& e) { out.push_back(emit(e)); });
            } else {
                std::vector<std::size_t> ranks(z.size());
                for (std::size_t i = 0; i < ranks.size(); ++i) {
                    ranks[i] = i;
                }
                std::vector<std::size_t> picked;
                std::ranges::sample(ranks, std::back_inserter(picked),
                                    static_cast<std::ptrdiff_t>(count), engine);
                std::ranges::shuffle(picked, engine);
                for (const auto r : picked) {
                    out.push_back(emit(z.at(r)));
                }
            }
            return redis_reply::array(std::move(out));
        }
        default: {
            const auto entries = range_entries(z, q);
            std::vector<redis_reply> out;
            out.reserve(entries.size());
            for (const auto* e : entries) {
                out.push_back(q._with_scores ? pair_reply(*e) : redis_reply::bulk(e->_member));
            }
            return redis_reply::array(std::move(out));
        }
    }
}

/// `OBJECT ENCODING` of a sorted set under Redis 7.2's defaults: a
/// `listpack` for at most 128 members of at most 64 bytes, else a
/// `skiplist`.
[[nodiscard]] inline auto redis_zset_encoding(const redis_zset& z) -> std::string {
    return redis_zset_detail::listpack_sized(z.size(), redis_zset_detail::longest_member(z))
               ? "listpack"
               : "skiplist";
}

}  // namespace kythira
