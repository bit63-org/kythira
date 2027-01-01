// Copyright (c) 2027 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file redis_sort.hpp
/// `SORT` and `SORT_RO` (.kiro/specs/redis-general-data-types/ task 42,
/// Requirement 42.2), as Redis 7.4's `sortCommandGeneric` (sort.c) parses,
/// sorts and answers them.
///
/// The front end runs the whole command where the client is: it reads the
/// key to sort (a list, set or sorted set) and every key a `BY` or `GET`
/// pattern names, here or from their nodes, and evaluates the answer with
/// `evaluate_redis_sort`. Patterns name keys the command does not declare,
/// so a pattern key on another group than the sorted key needs
/// transactions, or the command answers `-CROSSSLOT` (design D15). `STORE`
/// writes what the front end read, as `GEOSEARCHSTORE` does (D12): the
/// record names only the destination and carries the result, and
/// `apply_redis_sort_exec` writes it as a list, replacing any type, with
/// no deadline, or deletes it when the result is empty.
///
/// Kept from Redis, step for step: the option loop and its errors (an
/// option's error at its position, `BY` and `GET` refused without read
/// access to every key), `BY` without `*` turning sorting off for good
/// (a later `BY` with `*` does not turn it back on), a set sorted by a
/// constant `BY` sorted `ALPHA` anyway under `STORE` or in a script,
/// `LIMIT`'s clamping, the direct range of a list or sorted set that is
/// not sorted (`DESC` walks it from the end), `strtod` scores with Redis's
/// end, range and NaN checks, numeric ties broken by the elements' bytes,
/// `ALPHA` comparing as `strcoll` in the C locale (up to the first NUL)
/// unless storing (all the bytes), a missing `BY` value sorting as 0 or
/// first, and `GET`'s nil (an empty string when storing).
///
/// Not kept: Redis sorts with `qsort`, or `pqsort` for `BY` with `LIMIT`,
/// so elements `ALPHA BY` cannot tell apart come in no promised order.
/// Here they keep the source's order (a list's, a set's byte order, a
/// sorted set's rank order), which `DESC` does not reverse, as Redis's
/// comparison does not; a set sorted by a constant `BY` outside `STORE`
/// and scripts comes in byte order, where Redis's is its hash table's
/// (D2).

#include <kythira/redis/redis_command_ids.hpp>
#include <kythira/redis/redis_hash_exec.hpp>
#include <kythira/redis/redis_kv_commands.hpp>
#include <kythira/redis/redis_reply.hpp>
#include <kythira/redis/redis_string_exec.hpp>
#include <kythira/redis/redis_value.hpp>

#include <algorithm>
#include <cerrno>
#include <charconv>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <type_traits>
#include <variant>
#include <vector>

namespace kythira {

/// A parsed `SORT` call.
struct redis_sort_query {
    bool _desc = false;
    bool _alpha = false;
    /// `BY` a pattern without `*`: nothing to sort by.
    bool _dontsort = false;
    std::int64_t _limit_start = 0;
    std::int64_t _limit_count = -1;
    /// The last `BY` pattern (with or without `*`).
    std::optional<std::string> _by;
    std::vector<std::string> _gets;
    std::optional<std::string> _store;
};

/// What the key to sort holds.
enum class redis_sort_source_kind : std::uint8_t {
    none,
    list,
    set,
    zset
};

/// The key to sort, as the front end read it: its elements in the
/// source's order (a list's, a set's byte order, a sorted set's rank
/// order).
struct redis_sort_source {
    redis_sort_source_kind _kind = redis_sort_source_kind::none;
    std::vector<std::string> _elements;
};

/// A pattern key's value: a string key's bytes (`field` null) or a hash
/// field's value; nullopt when the key is absent, of another type, or the
/// field is not there.
using redis_sort_lookup =
    std::function<std::optional<std::string>(const std::string& key, const std::string* field)>;

/// The answer of `SORT`: an error, or the output in order (one value per
/// element without `GET`, else one per `GET` per element, nullopt for a
/// `GET` that found nothing).
struct redis_sort_result {
    std::optional<redis_reply> _error;
    std::vector<std::optional<std::string>> _out;
};

namespace redis_sort_detail {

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

/// Redis's string2l: an optional '-', digits, no '+', spaces or leading
/// zeros but "0" itself, within a 64-bit long.
[[nodiscard]] inline auto parse_long(std::string_view s) -> std::optional<std::int64_t> {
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

/// A value as C sees it: up to its first NUL.
[[nodiscard]] inline auto c_string(std::string_view s) -> std::string_view {
    return s.substr(0, s.find('\0'));
}

/// Redis's `strtod` score: the whole C string a number, no overflow, no
/// NaN. An empty string is 0, as `strtod` leaves it.
[[nodiscard]] inline auto score_of(std::string_view s) -> std::optional<double> {
    const std::string text(c_string(s));
    char* end = nullptr;
    errno = 0;
    const double v = std::strtod(text.c_str(), &end);
    if (*end != '\0' || errno == ERANGE || std::isnan(v)) {
        return std::nullopt;
    }
    return v;
}

/// Redis's `lookupKeyByPattern`: `#` is the element itself; a pattern
/// without `*` names nothing; else the first `*` becomes the element, and
/// a `->` after it with something after that names a hash field.
[[nodiscard]] inline auto by_pattern(const std::string& pattern, const std::string& element,
                                     const redis_sort_lookup& lookup)
    -> std::optional<std::string> {
    const auto pat = c_string(pattern);
    if (pat == "#") {
        return element;
    }
    const auto star = pat.find('*');
    if (star == std::string_view::npos) {
        return std::nullopt;
    }
    std::optional<std::string> field;
    auto arrow = pattern.find("->", star + 1);
    if (arrow != std::string::npos && arrow + 2 < pattern.size() && pattern[arrow + 2] != '\0') {
        field = pattern.substr(arrow + 2);
    } else {
        arrow = std::string::npos;
    }
    const auto postfix_end = arrow == std::string::npos ? pattern.size() : arrow;
    std::string key = pattern.substr(0, star);
    key += element;
    key += pattern.substr(star + 1, postfix_end - star - 1);
    return lookup(key, field ? &*field : nullptr);
}

}  // namespace redis_sort_detail

/// The elements of `e` in source order (a list's order, a set's sorted
/// members, a sorted set by rank), or `nullopt` for a value `SORT` cannot
/// sort (`WRONGTYPE`).
template<typename Entry>
[[nodiscard]] auto redis_sort_source_of(const Entry& e) -> std::optional<redis_sort_source> {
    redis_sort_source source;
    if constexpr (requires {
                      e._list;
                      e._set;
                      e._zset;
                  }) {
        switch (redis_entry_type(e)) {
            case redis_value_type::list:
                source._kind = redis_sort_source_kind::list;
                source._elements.reserve(e._list->size());
                e._list->visit(0, e._list->size(), [&](std::size_t, const std::string& v) {
                    source._elements.push_back(v);
                    return true;
                });
                return source;
            case redis_value_type::set:
                source._kind = redis_sort_source_kind::set;
                source._elements.reserve(e._set->size());
                e._set->for_each([&](const std::string& m) { source._elements.push_back(m); });
                return source;
            case redis_value_type::zset:
                source._kind = redis_sort_source_kind::zset;
                source._elements.reserve(e._zset->size());
                e._zset->visit(0, e._zset->size(), [&](std::size_t, const redis_zset_entry& z) {
                    source._elements.push_back(z._member);
                    return true;
                });
                return source;
            default:
                return std::nullopt;
        }
    } else {
        return std::nullopt;
    }
}

/// Where `SORT`'s `STORE` key is in `argv` (the command name first), as
/// Redis's sortGetKeys finds it: from the third argument on, stepping
/// over `LIMIT`'s two numbers and `GET`'s and `BY`'s pattern, the last
/// `STORE` with an argument after it.
[[nodiscard]] inline auto redis_sort_store_key(std::span<const std::string> argv)
    -> std::optional<std::size_t> {
    using redis_sort_detail::equals_ignoring_case;
    std::optional<std::size_t> at;
    for (std::size_t i = 2; i < argv.size(); ++i) {
        if (equals_ignoring_case(argv[i], "limit")) {
            i += 2;
        } else if (equals_ignoring_case(argv[i], "get") || equals_ignoring_case(argv[i], "by")) {
            i += 1;
        } else if (equals_ignoring_case(argv[i], "store") && i + 1 < argv.size()) {
            at = i + 1;
        }
    }
    return at;
}

/// Parses `SORT key [BY pattern] [LIMIT offset count] [GET pattern ...]
/// [ASC|DESC] [ALPHA] [STORE destination]` (`readonly`: `SORT_RO`, which
/// has no `STORE`). `full_key_access`: whether the user may read every key,
/// which `BY` and `GET` patterns need. `a` is the whole call.
[[nodiscard]] inline auto parse_redis_sort(std::span<const std::string> a, bool readonly,
                                           bool full_key_access)
    -> std::variant<redis_sort_query, redis_reply> {
    using redis_sort_detail::equals_ignoring_case;
    redis_sort_query q;
    for (std::size_t j = 2; j < a.size(); ++j) {
        const std::string_view opt = a[j];
        const std::size_t left = a.size() - j - 1;
        if (equals_ignoring_case(opt, "asc")) {
            q._desc = false;
        } else if (equals_ignoring_case(opt, "desc")) {
            q._desc = true;
        } else if (equals_ignoring_case(opt, "alpha")) {
            q._alpha = true;
        } else if (equals_ignoring_case(opt, "limit") && left >= 2) {
            const auto start = redis_sort_detail::parse_long(a[j + 1]);
            const auto count = start ? redis_sort_detail::parse_long(a[j + 2]) : std::nullopt;
            if (!start || !count) {
                return redis_reply::error("ERR value is not an integer or out of range");
            }
            q._limit_start = *start;
            q._limit_count = *count;
            j += 2;
        } else if (!readonly && equals_ignoring_case(opt, "store") && left >= 1) {
            q._store = a[j + 1];
            ++j;
        } else if (equals_ignoring_case(opt, "by") && left >= 1) {
            q._by = a[j + 1];
            if (redis_sort_detail::c_string(a[j + 1]).find('*') == std::string_view::npos) {
                q._dontsort = true;
            } else if (!full_key_access) {
                return redis_reply::error(
                    "ERR BY option of SORT denied due to insufficient ACL permissions.");
            }
            ++j;
        } else if (equals_ignoring_case(opt, "get") && left >= 1) {
            if (!full_key_access) {
                return redis_reply::error(
                    "ERR GET option of SORT denied due to insufficient ACL permissions.");
            }
            q._gets.push_back(a[j + 1]);
            ++j;
        } else {
            return redis_reply::error("ERR syntax error");
        }
    }
    return q;
}

/// Sorts `source` as `q` says. `in_script`: the call comes from a script,
/// where a set is always sorted (as under `STORE`). `lookup` reads the
/// keys the patterns name.
[[nodiscard]] inline auto evaluate_redis_sort(redis_sort_query q, const redis_sort_source& source,
                                              bool in_script, const redis_sort_lookup& lookup)
    -> redis_sort_result {
    using kind = redis_sort_source_kind;
    using redis_sort_detail::by_pattern;
    redis_sort_result result;
    const bool storing = q._store.has_value();
    auto by = q._by;
    if (q._dontsort && source._kind == kind::set && (storing || in_script)) {
        q._dontsort = false;
        q._alpha = true;
        by.reset();
    }
    const auto& all = source._elements;
    auto vectorlen = static_cast<std::int64_t>(all.size());
    std::int64_t start = std::min(std::max<std::int64_t>(q._limit_start, 0), vectorlen);
    const std::int64_t limit_count =
        std::min(std::max<std::int64_t>(q._limit_count, -1), vectorlen);
    std::int64_t end = limit_count < 0 ? vectorlen - 1 : start + limit_count - 1;
    if (start >= vectorlen) {
        start = vectorlen - 1;
        end = vectorlen - 2;
    }
    if (end >= vectorlen) {
        end = vectorlen - 1;
    }
    const bool ordered = source._kind == kind::list || source._kind == kind::zset;
    if (ordered && q._dontsort && (start != 0 || end != vectorlen - 1)) {
        vectorlen = end - start + 1;
    }

    struct item {
        const std::string* _element;
        double _score = 0;
        std::optional<std::string> _cmp;
    };
    std::vector<item> vector;
    vector.reserve(static_cast<std::size_t>(std::max<std::int64_t>(vectorlen, 0)));
    if (ordered && q._dontsort) {
        // The range straight from the source, from the end for DESC.
        if (source._kind == kind::zset || end >= start) {
            const auto n = static_cast<std::int64_t>(all.size());
            for (std::int64_t k = 0; k < vectorlen; ++k) {
                const auto at = q._desc ? n - 1 - start - k : start + k;
                vector.push_back(item{&all[static_cast<std::size_t>(at)]});
            }
            end -= start;
            start = 0;
        }
    } else {
        for (const auto& e : all) {
            vector.push_back(item{&e});
        }
    }

    bool conversion_error = false;
    if (!q._dontsort) {
        for (auto& it : vector) {
            std::optional<std::string> byval;
            if (by) {
                byval = by_pattern(*by, *it._element, lookup);
                if (!byval) {
                    continue;
                }
            }
            const std::string& value = by ? *byval : *it._element;
            if (q._alpha) {
                if (by) {
                    it._cmp = std::move(byval);
                }
            } else if (auto score = redis_sort_detail::score_of(value)) {
                it._score = *score;
            } else {
                conversion_error = true;
            }
        }
        const auto compare = [&](const item& x, const item& y) -> int {
            const auto three_way = [](std::string_view l, std::string_view r) {
                const int c = l.compare(r);
                return c < 0 ? -1 : (c > 0 ? 1 : 0);
            };
            const auto text = [&](const std::string& l, const std::string& r) {
                return storing ? three_way(l, r)
                               : three_way(redis_sort_detail::c_string(l),
                                           redis_sort_detail::c_string(r));
            };
            int cmp = 0;
            if (!q._alpha) {
                if (x._score > y._score) {
                    cmp = 1;
                } else if (x._score < y._score) {
                    cmp = -1;
                } else {
                    cmp = three_way(*x._element, *y._element);
                }
            } else if (by) {
                if (!x._cmp || !y._cmp) {
                    cmp = x._cmp.has_value() == y._cmp.has_value() ? 0 : (!x._cmp ? -1 : 1);
                } else {
                    cmp = text(*x._cmp, *y._cmp);
                }
            } else {
                cmp = text(*x._element, *y._element);
            }
            return q._desc ? -cmp : cmp;
        };
        std::ranges::stable_sort(vector,
                                 [&](const item& x, const item& y) { return compare(x, y) < 0; });
    }

    if (conversion_error) {
        result._error = redis_reply::error("ERR One or more scores can't be converted into double");
        return result;
    }
    for (std::int64_t j = start; j <= end; ++j) {
        const auto& element = *vector[static_cast<std::size_t>(j)]._element;
        if (q._gets.empty()) {
            result._out.emplace_back(element);
            continue;
        }
        for (const auto& pattern : q._gets) {
            result._out.push_back(by_pattern(pattern, element, lookup));
        }
    }
    return result;
}

/// The reply of a `SORT` without `STORE`: an array of the output, nil for
/// a `GET` that found nothing.
[[nodiscard]] inline auto redis_sort_reply(const redis_sort_result& r) -> redis_reply {
    if (r._error) {
        return *r._error;
    }
    std::vector<redis_reply> out;
    out.reserve(r._out.size());
    for (const auto& v : r._out) {
        out.push_back(v ? redis_reply::bulk(*v) : redis_reply::null());
    }
    return redis_reply::array(std::move(out));
}

/// The arguments of a `SORT … STORE` record: `dst max-bytes max-count
/// element...`, a `GET` that found nothing as an empty string.
[[nodiscard]] inline auto redis_sort_store_args(const std::string& dst, const redis_sort_result& r,
                                                std::uint64_t max_bytes, std::uint64_t max_count)
    -> std::vector<std::string> {
    std::vector<std::string> args{dst, std::to_string(max_bytes), std::to_string(max_count)};
    args.reserve(3 + r._out.size());
    for (const auto& v : r._out) {
        args.push_back(v.value_or(std::string()));
    }
    return args;
}

/// Applies a `SORT … STORE` record (`dst max-bytes max-count element...`):
/// `dst` becomes a list of the elements, whatever it held, with no
/// deadline, or is deleted when there are none, as Redis's setKey and
/// dbDelete do; the reply is the count stored. The key is position 0 of
/// the immutable-value rule. Returns `nullopt` for any other command id.
template<typename Store>
auto apply_redis_sort_exec(Store& store, const redis_kv_exec_command& c, std::uint64_t t)
    -> std::optional<redis_reply> {
    using namespace redis_string_detail;
    if (static_cast<redis_command_id>(c._command_id) != redis_command_id::sort) {
        return std::nullopt;
    }
    const auto& a = c._args;
    const auto max_bytes = a.size() >= 3 ? parse_u64(a[1]) : std::nullopt;
    const auto max_count = a.size() >= 3 ? parse_u64(a[2]) : std::nullopt;
    if (!max_bytes || !max_count) {
        return redis_reply::error(std::string(k_syntax));
    }
    const auto& dst = a[0];
    auto old = store.find(dst);
    if (old && old->_expire_at_ms != 0 && old->_expire_at_ms <= t) {
        old = nullptr;
    }
    if (old && !may_mutate_key(c, 0)) {
        return redis_reply::error(std::string(k_conflict));
    }
    using entry_type = std::remove_cvref_t<decltype(*old)>;
    if constexpr (!requires(entry_type e) { e._list; }) {
        return redis_reply::error("ERR lists are not supported on this store");
    } else {
        const auto n = static_cast<std::int64_t>(a.size() - 3);
        if (n == 0) {
            if (old) {
                (void)store.erase(dst);
            }
            return redis_reply::integer(0);
        }
        auto list = redis_list::from_elements(std::vector<std::string>(a.begin() + 3, a.end()));
        if (list.size() > *max_count) {
            return redis_hash_detail::limit_error(*max_count, "elements");
        }
        if (list.bytes() > *max_bytes) {
            return redis_hash_detail::limit_error(*max_bytes, "bytes");
        }
        auto e = std::make_shared<entry_type>();
        e->_type = redis_value_type::list;
        e->_list = std::make_shared<const redis_list>(std::move(list));
        store.put_entry(dst, std::move(e));
        return redis_reply::integer(n);
    }
}

}  // namespace kythira
