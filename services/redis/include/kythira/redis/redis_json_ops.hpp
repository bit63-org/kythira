// Copyright (c) 2027 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// The rest of the JSON commands on one document (redis-general-data-types
/// task 49, part 2), free of any store, as Redis 8's JSON module (RedisJSON
/// 2.8) answers them: `JSON.NUMINCRBY`, `NUMMULTBY`, `STRAPPEND`, `STRLEN`,
/// `ARRAPPEND`, `ARRINDEX`, `ARRINSERT`, `ARRLEN`, `ARRPOP`, `ARRTRIM`,
/// `OBJKEYS`, `OBJLEN`, `CLEAR`, `TOGGLE`, `MERGE`, `RESP`, `DEBUG` and
/// `JSON.GET`'s `FORMAT EXPAND` / `EXPAND1`.
///
/// What the module does, found by asking it (and kept here):
///
/// - A write finds every selected location first, then changes them one
///   after the other in selection order, each in the document the earlier
///   ones left. A location an earlier change moved or removed answers
///   "Path does not exist", and the earlier changes stay; so do the
///   changes before a `NUMINCRBY` whose result is not a finite number and
///   before an `ARRINSERT` whose index is out of one array's bounds.
/// - JSONPath forms answer one entry per selected value, null where the
///   value has the wrong type; legacy paths answer one value (the last
///   changed one for writes, the first selected one for reads) or an error
///   when nothing fitting was selected, worded per command.
/// - Integers stay integers when both sides of `NUMINCRBY`/`NUMMULTBY`
///   are (wrapping on overflow); anything else is worked out and stored as
///   a double, integral or not.
/// - `ARRPOP`'s index is Redis's `string2ll`, anything else meaning -1;
///   the other integer arguments refuse such words ("Couldn't parse as
///   integer").
/// - `MERGE` is RFC 7396 at each selected location (a null member removes
///   the member, in the module's swap-remove way); a location it has to
///   create takes the value as given, nulls included, as `JSON.SET` does.
///
/// The `exec` records carry the client's words; these functions are the
/// whole meaning, so every replica agrees.

#include <kythira/redis/redis_double_text.hpp>
#include <kythira/redis/redis_json.hpp>
#include <kythira/redis/redis_json_cmd.hpp>
#include <kythira/redis/redis_json_path.hpp>
#include <kythira/redis/redis_reply.hpp>

#include <algorithm>
#include <charconv>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <ranges>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <variant>
#include <vector>

namespace kythira::redis_json_cmd {

inline constexpr std::string_view k_no_key =
    "ERR could not perform this operation on a key that doesn't exist";
inline constexpr std::string_view k_not_integer = "Couldn't parse as integer";
inline constexpr std::string_view k_path_gone = "ERR Path does not exist";
inline constexpr std::string_view k_bad_number = "bad input number";
inline constexpr std::string_view k_not_a_number = "result is not a number";
inline constexpr std::string_view k_out_of_bounds = "ERR index out of bounds";

namespace ops_detail {

/// Redis's `string2ll`: an optional '-', digits, no '+', spaces or leading
/// zeros but "0" itself, within int64.
[[nodiscard]] inline auto string2ll(std::string_view s) -> std::optional<std::int64_t> {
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

[[nodiscard]] inline auto error(std::string_view text) -> redis_reply {
    return redis_reply::error(std::string(text));
}

/// The value at `loc` in `doc`, or null when `loc` leads nowhere.
[[nodiscard]] inline auto value_at(const node& doc, std::span<const jp::step> loc) -> node {
    node at = doc;
    for (const auto& s : loc) {
        if (const auto* k = std::get_if<std::string>(&s)) {
            const auto* child = at->_kind == redis_json::kind::object ? at->member(*k) : nullptr;
            if (child == nullptr) {
                return nullptr;
            }
            at = *child;
        } else {
            const auto i = std::get<std::size_t>(s);
            if (at->_kind != redis_json::kind::array || i >= at->_array.size()) {
                return nullptr;
            }
            at = at->_array[i];
        }
    }
    return at;
}

/// What changing each selected location one after the other left.
struct each_result {
    node _doc;
    bool _changed = false;
    std::vector<redis_reply> _items;
    std::optional<redis_reply> _error;
};

/// Calls `f(value, replacement)` for each of `matches`' values that
/// `fits`, at its location in the document as the earlier calls left it:
/// `f` answers the location's entry (an error stops the walk, keeping what
/// was changed) and sets `replacement` when the value changes. A value
/// that does not fit answers null; one whose location no longer leads to
/// a fitting value stops the walk, as the module finds the values first
/// and changes them by location after.
template<typename Fits, typename F>
[[nodiscard]] auto update_each(const node& doc, const std::vector<jp::match>& matches, Fits&& fits,
                               F&& f) -> each_result {
    each_result out;
    out._doc = doc;
    for (const auto& m : matches) {
        if (!fits(*m._value)) {
            out._items.push_back(redis_reply::null());
            continue;
        }
        const auto cur = value_at(out._doc, m._location);
        if (!cur || !fits(*cur)) {
            out._error = error(k_path_gone);
            break;
        }
        node replacement;
        auto item = f(cur, replacement);
        if (item.is_error()) {
            out._error = std::move(item);
            break;
        }
        if (replacement) {
            out._doc = replace_at(out._doc, m._location, replacement);
            out._changed = true;
        }
        out._items.push_back(std::move(item));
    }
    return out;
}

/// The outcome of a walk answering `reply` when it did not stop early.
[[nodiscard]] inline auto finish(each_result r, redis_reply reply) -> outcome {
    outcome out;
    out._reply = r._error ? std::move(*r._error) : std::move(reply);
    if (r._changed) {
        out._change = change::put;
        out._doc = std::move(r._doc);
    }
    return out;
}

[[nodiscard]] inline auto is_null(const redis_reply& r) -> bool {
    return r._kind == redis_reply_kind::null;
}

/// The last entry that is not null, if any.
[[nodiscard]] inline auto last_set(const std::vector<redis_reply>& items)
    -> std::optional<redis_reply> {
    for (const auto& item : std::views::reverse(items)) {
        if (!is_null(item)) {
            return item;
        }
    }
    return std::nullopt;
}

[[nodiscard]] inline auto length(std::size_t n) -> redis_reply {
    return redis_reply::integer(static_cast<std::int64_t>(n));
}

/// `text` read as a JSON value, or the reply its parse error is. The
/// commands that put "ERR " (`prefix`) before serde's words read with
/// serde_json's own `from_str`, which refuses trailing text; the others
/// read as `JSON.SET` does.
[[nodiscard]] inline auto json_arg(std::string_view text, std::string_view prefix = {})
    -> std::variant<node, redis_reply> {
    auto parsed = redis_json::parse(text, !prefix.empty());
    if (parsed._error) {
        return redis_reply::error(std::string(prefix) + parsed._error->text());
    }
    return std::move(parsed._value);
}

[[nodiscard]] inline auto with_kind(redis_json::kind k) -> redis_json::value {
    redis_json::value v;
    v._kind = k;
    return v;
}

/// Whether two values are equal as the module compares them for
/// `ARRINDEX`: the same type (1 is not 1.0), objects in any member order.
[[nodiscard]] inline auto same(const redis_json::value& a, const redis_json::value& b) -> bool {
    using redis_json::kind;
    if (a._kind != b._kind) {
        return false;
    }
    switch (a._kind) {
        case kind::null:
            return true;
        case kind::boolean:
            return a._bool == b._bool;
        case kind::integer:
            return a._int == b._int;
        case kind::unsigned_integer:
            return a._uint == b._uint;
        case kind::real:
            return a._real == b._real;
        case kind::string:
            return a._str == b._str;
        case kind::array:
            return a._array.size() == b._array.size() &&
                   std::equal(a._array.begin(), a._array.end(), b._array.begin(),
                              [](const node& x, const node& y) { return same(*x, *y); });
        case kind::object:
            if (a._object.size() != b._object.size()) {
                return false;
            }
            return std::ranges::all_of(a._object, [&](const auto& member) {
                const auto* other = b.member(member.first);
                return other != nullptr && same(*member.second, **other);
            });
    }
    return false;
}

/// A number as a double.
[[nodiscard]] inline auto as_double(const redis_json::value& v) -> double {
    switch (v._kind) {
        case redis_json::kind::integer:
            return static_cast<double>(v._int);
        case redis_json::kind::unsigned_integer:
            return static_cast<double>(v._uint);
        default:
            return v._real;
    }
}

/// A number's entry in a reply: its JSON text.
[[nodiscard]] inline auto number_text(const redis_json::value& v) -> std::string {
    return redis_json::to_text(v);
}

/// The RESP form the module gives a value (`JSON.RESP`).
[[nodiscard]] inline auto resp_of(const redis_json::value& v) -> redis_reply {
    using redis_json::kind;
    switch (v._kind) {
        case kind::null:
            return redis_reply::null();
        case kind::boolean:
            return redis_reply::simple(v._bool ? "true" : "false");
        case kind::integer:
            return redis_reply::integer(v._int);
        case kind::unsigned_integer:
        case kind::real:
            return redis_reply::double_value(redis_double_text(as_double(v)));
        case kind::string:
            return redis_reply::bulk(v._str);
        case kind::array: {
            std::vector<redis_reply> out;
            out.reserve(v._array.size() + 1);
            out.push_back(redis_reply::simple("["));
            for (const auto& e : v._array) {
                out.push_back(resp_of(*e));
            }
            return redis_reply::array(std::move(out));
        }
        case kind::object: {
            std::vector<redis_reply> out;
            out.reserve((v._object.size() * 2) + 1);
            out.push_back(redis_reply::simple("{"));
            for (const auto& [k, e] : v._object) {
                out.push_back(redis_reply::bulk(k));
                out.push_back(resp_of(*e));
            }
            return redis_reply::array(std::move(out));
        }
    }
    return redis_reply::null();
}

/// `FORMAT EXPAND`'s form of a value: RESP3's own types all the way down.
[[nodiscard]] inline auto expanded(const redis_json::value& v) -> redis_reply {
    using redis_json::kind;
    switch (v._kind) {
        case kind::null:
            return redis_reply::null();
        case kind::boolean:
            return redis_reply::boolean(v._bool);
        case kind::integer:
            return redis_reply::integer(v._int);
        case kind::unsigned_integer:
        case kind::real:
            return redis_reply::double_value(redis_double_text(as_double(v)));
        case kind::string:
            return redis_reply::bulk(v._str);
        case kind::array: {
            std::vector<redis_reply> out;
            out.reserve(v._array.size());
            for (const auto& e : v._array) {
                out.push_back(expanded(*e));
            }
            return redis_reply::array(std::move(out));
        }
        case kind::object: {
            std::vector<redis_reply> out;
            out.reserve(v._object.size() * 2);
            for (const auto& [k, e] : v._object) {
                out.push_back(redis_reply::bulk(k));
                out.push_back(expanded(*e));
            }
            return redis_reply::map(std::move(out));
        }
    }
    return redis_reply::null();
}

/// `FORMAT EXPAND1`'s form of a value: scalars as RESP3's types, strings
/// and containers as their JSON text.
[[nodiscard]] inline auto expanded_once(const redis_json::value& v) -> redis_reply {
    using redis_json::kind;
    switch (v._kind) {
        case kind::string:
        case kind::array:
        case kind::object:
            return redis_reply::bulk(redis_json::to_text(v));
        default:
            return expanded(v);
    }
}

/// RFC 7396's merge of `patch` into `target` (null: nothing there).
[[nodiscard]] inline auto merged(const node& target, const node& patch) -> node {
    if (patch->_kind != redis_json::kind::object) {
        return patch;
    }
    redis_json::value out = target && target->_kind == redis_json::kind::object
                                ? *target
                                : with_kind(redis_json::kind::object);
    for (const auto& [k, v] : patch->_object) {
        auto it = std::ranges::find_if(out._object,
                                       [&](const auto& member) { return member.first == k; });
        if (v->_kind == redis_json::kind::null) {
            if (it != out._object.end()) {
                // The module's swap-remove.
                if (it + 1 != out._object.end()) {
                    *it = std::move(out._object.back());
                }
                out._object.pop_back();
            }
        } else if (it != out._object.end()) {
            it->second = merged(it->second, v);
        } else {
            out._object.emplace_back(k, merged(nullptr, v));
        }
    }
    return redis_json::seal(std::move(out));
}

/// `text` compiled, and its selection in `doc`.
struct selection {
    jp::compiled _path;
    std::vector<jp::match> _matches;
};

[[nodiscard]] inline auto select_in(const node& doc, std::string_view text)
    -> std::variant<selection, redis_reply> {
    auto compiled = compile(text);
    if (auto* e = std::get_if<redis_reply>(&compiled)) {
        return std::move(*e);
    }
    selection out{std::get<jp::compiled>(std::move(compiled)), {}};
    out._matches = jp::select(out._path, doc);
    return out;
}

[[nodiscard]] inline auto path_error(std::string_view text, std::string_view tail) -> redis_reply {
    return redis_reply::error("ERR Path '" + std::string(text) + "' " + std::string(tail));
}

[[nodiscard]] inline auto wrong_type_of(std::string_view expected, std::string_view found)
    -> redis_reply {
    return redis_reply::error("WRONGTYPE wrong type of path value - expected " +
                              std::string(expected) + " but found " + std::string(found));
}

}  // namespace ops_detail

/// The words a JSON command refuses before its key is looked at (after the
/// key: `args`): integer arguments that do not parse, and the JSON values
/// `ARRAPPEND`, `ARRINSERT` and `ARRINDEX` read first.
/// `id_name` is the command's upper-case name.
[[nodiscard]] inline auto precheck(std::string_view id_name, std::span<const std::string> args)
    -> std::optional<redis_reply> {
    using namespace ops_detail;
    const auto integers = [&](std::size_t from, std::size_t to) -> std::optional<redis_reply> {
        for (auto i = from; i < to && i < args.size(); ++i) {
            if (!string2ll(args[i])) {
                return error(k_not_integer);
            }
        }
        return std::nullopt;
    };
    const auto values = [&](std::size_t from,
                            std::string_view prefix) -> std::optional<redis_reply> {
        for (auto i = from; i < args.size(); ++i) {
            auto v = json_arg(args[i], prefix);
            if (auto* e = std::get_if<redis_reply>(&v)) {
                return std::move(*e);
            }
        }
        return std::nullopt;
    };
    if (id_name == "JSON.ARRINSERT") {
        if (auto e = integers(1, 2)) {
            return e;
        }
        return values(2, {});
    }
    if (id_name == "JSON.ARRAPPEND") {
        return values(1, {});
    }
    if (id_name == "JSON.ARRTRIM") {
        return integers(1, 3);
    }
    if (id_name == "JSON.ARRINDEX") {
        if (auto e = integers(2, 4)) {
            return e;
        }
        if (args.size() >= 2) {
            auto v = json_arg(args[1], "ERR ");
            if (auto* e = std::get_if<redis_reply>(&v)) {
                return std::move(*e);
            }
        }
    }
    return std::nullopt;
}

// ---- writes ----------------------------------------------------------------------

/// `JSON.NUMINCRBY` (`multiply`: `JSON.NUMMULTBY`) `key path value` on
/// `doc` (null: no key). The reply is RESP2's: the JSON text of the
/// results (an array for a JSONPath).
[[nodiscard]] inline auto number_op(const node& doc, std::span<const std::string> args,
                                    bool multiply) -> outcome {
    using namespace ops_detail;
    if (!doc) {
        return {error(k_no_key)};
    }
    auto sel = select_in(doc, args[0]);
    if (auto* e = std::get_if<redis_reply>(&sel)) {
        return {std::move(*e)};
    }
    const auto& [path, matches] = std::get<selection>(sel);
    const auto is_number = [](const redis_json::value& v) { return v.is_number(); };
    // The value is read when a number is selected, before any location
    // is followed.
    node by;
    if (std::ranges::any_of(matches, [&](const jp::match& m) { return is_number(*m._value); })) {
        auto v = json_arg(args[1], "ERR ");
        if (auto* e = std::get_if<redis_reply>(&v)) {
            return {std::move(*e)};
        }
        by = std::get<node>(std::move(v));
        if (!by->is_number()) {
            return {error(k_bad_number)};
        }
    }
    auto walk =
        update_each(doc, matches, is_number, [&](const node& cur, node& next) -> redis_reply {
            const auto& n = *by;
            if (cur->_kind == redis_json::kind::integer && n._kind == redis_json::kind::integer) {
                const auto a = static_cast<std::uint64_t>(cur->_int);
                const auto b = static_cast<std::uint64_t>(n._int);
                next = redis_json::make_int(static_cast<std::int64_t>(multiply ? a * b : a + b));
            } else {
                const double r =
                    multiply ? as_double(*cur) * as_double(n) : as_double(*cur) + as_double(n);
                if (!std::isfinite(r)) {
                    return error(k_not_a_number);
                }
                next = redis_json::make_real(r);
            }
            return redis_reply::bulk(number_text(*next));
        });
    if (path._legacy) {
        auto last = last_set(walk._items);
        if (!last) {
            return finish(std::move(walk),
                          path_error(path._text, "does not exist or does not contains a number"));
        }
        return finish(std::move(walk), std::move(*last));
    }
    std::string text = "[";
    for (const auto& item : walk._items) {
        if (text.size() > 1) {
            text += ',';
        }
        text += is_null(item) ? std::string("null") : item._text;
    }
    text += ']';
    return finish(std::move(walk), redis_reply::bulk(std::move(text)));
}

/// `JSON.STRAPPEND key [path] value` on `doc`.
[[nodiscard]] inline auto strappend(const node& doc, std::span<const std::string> args) -> outcome {
    using namespace ops_detail;
    const std::string_view text = args.size() >= 2 ? args[0] : std::string_view(".");
    const std::string_view value = args.size() >= 2 ? args[1] : args[0];
    if (!doc) {
        return {error(k_no_key)};
    }
    auto sel = select_in(doc, text);
    if (auto* e = std::get_if<redis_reply>(&sel)) {
        return {std::move(*e)};
    }
    const auto& [path, matches] = std::get<selection>(sel);
    // The value is read when a string is selected, before any location is
    // followed.
    const auto is_string = [](const redis_json::value& v) {
        return v._kind == redis_json::kind::string;
    };
    node tail;
    if (std::ranges::any_of(matches, [&](const jp::match& m) { return is_string(*m._value); })) {
        auto v = json_arg(value, "ERR ");
        if (auto* e = std::get_if<redis_reply>(&v)) {
            return {std::move(*e)};
        }
        tail = std::get<node>(std::move(v));
        if (tail->_kind != redis_json::kind::string) {
            return {wrong_type_of("string", redis_json::to_text(*tail))};
        }
    }
    auto walk =
        update_each(doc, matches, is_string, [&](const node& cur, node& next) -> redis_reply {
            next = redis_json::make_string(cur->_str + tail->_str);
            return length(next->_str.size());
        });
    if (path._legacy) {
        auto last = last_set(walk._items);
        if (!last) {
            return finish(std::move(walk),
                          path_error(path._text, "does not exist or not a string"));
        }
        return finish(std::move(walk), std::move(*last));
    }
    auto items = walk._items;
    return finish(std::move(walk), redis_reply::array(std::move(items)));
}

/// The array commands' shared walk: `f(array, next)` for each selected
/// array, null entries for other values; legacy paths answer the last
/// array's answer (its last one that is not null) or `missing`.
template<typename F>
[[nodiscard]] auto array_walk(const node& doc, std::string_view text, F&& f,
                              std::string_view missing_text) -> outcome {
    using namespace ops_detail;
    auto sel = select_in(doc, text);
    if (auto* e = std::get_if<redis_reply>(&sel)) {
        return {std::move(*e)};
    }
    const auto& [path, matches] = std::get<selection>(sel);
    const auto is_array = [](const redis_json::value& v) {
        return v._kind == redis_json::kind::array;
    };
    const bool any =
        std::ranges::any_of(matches, [&](const jp::match& m) { return is_array(*m._value); });
    auto walk = update_each(doc, matches, is_array,
                            [&](const node& cur, node& next) { return f(*cur, next); });
    if (path._legacy) {
        if (!any) {
            return finish(
                std::move(walk),
                path_error(missing_text.empty() ? std::string_view(path._text) : missing_text,
                           "does not exist or not an array"));
        }
        auto last = last_set(walk._items).value_or(redis_reply::null());
        return finish(std::move(walk), std::move(last));
    }
    auto items = walk._items;
    return finish(std::move(walk), redis_reply::array(std::move(items)));
}

/// `JSON.ARRAPPEND key path value...` on `doc`.
[[nodiscard]] inline auto arrappend(const node& doc, std::span<const std::string> args) -> outcome {
    using namespace ops_detail;
    if (!doc) {
        return {error(k_no_key)};
    }
    std::vector<node> values;
    for (const auto& a : args.subspan(1)) {
        values.push_back(std::get<node>(json_arg(a)));
    }
    return array_walk(
        doc, args[0],
        [&](const redis_json::value& arr, node& next) {
            auto copy = arr;
            copy._array.insert(copy._array.end(), values.begin(), values.end());
            next = redis_json::seal(std::move(copy));
            return length(next->_array.size());
        },
        args[0]);
}

/// `JSON.ARRINSERT key path index value...` on `doc`.
[[nodiscard]] inline auto arrinsert(const node& doc, std::span<const std::string> args) -> outcome {
    using namespace ops_detail;
    if (!doc) {
        return {error(k_no_key)};
    }
    const auto index = *string2ll(args[1]);
    std::vector<node> values;
    for (const auto& a : args.subspan(2)) {
        values.push_back(std::get<node>(json_arg(a)));
    }
    return array_walk(doc, args[0],
                      [&](const redis_json::value& arr, node& next) -> redis_reply {
                          const auto len = static_cast<std::int64_t>(arr._array.size());
                          const auto at = index < 0 ? index + len : index;
                          if (at < 0 || at > len) {
                              return error(k_out_of_bounds);
                          }
                          auto copy = arr;
                          copy._array.insert(copy._array.begin() + at, values.begin(),
                                             values.end());
                          next = redis_json::seal(std::move(copy));
                          return length(next->_array.size());
                      },
                      {});
}

/// `JSON.ARRPOP key [path [index]]` on `doc`.
[[nodiscard]] inline auto arrpop(const node& doc, std::span<const std::string> args) -> outcome {
    using namespace ops_detail;
    if (!doc) {
        return {error(k_no_key)};
    }
    const std::string_view text = args.empty() ? std::string_view(".") : std::string_view(args[0]);
    const auto index = args.size() >= 2 ? string2ll(args[1]).value_or(-1) : -1;
    return array_walk(doc, text,
                      [&](const redis_json::value& arr, node& next) -> redis_reply {
                          if (arr._array.empty()) {
                              return redis_reply::null();
                          }
                          const auto len = static_cast<std::int64_t>(arr._array.size());
                          const auto at =
                              std::clamp<std::int64_t>(index < 0 ? index + len : index, 0, len - 1);
                          auto copy = arr;
                          auto popped = copy._array[static_cast<std::size_t>(at)];
                          copy._array.erase(copy._array.begin() + at);
                          next = redis_json::seal(std::move(copy));
                          return redis_reply::bulk(redis_json::to_text(*popped));
                      },
                      {});
}

/// `JSON.ARRTRIM key path start stop` on `doc`: the inclusive range,
/// negative ends counting from the end but no further back than 0.
[[nodiscard]] inline auto arrtrim(const node& doc, std::span<const std::string> args) -> outcome {
    using namespace ops_detail;
    if (!doc) {
        return {error(k_no_key)};
    }
    const auto start = *string2ll(args[1]);
    const auto stop = *string2ll(args[2]);
    return array_walk(doc, args[0],
                      [&](const redis_json::value& arr, node& next) -> redis_reply {
                          const auto len = static_cast<std::int64_t>(arr._array.size());
                          // Negative ends count from the end, stopping at 0.
                          const auto from = start < 0 ? std::max<std::int64_t>(0, start + len)
                                                      : std::min(start, len);
                          const auto to = stop < 0 ? std::max<std::int64_t>(0, stop + len) : stop;
                          auto copy = arr;
                          if (len == 0 || from > to || from >= len) {
                              copy._array.clear();
                          } else {
                              copy._array.assign(arr._array.begin() + from,
                                                 arr._array.begin() + std::min(to + 1, len));
                          }
                          next = redis_json::seal(std::move(copy));
                          return length(next->_array.size());
                      },
                      {});
}

/// `JSON.CLEAR key [path]` on `doc`: containers emptied and numbers made
/// 0, counting the values that changed.
[[nodiscard]] inline auto clear(const node& doc, std::span<const std::string> args) -> outcome {
    using namespace ops_detail;
    using redis_json::kind;
    if (!doc) {
        return {error(k_no_key)};
    }
    auto sel = select_in(doc, args.empty() ? std::string_view(".") : std::string_view(args[0]));
    if (auto* e = std::get_if<redis_reply>(&sel)) {
        return {std::move(*e)};
    }
    std::int64_t cleared = 0;
    const auto clearable = [](const redis_json::value& v) {
        return v._kind == kind::array || v._kind == kind::object || v.is_number();
    };
    auto walk = update_each(doc, std::get<selection>(sel)._matches, clearable,
                            [&](const node& cur, node& next) -> redis_reply {
                                if ((cur->_kind == kind::array && !cur->_array.empty()) ||
                                    (cur->_kind == kind::object && !cur->_object.empty())) {
                                    next = redis_json::seal(with_kind(cur->_kind));
                                } else if (cur->is_number() && as_double(*cur) != 0.0) {
                                    next = redis_json::make_int(0);
                                } else {
                                    return redis_reply::null();
                                }
                                ++cleared;
                                return redis_reply::null();
                            });
    return finish(std::move(walk), redis_reply::integer(cleared));
}

/// `JSON.TOGGLE key path` on `doc`.
[[nodiscard]] inline auto toggle(const node& doc, std::span<const std::string> args) -> outcome {
    using namespace ops_detail;
    if (!doc) {
        return {error(k_no_key)};
    }
    auto sel = select_in(doc, args[0]);
    if (auto* e = std::get_if<redis_reply>(&sel)) {
        return {std::move(*e)};
    }
    const auto& [path, matches] = std::get<selection>(sel);
    std::optional<bool> last;
    const auto is_bool = [](const redis_json::value& v) {
        return v._kind == redis_json::kind::boolean;
    };
    auto walk = update_each(doc, matches, is_bool, [&](const node& cur, node& next) -> redis_reply {
        next = redis_json::make_bool(!cur->_bool);
        last = next->_bool;
        return redis_reply::integer(next->_bool ? 1 : 0);
    });
    if (path._legacy) {
        if (!last) {
            return finish(std::move(walk), path_error(path._text, "does not exist or not a bool"));
        }
        return finish(std::move(walk), redis_reply::bulk(*last ? "true" : "false"));
    }
    auto items = walk._items;
    return finish(std::move(walk), redis_reply::array(std::move(items)));
}

/// `JSON.MERGE key path value` on `doc` (null: no key).
[[nodiscard]] inline auto merge(const node& doc, std::span<const std::string> args) -> outcome {
    using namespace ops_detail;
    auto plan = plan_set(doc, args[0], args[1], condition::none);
    if (auto* r = std::get_if<redis_reply>(&plan)) {
        return {std::move(*r)};
    }
    auto& p = std::get<set_plan>(plan);
    node next;
    if (p._kind == set_plan::kind::replace) {
        // Every selected location in selection order, nested ones too,
        // each in what the earlier merges left; one that leads nowhere
        // now is passed over.
        const auto matches = jp::select(std::get<jp::compiled>(compile(args[0])), doc);
        next = doc;
        bool wrote = false;
        for (const auto& m : matches) {
            const auto cur = value_at(next, m._location);
            if (!cur) {
                continue;
            }
            next = replace_at(next, m._location, merged(cur, p._value));
            wrote = true;
        }
        if (!wrote) {
            next = nullptr;
        }
    } else {
        next = carry_out(doc, p);
    }
    if (!next) {
        return {redis_reply::null()};
    }
    return {redis_reply::simple("OK"), change::put, std::move(next)};
}

// ---- reads -----------------------------------------------------------------------

/// `JSON.STRLEN`, `ARRLEN`, `OBJKEYS`, `OBJLEN` and `RESP`: `name` is the
/// command's upper-case name, `args` its words after the key.
[[nodiscard]] inline auto read_one(const node& doc, std::string_view name,
                                   std::span<const std::string> args) -> redis_reply {
    using namespace ops_detail;
    using redis_json::kind;
    const std::string_view text = args.empty() ? std::string_view(".") : std::string_view(args[0]);
    const bool jsonpath = jp::is_jsonpath(text);
    if (!doc) {
        if (name == "JSON.RESP" || !jsonpath) {
            return redis_reply::null();
        }
        if (name == "JSON.OBJLEN") {
            return path_error(text, "does not exist or not an object");
        }
        return error(k_no_key);
    }
    auto compiled = compile(text);
    if (auto* e = std::get_if<redis_reply>(&compiled)) {
        return std::move(*e);
    }
    const auto& p = std::get<jp::compiled>(compiled);
    const auto m = jp::select(p, doc, false);
    const auto entry = [&](const redis_json::value& v) -> redis_reply {
        if (name == "JSON.STRLEN") {
            return v._kind == kind::string ? length(v._str.size()) : redis_reply::null();
        }
        if (name == "JSON.ARRLEN") {
            return v._kind == kind::array ? length(v._array.size()) : redis_reply::null();
        }
        if (name == "JSON.OBJLEN") {
            return v._kind == kind::object ? length(v._object.size()) : redis_reply::null();
        }
        if (name == "JSON.OBJKEYS") {
            if (v._kind != kind::object) {
                return redis_reply::null();
            }
            std::vector<redis_reply> keys;
            keys.reserve(v._object.size());
            for (const auto& member : v._object) {
                keys.push_back(redis_reply::bulk(member.first));
            }
            return redis_reply::array(std::move(keys));
        }
        return resp_of(v);
    };
    if (!p._legacy) {
        std::vector<redis_reply> out;
        out.reserve(m.size());
        for (const auto& x : m) {
            out.push_back(entry(*x._value));
        }
        return redis_reply::array(std::move(out));
    }
    if (m.empty()) {
        if (name == "JSON.OBJKEYS" || name == "JSON.OBJLEN") {
            return redis_reply::null();
        }
        return path_error(name == "JSON.ARRLEN" ? text : std::string_view(p._text),
                          "does not exist");
    }
    const auto& v = *m.front()._value;
    if (name == "JSON.STRLEN" && v._kind != kind::string) {
        return wrong_type_of("string", redis_json::type_name(v));
    }
    if (name == "JSON.ARRLEN" && v._kind != kind::array) {
        return path_error(text, "does not exist or not an array");
    }
    if (name == "JSON.OBJKEYS" && v._kind != kind::object) {
        return path_error(p._text, "does not exist or not an object");
    }
    if (name == "JSON.OBJLEN" && v._kind != kind::object) {
        return wrong_type_of("object", redis_json::type_name(v));
    }
    return entry(v);
}

/// `JSON.ARRINDEX key path value [start [stop]]` on `doc` (words already
/// checked by `precheck`).
[[nodiscard]] inline auto arrindex(const node& doc, std::span<const std::string> args)
    -> redis_reply {
    using namespace ops_detail;
    const auto start = args.size() >= 3 ? *string2ll(args[2]) : 0;
    const auto stop = args.size() >= 4 ? *string2ll(args[3]) : 0;
    const auto wanted = std::get<node>(json_arg(args[1]));
    if (!doc) {
        return path_error(args[0], "does not exist");
    }
    auto compiled = compile(args[0]);
    if (auto* e = std::get_if<redis_reply>(&compiled)) {
        return std::move(*e);
    }
    const auto& p = std::get<jp::compiled>(compiled);
    const auto m = jp::select(p, doc, false);
    const auto first = [&](const redis_json::value& arr) -> std::int64_t {
        const auto len = static_cast<std::int64_t>(arr._array.size());
        if (len == 0) {
            return -1;
        }
        auto end = stop == 0 ? len : stop;
        const auto from =
            start < 0 ? std::max<std::int64_t>(0, len + start) : std::min(start, len - 1);
        end = end < 0 ? std::max<std::int64_t>(0, len + end) : std::min(end, len);
        for (auto i = from; i < end; ++i) {
            if (same(*arr._array[static_cast<std::size_t>(i)], *wanted)) {
                return i;
            }
        }
        return -1;
    };
    if (!p._legacy) {
        std::vector<redis_reply> out;
        out.reserve(m.size());
        for (const auto& x : m) {
            out.push_back(x._value->_kind == redis_json::kind::array
                              ? redis_reply::integer(first(*x._value))
                              : redis_reply::null());
        }
        return redis_reply::array(std::move(out));
    }
    if (m.empty()) {
        return path_error(p._text, "does not exist");
    }
    const auto& v = *m.front()._value;
    if (v._kind != redis_json::kind::array) {
        return wrong_type_of("array", redis_json::type_name(v));
    }
    return redis_reply::integer(first(v));
}

inline constexpr std::string_view k_debug_help_memory =
    "MEMORY <key> [path] - reports memory usage";
inline constexpr std::string_view k_debug_help_help = "HELP                - this message";

/// `JSON.DEBUG MEMORY key [path]` on `doc` (`args`: the words after the
/// key): the bytes each selected value holds here (the module counts its
/// own representation, so the numbers differ).
[[nodiscard]] inline auto debug_memory(const node& doc, std::span<const std::string> args)
    -> redis_reply {
    const std::string_view text = args.empty() ? std::string_view(".") : std::string_view(args[0]);
    const bool jsonpath = jp::is_jsonpath(text);
    if (!doc) {
        return jsonpath ? redis_reply::array({}) : redis_reply::integer(0);
    }
    auto compiled = compile(text);
    if (auto* e = std::get_if<redis_reply>(&compiled)) {
        return std::move(*e);
    }
    const auto& p = std::get<jp::compiled>(compiled);
    const auto m = jp::select(p, doc, false);
    const auto bytes = [](const jp::match& x) {
        return redis_reply::integer(static_cast<std::int64_t>(redis_json::bytes_of(*x._value)));
    };
    if (!p._legacy) {
        std::vector<redis_reply> out;
        out.reserve(m.size());
        for (const auto& x : m) {
            out.push_back(bytes(x));
        }
        return redis_reply::array(std::move(out));
    }
    if (m.empty()) {
        return ops_detail::path_error(p._text, "does not exist");
    }
    return bytes(m.front());
}

/// `JSON.GET ... FORMAT EXPAND|EXPAND1` of `doc` for `paths` (none: the
/// root): one array per path of all its selected values (legacy paths
/// too; none for a path that selects nothing or does not parse).
[[nodiscard]] inline auto get_expanded(const node& doc, const std::vector<std::string>& paths,
                                       bool once) -> redis_reply {
    std::vector<redis_reply> out;
    const std::vector<std::string> root{"."};
    for (const auto& text : paths.empty() ? root : paths) {
        // A path that does not parse selects nothing here.
        auto compiled = jp::compile(text);
        const auto* p = std::get_if<jp::compiled>(&compiled);
        std::vector<redis_reply> values;
        if (p == nullptr) {
            out.push_back(redis_reply::array({}));
            continue;
        }
        const auto m = jp::select(*p, doc, false);
        for (const auto& x : m) {
            values.push_back(once ? ops_detail::expanded_once(*x._value)
                                  : ops_detail::expanded(*x._value));
        }
        out.push_back(redis_reply::array(std::move(values)));
    }
    return redis_reply::array(std::move(out));
}

/// A `JSON.NUMINCRBY`/`NUMMULTBY` answer (RESP2's JSON text) in RESP3's
/// form: an array of integers, doubles and nulls.
[[nodiscard]] inline auto number_reply_v3(const redis_reply& r) -> redis_reply {
    if (r._kind != redis_reply_kind::bulk) {
        return r;
    }
    auto parsed = redis_json::parse(r._text);
    if (parsed._error) {
        return r;
    }
    const auto one = [](const redis_json::value& v) -> redis_reply {
        if (v._kind == redis_json::kind::integer) {
            return redis_reply::integer(v._int);
        }
        if (v.is_number()) {
            return redis_reply::double_value(redis_double_text(ops_detail::as_double(v)));
        }
        return redis_reply::null();
    };
    std::vector<redis_reply> out;
    if (parsed._value->_kind == redis_json::kind::array) {
        for (const auto& e : parsed._value->_array) {
            out.push_back(one(*e));
        }
    } else {
        out.push_back(one(*parsed._value));
    }
    return redis_reply::array(std::move(out));
}

}  // namespace kythira::redis_json_cmd
