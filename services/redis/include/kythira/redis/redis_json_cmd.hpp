// Copyright (c) 2027 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// The JSON commands' meaning on one document (redis-general-data-types
/// task 49, Requirement 48.1), free of any store: what `JSON.SET`,
/// `JSON.DEL`, `JSON.GET`, `JSON.TYPE` and `JSON.MGET` answer and what they
/// leave behind, as Redis 8's JSON module (RedisJSON 2.8) does, including
/// its quirks:
///
/// - `JSON.SET` on a missing key takes only the root path; on an existing
///   key a path that selects nothing may add one object member if it is
///   static (no wildcard, scan, slice, union or filter) and its parent is
///   an object, is "out of range" if it ends in an index, and otherwise
///   answers null, or "wrong static path" if it is not static.
/// - `JSON.DEL` drops every selected path whose text (its steps joined by
///   `,`) starts with another selected path's text, a true ancestor or not
///   (so `$[1,10]` deletes index 1 only, as in the module), deletes the
///   rest from the last index backwards, counts the deletes that found
///   their path, and deletes the key when its root ends up an empty
///   object or array.
/// - A multi-path `JSON.GET` skips paths that do not parse; it answers in
///   the JSONPath form when any path's text is a JSONPath.
///
/// The `exec` appliers (redis_json_exec.hpp) and the front end's reads call
/// these, so every replica and every reader agrees.

#include <kythira/redis/redis_json.hpp>
#include <kythira/redis/redis_json_path.hpp>
#include <kythira/redis/redis_reply.hpp>

#include <algorithm>
#include <cctype>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

namespace kythira::redis_json_cmd {

using redis_json::node;
namespace jp = redis_json::path;

inline constexpr std::string_view k_wrongtype = "Existing key has wrong Redis type";
inline constexpr std::string_view k_root = "ERR new objects must be created at the root";
inline constexpr std::string_view k_static = "Err wrong static path";
inline constexpr std::string_view k_index = "ERR array index out of range";
inline constexpr std::string_view k_syntax = "ERR syntax error";

/// What a write leaves under the key.
enum class change : std::uint8_t {
    none,   ///< the document as it was
    put,    ///< `_doc`
    erase,  ///< no key
};

struct outcome {
    redis_reply _reply;
    change _change = change::none;
    node _doc;
};

/// `JSON.SET`'s condition.
enum class condition : std::uint8_t {
    none,
    nx,
    xx
};

// ---- copy-on-write edits -------------------------------------------------------

/// `at` with the value at `loc` replaced by `v`, copying the nodes on the
/// way; null when `loc` leads nowhere.
[[nodiscard]] inline auto replace_at(const node& at, std::span<const jp::step> loc, const node& v)
    -> node {
    if (loc.empty()) {
        return v;
    }
    redis_json::value copy = *at;
    if (const auto* k = std::get_if<std::string>(&loc.front())) {
        if (copy._kind != redis_json::kind::object) {
            return nullptr;
        }
        for (auto& [name, child] : copy._object) {
            if (name == *k) {
                child = replace_at(child, loc.subspan(1), v);
                if (!child) {
                    return nullptr;
                }
                return redis_json::seal(std::move(copy));
            }
        }
        return nullptr;
    }
    const auto i = std::get<std::size_t>(loc.front());
    if (copy._kind != redis_json::kind::array || i >= copy._array.size()) {
        return nullptr;
    }
    copy._array[i] = replace_at(copy._array[i], loc.subspan(1), v);
    if (!copy._array[i]) {
        return nullptr;
    }
    return redis_json::seal(std::move(copy));
}

/// `at` with the value at `loc` (not the root) removed; null when `loc`
/// leads nowhere.
[[nodiscard]] inline auto erase_at(const node& at, std::span<const jp::step> loc) -> node {
    redis_json::value copy = *at;
    if (const auto* k = std::get_if<std::string>(&loc.front())) {
        if (copy._kind != redis_json::kind::object) {
            return nullptr;
        }
        for (auto it = copy._object.begin(); it != copy._object.end(); ++it) {
            if (it->first != *k) {
                continue;
            }
            if (loc.size() == 1) {
                // The module's swap-remove: the last member takes the
                // removed one's place.
                if (it + 1 != copy._object.end()) {
                    *it = std::move(copy._object.back());
                }
                copy._object.pop_back();
            } else {
                it->second = erase_at(it->second, loc.subspan(1));
                if (!it->second) {
                    return nullptr;
                }
            }
            return redis_json::seal(std::move(copy));
        }
        return nullptr;
    }
    const auto i = std::get<std::size_t>(loc.front());
    if (copy._kind != redis_json::kind::array || i >= copy._array.size()) {
        return nullptr;
    }
    if (loc.size() == 1) {
        copy._array.erase(copy._array.begin() + static_cast<std::ptrdiff_t>(i));
    } else {
        copy._array[i] = erase_at(copy._array[i], loc.subspan(1));
        if (!copy._array[i]) {
            return nullptr;
        }
    }
    return redis_json::seal(std::move(copy));
}

/// `obj` (an object) with member `key` set to `v` at the end.
[[nodiscard]] inline auto with_member(const node& obj, std::string key, node v) -> node {
    redis_json::value copy = *obj;
    copy._object.emplace_back(std::move(key), std::move(v));
    return redis_json::seal(std::move(copy));
}

// ---- paths ---------------------------------------------------------------------

/// `text` compiled, or the reply its syntax error is.
[[nodiscard]] inline auto compile(std::string_view text)
    -> std::variant<jp::compiled, redis_reply> {
    auto c = jp::compile(text);
    if (auto* e = std::get_if<jp::syntax_error>(&c)) {
        return redis_reply::error(e->_text);
    }
    return std::get<jp::compiled>(std::move(c));
}

/// A location's text as the module compares them: steps joined by `,`.
[[nodiscard]] inline auto location_text(const std::vector<jp::step>& loc) -> std::string {
    std::string out;
    for (std::size_t i = 0; i < loc.size(); ++i) {
        if (i != 0) {
            out += ',';
        }
        if (const auto* k = std::get_if<std::string>(&loc[i])) {
            out += *k;
        } else {
            out += std::to_string(std::get<std::size_t>(loc[i]));
        }
    }
    return out;
}

/// A step as the module holds it, text: an index, or a key that reads as
/// one (Rust's `usize` parse: an optional `+`, then digits that fit), as a
/// number; otherwise none.
[[nodiscard]] inline auto step_number(const jp::step& s) -> std::optional<std::uint64_t> {
    if (const auto* i = std::get_if<std::size_t>(&s)) {
        return *i;
    }
    std::string_view k = std::get<std::string>(s);
    if (k.starts_with('+')) {
        k.remove_prefix(1);
    }
    if (k.empty()) {
        return std::nullopt;
    }
    std::uint64_t n = 0;
    for (const char c : k) {
        if (c < '0' || c > '9') {
            return std::nullopt;
        }
        const auto d = static_cast<std::uint64_t>(c - '0');
        if (n > (std::numeric_limits<std::uint64_t>::max() - d) / 10) {
            return std::nullopt;
        }
        n = n * 10 + d;
    }
    return n;
}

/// The module's write order, step by step on the steps' text: two that
/// read as numbers larger first, a number before a name, names larger
/// first; a location before the longer one it begins. A filter's member
/// position (a key "0", "1", ...) so sorts among the indexes.
[[nodiscard]] inline auto deletes_before(const std::vector<jp::step>& a,
                                         const std::vector<jp::step>& b) -> bool {
    const auto n = std::min(a.size(), b.size());
    for (std::size_t i = 0; i < n; ++i) {
        const auto an = step_number(a[i]);
        const auto bn = step_number(b[i]);
        if (an && bn) {
            if (*an != *bn) {
                return *an > *bn;
            }
            continue;
        }
        if (!an && !bn) {
            const auto& ak = std::get<std::string>(a[i]);
            const auto& bk = std::get<std::string>(b[i]);
            if (ak != bk) {
                return ak > bk;
            }
            continue;
        }
        return an.has_value();
    }
    return a.size() > b.size();
}

/// Which of two `JSON.SET` locations the module's answer follows (it
/// writes every one that leads somewhere, but answers as the one first in
/// this order wrote): step by step, a step that reads as a number before a
/// name, smaller numbers first, larger names first. Found by probing
/// RedisJSON 2.8 with filters over objects, whose member positions lead
/// nowhere.
[[nodiscard]] inline auto answers_before(const std::vector<jp::step>& a,
                                         const std::vector<jp::step>& b) -> bool {
    const auto n = std::min(a.size(), b.size());
    for (std::size_t i = 0; i < n; ++i) {
        const auto an = step_number(a[i]);
        const auto bn = step_number(b[i]);
        if (an && bn) {
            if (*an != *bn) {
                return *an < *bn;
            }
            continue;
        }
        if (!an && !bn) {
            const auto& ak = std::get<std::string>(a[i]);
            const auto& bk = std::get<std::string>(b[i]);
            if (ak != bk) {
                return ak > bk;
            }
            continue;
        }
        return an.has_value();
    }
    return a.size() < b.size();
}

/// The locations a write goes to, as the module prepares them for `JSON.SET`
/// and `JSON.DEL` alike: each location whose text begins with another,
/// different location's text is dropped (the module's string test, so
/// `a` drops `ab` as well as `a,x`; duplicates stay), and the rest are in
/// delete order.
[[nodiscard]] inline auto prune(std::vector<jp::match> matches)
    -> std::vector<std::vector<jp::step>> {
    std::set<std::string> texts;
    for (const auto& m : matches) {
        texts.insert(location_text(m._location));
    }
    std::vector<std::vector<jp::step>> kept;
    for (auto& m : matches) {
        const auto t = location_text(m._location);
        const bool nested = std::any_of(texts.begin(), texts.end(), [&](const std::string& o) {
            return o.size() < t.size() && t.starts_with(o);
        });
        if (!nested) {
            kept.push_back(std::move(m._location));
        }
    }
    std::stable_sort(kept.begin(), kept.end(), deletes_before);
    return kept;
}

// ---- writes --------------------------------------------------------------------

/// Where a `JSON.SET` writes, decided on the document it was checked
/// against: the root, the selected locations, or a new member of the
/// object at `_parent`.
struct set_plan {
    enum class kind : std::uint8_t {
        root,
        replace,
        add
    } _kind = kind::root;
    std::vector<std::vector<jp::step>> _locations;
    std::vector<jp::step> _parent;
    std::string _key;
    node _value;
};

/// `JSON.SET key path value [NX|XX]` checked against `doc` (null: no
/// key): the plan, or the reply that ends the command (an error, or null
/// for an unmet condition). `JSON.MSET` checks each triple's path before
/// its value (`path_first`); `JSON.SET` reads the value first.
[[nodiscard]] inline auto plan_set(const node& doc, std::string_view path, std::string_view text,
                                   condition cond, bool path_first = false)
    -> std::variant<set_plan, redis_reply> {
    std::optional<redis_json::parse_result> parsed;
    const auto value = [&]() -> const redis_json::parse_result& {
        if (!parsed) {
            parsed = redis_json::parse(text);
        }
        return *parsed;
    };
    if (!path_first && value()._error) {
        return redis_reply::error(value()._error->text());
    }
    // The plan carrying the value, or the value's parse error.
    const auto planned = [&](set_plan p) -> std::variant<set_plan, redis_reply> {
        if (value()._error) {
            return redis_reply::error(value()._error->text());
        }
        p._value = value()._value;
        return p;
    };
    auto compiled = compile(path);
    if (!doc) {
        // XX answers before the root rule.
        if (cond == condition::xx) {
            return redis_reply::null();
        }
        const auto* p = std::get_if<jp::compiled>(&compiled);
        if (p == nullptr || !p->_elements.empty()) {
            return redis_reply::error(std::string(k_root));
        }
        return planned({});
    }
    if (auto* e = std::get_if<redis_reply>(&compiled)) {
        return std::move(*e);
    }
    const auto& p = std::get<jp::compiled>(compiled);
    // NX may add, so it takes a static path, matched or not.
    if (cond == condition::nx && !p.is_static()) {
        return redis_reply::error(std::string(k_static));
    }
    auto matches = jp::select(p, doc);
    if (!matches.empty()) {
        if (cond == condition::nx) {
            return redis_reply::null();
        }
        set_plan out;
        out._kind = set_plan::kind::replace;
        out._locations = prune(std::move(matches));
        return planned(std::move(out));
    }
    if (cond == condition::xx) {
        return redis_reply::null();
    }
    if (!p.is_static()) {
        return redis_reply::error(std::string(k_static));
    }
    const auto& last = p._elements.back()._selector;
    if (last._kind == jp::ast::selector::kind::indexes) {
        return redis_reply::error(std::string(k_index));
    }
    jp::compiled parent = p;
    parent._elements.pop_back();
    // The parent's type is checked when the plan is carried out: a
    // `JSON.MSET` triple adds to what the earlier triples left there.
    auto up = jp::select(parent, doc);
    if (up.empty()) {
        if (path_first && value()._error) {
            return redis_reply::error(value()._error->text());
        }
        return redis_reply::null();
    }
    set_plan out;
    out._kind = set_plan::kind::add;
    out._parent = std::move(up.front()._location);
    // A key, or a one-key bracket union: both keep the name in `_keys`.
    out._key = last._keys.front();
    return planned(std::move(out));
}

/// `plan` carried out on `doc` (null: no key): the new document, or null
/// when nothing was written (every location led nowhere), which answers
/// null. `first_wrote`, when given, is whether the location the module's
/// answer follows (`answers_before`) was written: the module answers by
/// that one alone, though it writes every location that leads somewhere.
[[nodiscard]] inline auto carry_out(const node& doc, const set_plan& plan,
                                    bool* first_wrote = nullptr) -> node {
    if (first_wrote != nullptr) {
        *first_wrote = true;
    }
    switch (plan._kind) {
        case set_plan::kind::root:
            return plan._value;
        case set_plan::kind::replace: {
            // A location that leads nowhere (a filter's member position)
            // writes nothing.
            node next = doc;
            bool wrote = false;
            const auto& locs = plan._locations;
            const auto* deciding =
                locs.empty() ? nullptr
                             : &*std::min_element(locs.begin(), locs.end(), answers_before);
            for (const auto& loc : plan._locations) {
                if (!next) {
                    break;
                }
                if (auto changed = replace_at(next, loc, plan._value)) {
                    next = std::move(changed);
                    wrote = true;
                } else if (first_wrote != nullptr && &loc == deciding) {
                    *first_wrote = false;
                }
            }
            return wrote ? next : nullptr;
        }
        case set_plan::kind::add: {
            if (!doc) {
                return nullptr;
            }
            node parent = doc;
            for (const auto& s : plan._parent) {
                const node* child = nullptr;
                if (const auto* k = std::get_if<std::string>(&s)) {
                    child =
                        parent->_kind == redis_json::kind::object ? parent->member(*k) : nullptr;
                } else {
                    const auto i = std::get<std::size_t>(s);
                    child = parent->_kind == redis_json::kind::array && i < parent->_array.size()
                                ? &parent->_array[i]
                                : nullptr;
                }
                if (child == nullptr) {
                    return nullptr;
                }
                parent = *child;
            }
            if (parent->_kind != redis_json::kind::object) {
                return nullptr;
            }
            // A member an earlier triple of the same JSON.MSET added stays
            // as that one left it.
            if (parent->member(plan._key) != nullptr) {
                return nullptr;
            }
            return replace_at(doc, plan._parent, with_member(parent, plan._key, plan._value));
        }
    }
    return nullptr;
}

/// `JSON.SET key path value [NX|XX]` on `doc` (null: no key).
[[nodiscard]] inline auto set(const node& doc, std::string_view path, std::string_view text,
                              condition cond) -> outcome {
    auto plan = plan_set(doc, path, text, cond);
    if (auto* r = std::get_if<redis_reply>(&plan)) {
        return {std::move(*r)};
    }
    bool first_wrote = true;
    auto next = carry_out(doc, std::get<set_plan>(plan), &first_wrote);
    if (!next) {
        return {redis_reply::null()};
    }
    return {first_wrote ? redis_reply::simple("OK") : redis_reply::null(), change::put,
            std::move(next)};
}

/// `JSON.DEL key [path]` (and `JSON.FORGET`) on `doc` (null: no key).
[[nodiscard]] inline auto del(const node& doc, std::optional<std::string_view> path) -> outcome {
    if (!doc) {
        return {redis_reply::integer(0)};
    }
    if (!path) {
        return {redis_reply::integer(1), change::erase};
    }
    auto compiled = compile(*path);
    if (auto* e = std::get_if<redis_reply>(&compiled)) {
        return {std::move(*e)};
    }
    auto matches = jp::select(std::get<jp::compiled>(compiled), doc);
    for (const auto& m : matches) {
        if (m._location.empty()) {
            return {redis_reply::integer(1), change::erase};
        }
    }
    const auto kept = prune(std::move(matches));
    node next = doc;
    std::int64_t deleted = 0;
    for (const auto& loc : kept) {
        if (auto changed = erase_at(next, loc)) {
            next = std::move(changed);
            ++deleted;
        }
    }
    if (deleted == 0) {
        return {redis_reply::integer(0)};
    }
    const bool empty = (next->_kind == redis_json::kind::object && next->_object.empty()) ||
                       (next->_kind == redis_json::kind::array && next->_array.empty());
    if (empty) {
        return {redis_reply::integer(deleted), change::erase};
    }
    return {redis_reply::integer(deleted), change::put, std::move(next)};
}

// ---- reads ---------------------------------------------------------------------

namespace detail {

[[nodiscard]] inline auto upper(std::string_view s) -> std::string {
    std::string out(s);
    for (auto& c : out) {
        c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    }
    return out;
}

[[nodiscard]] inline auto matched_values(const std::vector<jp::match>& m) -> std::vector<node> {
    std::vector<node> out;
    out.reserve(m.size());
    for (const auto& x : m) {
        out.push_back(x._value);
    }
    return out;
}

}  // namespace detail

/// `JSON.GET`'s arguments after the key: its format and its paths.
/// `JSON.GET`'s `FORMAT`: JSON text, or RESP3's own types.
enum class expand : std::uint8_t {
    none,  ///< `STRING`, the default
    all,   ///< `EXPAND`
    once,  ///< `EXPAND1`
};

struct get_request {
    redis_json::format _format;
    expand _expand = expand::none;
    std::vector<std::string> _paths;
};

/// Parses `JSON.GET`'s words after the key (RESP `version`): the format
/// options may come anywhere; every other word is a path.
[[nodiscard]] inline auto parse_get(std::span<const std::string> args, int version)
    -> std::variant<get_request, redis_reply> {
    get_request out;
    for (std::size_t i = 0; i < args.size(); ++i) {
        const auto word = detail::upper(args[i]);
        const bool takes =
            word == "INDENT" || word == "NEWLINE" || word == "SPACE" || word == "FORMAT";
        if (takes && i + 1 >= args.size()) {
            return redis_reply::error("ERR wrong number of arguments for 'json.get' command");
        }
        if (word == "INDENT") {
            out._format._indent = args[++i];
        } else if (word == "NEWLINE") {
            out._format._newline = args[++i];
        } else if (word == "SPACE") {
            out._format._space = args[++i];
        } else if (word == "NOESCAPE") {
            continue;
        } else if (word == "FORMAT") {
            if (version < 3) {
                return redis_reply::error("ERR FORMAT argument is not supported on RESP2");
            }
            // The module reads these words as written.
            const auto& how = args[++i];
            if (how == "EXPAND") {
                out._expand = expand::all;
            } else if (how == "EXPAND1") {
                out._expand = expand::once;
            } else if (how != "STRING") {
                return redis_reply::error("ERR wrong reply format");
            }
        } else {
            out._paths.push_back(args[i]);
        }
    }
    return out;
}

/// `JSON.GET` of `doc` (an existing document).
[[nodiscard]] inline auto get(const node& doc, const get_request& r) -> redis_reply {
    const auto& f = r._format;
    if (r._paths.size() <= 1) {
        auto compiled = compile(r._paths.empty() ? std::string_view(".") : r._paths.front());
        if (auto* e = std::get_if<redis_reply>(&compiled)) {
            return std::move(*e);
        }
        const auto& p = std::get<jp::compiled>(compiled);
        const auto m = jp::select(p, doc, false);
        if (!p._legacy) {
            return redis_reply::bulk(redis_json::array_text(detail::matched_values(m), f));
        }
        if (m.empty()) {
            return redis_reply::error("ERR Path '" + p._text + "' does not exist");
        }
        return redis_reply::bulk(redis_json::to_text(*m.front()._value, f));
    }
    const bool jsonpath = std::any_of(r._paths.begin(), r._paths.end(),
                                      [](const std::string& t) { return jp::is_jsonpath(t); });
    redis_json::value out;
    out._kind = redis_json::kind::object;
    for (const auto& text : r._paths) {
        auto compiled = jp::compile(text);
        const auto* p = std::get_if<jp::compiled>(&compiled);
        if (p == nullptr) {
            continue;
        }
        const auto m = jp::select(*p, doc, false);
        node v;
        if (jsonpath) {
            redis_json::value a;
            a._kind = redis_json::kind::array;
            a._array = detail::matched_values(m);
            v = redis_json::seal(std::move(a));
        } else if (m.empty()) {
            return redis_reply::error("ERR Path '" + text + "' does not exist");
        } else {
            v = m.front()._value;
        }
        bool seen = false;
        for (auto& [k, old] : out._object) {
            if (k == text) {
                old = v;
                seen = true;
            }
        }
        if (!seen) {
            out._object.emplace_back(text, std::move(v));
        }
    }
    return redis_reply::bulk(redis_json::to_text(out, f));
}

/// `JSON.TYPE key [path]` of `doc` (null: no key), in RESP `version`: RESP3
/// wraps every answer in one more array, as the module does.
[[nodiscard]] inline auto type(const node& doc, std::optional<std::string_view> path, int version)
    -> redis_reply {
    const auto wrap = [&](redis_reply r) {
        return version >= 3 ? redis_reply::array({std::move(r)}) : r;
    };
    if (!doc) {
        return wrap(redis_reply::null());
    }
    auto compiled = compile(path.value_or("."));
    if (auto* e = std::get_if<redis_reply>(&compiled)) {
        return std::move(*e);
    }
    const auto& p = std::get<jp::compiled>(compiled);
    const auto m = jp::select(p, doc, false);
    if (p._legacy) {
        if (m.empty()) {
            return wrap(redis_reply::null());
        }
        return wrap(redis_reply::bulk(std::string(redis_json::type_name(*m.front()._value))));
    }
    std::vector<redis_reply> names;
    names.reserve(m.size());
    for (const auto& x : m) {
        names.push_back(redis_reply::bulk(std::string(redis_json::type_name(*x._value))));
    }
    return wrap(redis_reply::array(std::move(names)));
}

/// One key's `JSON.MGET` answer for path `p` (null doc: no key, or not a
/// JSON value).
[[nodiscard]] inline auto mget_one(const node& doc, const jp::compiled& p) -> redis_reply {
    if (!doc) {
        return redis_reply::null();
    }
    const auto m = jp::select(p, doc, false);
    if (!p._legacy) {
        return redis_reply::bulk(redis_json::array_text(detail::matched_values(m)));
    }
    if (m.empty()) {
        return redis_reply::null();
    }
    return redis_reply::bulk(redis_json::to_text(*m.front()._value));
}

}  // namespace kythira::redis_json_cmd
