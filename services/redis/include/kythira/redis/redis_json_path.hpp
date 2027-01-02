// Copyright (c) 2027 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// JSON paths (task 49, Requirement 48.1): RedisJSON 2.8's JSONPath
/// dialect and its legacy paths, read and evaluated as the reference
/// module does, so every command selects the same values in the same
/// order.
///
/// - **JSONPath** starts `$` followed by `.`, `[` or nothing: `.key`
///   (letters, digits and `_-$:#+/%^~\``), `.*`, `..key`, `..*`,
///   `..[...]`, and brackets holding `*`, quoted keys (`'a'` or `"a"`,
///   `\\` escaping the quotes and itself), indexes (negative from the end,
///   and clamped to the first element below it), `start:end:step` slices
///   (step 1 or more) and filters `?(...)`. Spaces may stand between any
///   two tokens.
/// - **Filters** compare terms with `== != < <= > >= =~`, joined by `&&`
///   (binding tighter) and `||` with parentheses. A term is a number,
///   string, `true`, `false`, `null`, or a path from `@` (the element
///   tested) or `$`; a path term stands for its value only when it selects
///   exactly one. A term alone is true when it has a value. Numbers compare
///   as numbers, strings bytewise, `false` below `true`; other pairs are
///   unequal and unordered. `=~` is a regular expression match of a
///   string.
/// - A filter tests an array's elements, an object's values, or a scalar
///   itself; `..` applies the rest of the path to a value, then to each of
///   its descendants in document order.
/// - **Legacy paths** (anything else) read as `$` for `.`, `$` + the path
///   when it starts with `.` or `[`... (see `compile`), and select one
///   value: the first match.
///
/// A syntax error is reported as the module's parser does ("Error
/// occurred on position N, ..."); the list of what was expected there is
/// this parser's, which may differ from the reference's wording.

#include <kythira/redis/redis_json.hpp>

#include <array>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <memory>
#include <optional>
#include <regex>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

namespace kythira::redis_json::path {

/// One step from a value to a child: an object key or an array index.
using step = std::variant<std::string, std::size_t>;

/// A selected value and where it is.
struct match {
    node _value;
    std::vector<step> _location;
};

namespace ast {

struct filter;

struct selector {
    enum class kind : std::uint8_t {
        key,
        all,
        keys,
        indexes,
        slice,
        filter
    } _kind = kind::key;
    std::vector<std::string> _keys;
    std::vector<std::int64_t> _indexes;
    std::optional<std::int64_t> _start;
    std::optional<std::int64_t> _end;
    std::size_t _step_by = 1;
    std::shared_ptr<const filter> _filter;
};

struct element {
    bool _scan = false;  // `..`
    selector _selector;
};

struct term {
    enum class kind : std::uint8_t {
        number,
        string,
        boolean,
        null,
        current,
        root
    } _kind = kind::null;
    double _number = 0;
    bool _is_int = false;
    std::int64_t _int = 0;
    std::string _string;
    bool _bool = false;
    std::vector<element> _path;
};

enum class op : std::uint8_t {
    none,
    eq,
    ne,
    lt,
    le,
    gt,
    ge,
    re
};

struct filter {
    enum class kind : std::uint8_t {
        single,
        conj,
        disj
    } _kind = kind::single;
    term _left;
    op _op = op::none;
    term _right;
    std::vector<std::shared_ptr<const filter>> _parts;
};

}  // namespace ast

/// A compiled path.
struct compiled {
    /// The JSONPath text evaluated (a legacy path's converted form).
    std::string _text;
    bool _legacy = false;
    std::vector<ast::element> _elements;

    /// Whether the path names one place at most (no wildcard, scan, slice,
    /// union or filter): the paths `JSON.SET` may create a key through.
    [[nodiscard]] auto is_static() const noexcept -> bool {
        for (const auto& e : _elements) {
            if (e._scan) {
                return false;
            }
            const auto k = e._selector._kind;
            if (k == ast::selector::kind::key) {
                continue;
            }
            if (k == ast::selector::kind::keys && e._selector._keys.size() == 1) {
                continue;
            }
            if (k == ast::selector::kind::indexes && e._selector._indexes.size() == 1) {
                continue;
            }
            return false;
        }
        return true;
    }
};

/// A path that does not parse.
struct syntax_error {
    std::string _text;
};

namespace detail {

[[nodiscard]] constexpr auto literal_char(char c) noexcept -> bool {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' ||
           c == '-' || c == '$' || c == ':' || c == '#' || c == '+' || c == '/' || c == '%' ||
           c == '^' || c == '~' || c == '`';
}

class parser {
public:
    explicit parser(std::string_view text) : _s(text) {}

    auto query() -> std::vector<ast::element> {
        expect_char('$', "'$'");
        auto out = elements(false);
        ws();
        if (_i != _s.size()) {
            fail({"EOI", "'..'"});
        }
        return out;
    }

    std::optional<syntax_error> _error;

private:
    std::string_view _s;
    std::size_t _i = 0;

    struct failed {};

    [[noreturn]] auto fail(const std::vector<std::string>& expected) -> void {
        std::string t = "Error occurred on position " + std::to_string(_i) + ", \"";
        t += _s.substr(0, _i);
        if (_i < _s.size()) {
            t += " ---->>>> ";
            t += _s.substr(_i);
        } else {
            t += " <<<<----";
        }
        t += "\", expected one of the following: ";
        for (std::size_t k = 0; k < expected.size(); ++k) {
            t += (k == 0 ? "" : ", ") + expected[k];
        }
        t += '.';
        _error = syntax_error{std::move(t)};
        throw failed{};
    }

    auto ws() -> void {
        while (_i < _s.size() && _s[_i] == ' ') {
            ++_i;
        }
    }
    [[nodiscard]] auto at(std::string_view t) const -> bool { return _s.substr(_i).starts_with(t); }
    auto expect_char(char c, std::string_view what) -> void {
        if (_i >= _s.size() || _s[_i] != c) {
            fail({std::string(what)});
        }
        ++_i;
    }

    auto elements(bool in_filter) -> std::vector<ast::element> {
        std::vector<ast::element> out;
        for (;;) {
            const auto save = _i;
            ws();
            if (at("..")) {
                _i += 2;
                ws();
                ast::element e;
                e._scan = true;
                if (_i < _s.size() && _s[_i] == '*') {
                    ++_i;
                    e._selector._kind = ast::selector::kind::all;
                } else if (_i < _s.size() && _s[_i] == '[') {
                    e._selector = bracket();
                } else if (_i < _s.size() && literal_char(_s[_i])) {
                    e._selector = key();
                } else {
                    fail({"<string>", "'*'"});
                }
                out.push_back(std::move(e));
                continue;
            }
            if (at(".")) {
                ++_i;
                ws();
                ast::element e;
                if (_i < _s.size() && _s[_i] == '*') {
                    ++_i;
                    e._selector._kind = ast::selector::kind::all;
                } else if (_i < _s.size() && _s[_i] == '[') {
                    // `.[...]`: a bracket after the dot (legacy paths).
                    e._selector = bracket();
                } else if (_i < _s.size() && literal_char(_s[_i])) {
                    e._selector = key();
                } else {
                    fail({"<string>", "'*'"});
                }
                out.push_back(std::move(e));
                continue;
            }
            if (at("[")) {
                ast::element e;
                e._selector = bracket();
                out.push_back(std::move(e));
                continue;
            }
            _i = save;
            (void)in_filter;
            return out;
        }
    }

    auto key() -> ast::selector {
        const auto start = _i;
        while (_i < _s.size() && literal_char(_s[_i])) {
            ++_i;
        }
        ast::selector s;
        s._kind = ast::selector::kind::key;
        s._keys.emplace_back(_s.substr(start, _i - start));
        return s;
    }

    auto quoted() -> std::string {
        const char q = _s[_i];
        ++_i;
        std::string out;
        while (_i < _s.size() && _s[_i] != q) {
            if (_s[_i] == '\\') {
                if (_i + 1 < _s.size() &&
                    (_s[_i + 1] == '\'' || _s[_i + 1] == '"' || _s[_i + 1] == '\\')) {
                    out += _s[_i + 1];
                    _i += 2;
                    continue;
                }
                return fail_quoted();
            }
            out += _s[_i++];
        }
        if (_i >= _s.size()) {
            return fail_quoted();
        }
        ++_i;
        return out;
    }
    std::size_t _bracket_at = 0;
    auto fail_quoted() -> std::string {
        _i = _bracket_at;
        fail({"'<string>[,<string>,...]'", "'<number>'", "['start:end:steps']", "'*'"});
    }

    [[nodiscard]] auto number_at() const -> bool {
        std::size_t k = _i;
        if (k < _s.size() && _s[k] == '-') {
            ++k;
        }
        return k < _s.size() && _s[k] >= '0' && _s[k] <= '9';
    }
    auto number() -> std::int64_t {
        const auto start = _i;
        bool neg = false;
        if (_s[_i] == '-') {
            neg = true;
            ++_i;
        }
        std::int64_t v = 0;
        if (_i < _s.size() && _s[_i] == '0') {
            ++_i;
        } else {
            while (_i < _s.size() && _s[_i] >= '0' && _s[_i] <= '9') {
                v = v * 10 + (_s[_i] - '0');
                ++_i;
                if (v > (INT64_MAX / 10)) {
                    break;
                }
            }
        }
        (void)start;
        return neg ? -v : v;
    }

    auto bracket() -> ast::selector {
        _bracket_at = _i + 1;
        ++_i;  // '['
        ws();
        ast::selector s;
        const std::vector<std::string> expected = {"'<string>[,<string>,...]'", "'<number>'",
                                                   "['start:end:steps']", "'*'"};
        if (_i < _s.size() && _s[_i] == '*') {
            ++_i;
            s._kind = ast::selector::kind::all;
        } else if (at("?")) {
            // `?` and a filter, parenthesized or not.
            ++_i;
            s._kind = ast::selector::kind::filter;
            s._filter = std::make_shared<const ast::filter>(filter());
        } else if (_i < _s.size() && (_s[_i] == '\'' || _s[_i] == '"')) {
            s._kind = ast::selector::kind::keys;
            s._keys.push_back(quoted());
            for (;;) {
                ws();
                if (_i < _s.size() && _s[_i] == ',') {
                    ++_i;
                    ws();
                    if (_i >= _s.size() || (_s[_i] != '\'' && _s[_i] != '"')) {
                        fail({"'<string>'"});
                    }
                    s._keys.push_back(quoted());
                    continue;
                }
                break;
            }
        } else if (number_at() || (_i < _s.size() && _s[_i] == ':')) {
            std::optional<std::int64_t> first;
            if (number_at()) {
                first = number();
            }
            ws();
            if (_i < _s.size() && _s[_i] == ':') {
                ++_i;
                s._kind = ast::selector::kind::slice;
                s._start = first;
                ws();
                if (number_at()) {
                    s._end = number();
                }
                ws();
                if (_i < _s.size() && _s[_i] == ':') {
                    ++_i;
                    ws();
                    if (_i < _s.size() && _s[_i] >= '1' && _s[_i] <= '9') {
                        std::size_t step = 0;
                        while (_i < _s.size() && _s[_i] >= '0' && _s[_i] <= '9') {
                            step = step * 10 + static_cast<std::size_t>(_s[_i] - '0');
                            ++_i;
                        }
                        s._step_by = step;
                    } else if (_i < _s.size() && _s[_i] != ']' && _s[_i] != ' ') {
                        fail({"pos_number"});
                    }
                }
            } else {
                if (!first) {
                    fail(expected);
                }
                s._kind = ast::selector::kind::indexes;
                s._indexes.push_back(*first);
                for (;;) {
                    ws();
                    if (_i < _s.size() && _s[_i] == ',') {
                        ++_i;
                        ws();
                        if (!number_at()) {
                            fail({"'<number>'"});
                        }
                        s._indexes.push_back(number());
                        continue;
                    }
                    break;
                }
            }
        } else {
            fail(expected);
        }
        ws();
        if (_i >= _s.size() || _s[_i] != ']') {
            if (s._kind == ast::selector::kind::indexes && _s.size() > _i &&
                (_s[_i] == '.' || (_s[_i] >= '0' && _s[_i] <= '9'))) {
                _i = _bracket_at;
                fail({"['start:end:steps']"});
            }
            fail({"']'"});
        }
        ++_i;
        return s;
    }

    // ---- filters

    auto filter() -> ast::filter {
        std::vector<std::shared_ptr<const ast::filter>> ors;
        ors.push_back(std::make_shared<const ast::filter>(conjunction()));
        for (;;) {
            ws();
            if (at("||")) {
                _i += 2;
                ors.push_back(std::make_shared<const ast::filter>(conjunction()));
                continue;
            }
            break;
        }
        if (ors.size() == 1) {
            return *ors.front();
        }
        ast::filter f;
        f._kind = ast::filter::kind::disj;
        f._parts = std::move(ors);
        return f;
    }

    auto conjunction() -> ast::filter {
        std::vector<std::shared_ptr<const ast::filter>> ands;
        ands.push_back(std::make_shared<const ast::filter>(primary()));
        for (;;) {
            ws();
            if (at("&&")) {
                _i += 2;
                ands.push_back(std::make_shared<const ast::filter>(primary()));
                continue;
            }
            break;
        }
        if (ands.size() == 1) {
            return *ands.front();
        }
        ast::filter f;
        f._kind = ast::filter::kind::conj;
        f._parts = std::move(ands);
        return f;
    }

    auto primary() -> ast::filter {
        ws();
        if (_i < _s.size() && _s[_i] == '(') {
            ++_i;
            auto f = filter();
            ws();
            expect_char(')', "')'");
            return f;
        }
        ast::filter f;
        f._left = term();
        ws();
        const auto o = op();
        if (o != ast::op::none) {
            f._op = o;
            ws();
            f._right = term();
        }
        return f;
    }

    auto op() -> ast::op {
        struct entry {
            std::string_view _t;
            ast::op _op;
        };
        static constexpr std::array<entry, 7> ops{{{">=", ast::op::ge},
                                                   {"<=", ast::op::le},
                                                   {"==", ast::op::eq},
                                                   {"!=", ast::op::ne},
                                                   {"=~", ast::op::re},
                                                   {">", ast::op::gt},
                                                   {"<", ast::op::lt}}};
        for (const auto& e : ops) {
            if (at(e._t)) {
                _i += e._t.size();
                return e._op;
            }
        }
        return ast::op::none;
    }

    auto term() -> ast::term {
        ws();
        ast::term t;
        const std::vector<std::string> expected = {"decimal",      "from_current",  "from_root",
                                                   "boolean_true", "boolean_false", "null"};
        if (_i >= _s.size()) {
            fail(expected);
        }
        const char c = _s[_i];
        if (c == '@' || c == '$') {
            ++_i;
            t._kind = c == '@' ? ast::term::kind::current : ast::term::kind::root;
            // A first key or `*` may follow without a dot (`@a`, `@*`).
            const auto save = _i;
            ws();
            if (_i < _s.size() && literal_char(_s[_i])) {
                ast::element e;
                e._selector = key();
                t._path.push_back(std::move(e));
            } else if (_i < _s.size() && _s[_i] == '*') {
                ++_i;
                ast::element e;
                e._selector._kind = ast::selector::kind::all;
                t._path.push_back(std::move(e));
            } else {
                _i = save;
            }
            auto rest = elements(true);
            t._path.insert(t._path.end(), rest.begin(), rest.end());
            return t;
        }
        if (c == '\'' || c == '"') {
            t._kind = ast::term::kind::string;
            t._string = quoted();
            return t;
        }
        if (at("true") && !(word_after(4))) {
            _i += 4;
            t._kind = ast::term::kind::boolean;
            t._bool = true;
            return t;
        }
        if (at("false") && !(word_after(5))) {
            _i += 5;
            t._kind = ast::term::kind::boolean;
            return t;
        }
        if (at("null") && !(word_after(4))) {
            _i += 4;
            t._kind = ast::term::kind::null;
            return t;
        }
        if (number_at()) {
            const auto start = _i;
            if (_s[_i] == '-') {
                ++_i;
            }
            if (_s[_i] == '0') {
                ++_i;
            } else {
                while (_i < _s.size() && _s[_i] >= '0' && _s[_i] <= '9') {
                    ++_i;
                }
            }
            bool is_int = true;
            if (_i + 1 < _s.size() && _s[_i] == '.' && _s[_i + 1] >= '0' && _s[_i + 1] <= '9') {
                is_int = false;
                ++_i;
                while (_i < _s.size() && _s[_i] >= '0' && _s[_i] <= '9') {
                    ++_i;
                }
            }
            const auto text = std::string(_s.substr(start, _i - start));
            t._kind = ast::term::kind::number;
            t._number = std::strtod(text.c_str(), nullptr);
            if (is_int) {
                std::int64_t v = 0;
                const auto r = std::from_chars(text.data(), text.data() + text.size(), v);
                if (r.ec == std::errc{}) {
                    t._is_int = true;
                    t._int = v;
                }
            }
            return t;
        }
        fail(expected);
    }
    [[nodiscard]] auto word_after(std::size_t n) const -> bool {
        return _i + n < _s.size() && literal_char(_s[_i + n]);
    }
};

}  // namespace detail

/// Whether `text` is a JSONPath (else a legacy path).
[[nodiscard]] inline auto is_jsonpath(std::string_view text) noexcept -> bool {
    return !text.empty() && text[0] == '$' &&
           (text.size() == 1 || text[1] == '.' || text[1] == '[');
}

/// Compiles `text`, a JSONPath or a legacy path.
[[nodiscard]] inline auto compile(std::string_view text) -> std::variant<compiled, syntax_error> {
    compiled out;
    out._legacy = !is_jsonpath(text);
    if (out._legacy) {
        if (text == ".") {
            out._text = "$";
        } else if (text[0] == '.') {
            out._text = "$" + std::string(text);
        } else {
            out._text = "$." + std::string(text);
        }
    } else {
        out._text = std::string(text);
    }
    detail::parser p(out._text);
    try {
        out._elements = p.query();
    } catch (...) {
        return p._error.value_or(syntax_error{"Error occurred on position 0"});
    }
    return out;
}

namespace detail {

using ast::element;
using ast::selector;

struct evaluator {
    const node& _root;
    bool _track = true;

    [[nodiscard]] auto run(const std::vector<element>& elements, const node& start,
                           const std::vector<step>& at) const -> std::vector<match> {
        std::vector<match> cur{{start, at}};
        for (const auto& e : elements) {
            std::vector<match> next;
            for (const auto& m : cur) {
                apply(e, m, next);
            }
            cur = std::move(next);
        }
        return cur;
    }

    auto child(const match& m, step s, node v, std::vector<match>& out) const -> void {
        match c;
        c._value = std::move(v);
        if (_track) {
            c._location = m._location;
            c._location.push_back(std::move(s));
        }
        out.push_back(std::move(c));
    }

    auto apply(const element& e, const match& m, std::vector<match>& out) const -> void {
        select(e._selector, m, out);
        if (e._scan) {
            scan(e._selector, m, out);
        }
    }

    auto scan(const selector& sel, const match& m, std::vector<match>& out) const -> void {
        const auto& v = *m._value;
        if (v._kind == kind::object) {
            for (const auto& [k, c] : v._object) {
                match cm;
                cm._value = c;
                if (_track) {
                    cm._location = m._location;
                    cm._location.emplace_back(k);
                }
                select(sel, cm, out);
                scan(sel, cm, out);
            }
        } else if (v._kind == kind::array) {
            for (std::size_t i = 0; i < v._array.size(); ++i) {
                match cm;
                cm._value = v._array[i];
                if (_track) {
                    cm._location = m._location;
                    cm._location.emplace_back(i);
                }
                select(sel, cm, out);
                scan(sel, cm, out);
            }
        }
    }

    auto select(const selector& sel, const match& m, std::vector<match>& out) const -> void {
        const auto& v = *m._value;
        switch (sel._kind) {
            case selector::kind::key:
            case selector::kind::keys:
                if (v._kind == kind::object) {
                    for (const auto& k : sel._keys) {
                        if (const auto* c = v.member(k)) {
                            child(m, k, *c, out);
                        }
                    }
                }
                return;
            case selector::kind::all:
                if (v._kind == kind::object) {
                    for (const auto& [k, c] : v._object) {
                        child(m, k, c, out);
                    }
                } else if (v._kind == kind::array) {
                    for (std::size_t i = 0; i < v._array.size(); ++i) {
                        child(m, i, v._array[i], out);
                    }
                }
                return;
            case selector::kind::indexes:
                if (v._kind == kind::array) {
                    const auto n = static_cast<std::int64_t>(v._array.size());
                    for (auto i : sel._indexes) {
                        if (i < 0) {
                            i = std::max<std::int64_t>(0, n + i);
                        }
                        if (i < n) {
                            child(m, static_cast<std::size_t>(i),
                                  v._array[static_cast<std::size_t>(i)], out);
                        }
                    }
                }
                return;
            case selector::kind::slice:
                if (v._kind == kind::array) {
                    const auto n = static_cast<std::int64_t>(v._array.size());
                    const auto norm = [n](std::int64_t i) {
                        return i < 0 ? std::max<std::int64_t>(0, n + i) : std::min(i, n);
                    };
                    const auto b = sel._start ? norm(*sel._start) : 0;
                    const auto e = sel._end ? norm(*sel._end) : n;
                    for (auto i = b; i < e; i += static_cast<std::int64_t>(sel._step_by)) {
                        child(m, static_cast<std::size_t>(i), v._array[static_cast<std::size_t>(i)],
                              out);
                    }
                }
                return;
            case selector::kind::filter:
                if (v._kind == kind::object) {
                    // The module records an object member found by a
                    // filter under its position, as if it were a key: a
                    // write through `$.o[?(...)]` reaches the member named
                    // "0", "1", ... if there is one, else nothing.
                    for (std::size_t i = 0; i < v._object.size(); ++i) {
                        const auto& c = v._object[i].second;
                        if (test(*sel._filter, c)) {
                            child(m, std::to_string(i), c, out);
                        }
                    }
                } else if (v._kind == kind::array) {
                    for (std::size_t i = 0; i < v._array.size(); ++i) {
                        if (test(*sel._filter, v._array[i])) {
                            child(m, i, v._array[i], out);
                        }
                    }
                } else if (test(*sel._filter, m._value)) {
                    // A scalar is tested itself.
                    out.push_back(m);
                }
                return;
        }
    }

    // A term's value: a literal, or the one value its path selects.
    struct term_value {
        node _node;  // null: no value
    };

    [[nodiscard]] auto value_of(const ast::term& t, const node& current) const -> node {
        switch (t._kind) {
            case ast::term::kind::number:
                return t._is_int ? make_int(t._int) : make_real(t._number);
            case ast::term::kind::string:
                return make_string(t._string);
            case ast::term::kind::boolean:
                return make_bool(t._bool);
            case ast::term::kind::null:
                return make_null();
            case ast::term::kind::current:
            case ast::term::kind::root: {
                evaluator inner{_root, false};
                const auto got =
                    inner.run(t._path, t._kind == ast::term::kind::current ? current : _root, {});
                if (got.size() == 1) {
                    return got.front()._value;
                }
                return nullptr;
            }
        }
        return nullptr;
    }

    [[nodiscard]] auto test(const ast::filter& f, const node& current) const -> bool {
        switch (f._kind) {
            case ast::filter::kind::conj:
                for (const auto& p : f._parts) {
                    if (!test(*p, current)) {
                        return false;
                    }
                }
                return true;
            case ast::filter::kind::disj:
                for (const auto& p : f._parts) {
                    if (test(*p, current)) {
                        return true;
                    }
                }
                return false;
            case ast::filter::kind::single:
                break;
        }
        const auto left = value_of(f._left, current);
        if (f._op == ast::op::none) {
            return left != nullptr;
        }
        const auto right = value_of(f._right, current);
        if (!left || !right) {
            return f._op == ast::op::ne;
        }
        return compare(*left, f._op, *right);
    }

    static auto compare(const value& a, ast::op o, const value& b) -> bool {
        if (o == ast::op::re) {
            if (a._kind != kind::string || b._kind != kind::string) {
                return false;
            }
            try {
                return std::regex_search(a._str, rust_regex(b._str));
            } catch (const std::regex_error&) {
                return false;
            }
        }
        const int c = order(a, b);
        // Arrays and objects compare for equality only.
        const bool scalar = a._kind != kind::array && a._kind != kind::object;
        if (!scalar && o != ast::op::eq && o != ast::op::ne) {
            return false;
        }
        switch (o) {
            case ast::op::eq:
                return c == 0;
            case ast::op::ne:
                return c != 0;
            case ast::op::lt:
                return c == -1;
            case ast::op::le:
                return c == -1 || c == 0;
            case ast::op::gt:
                return c == 1;
            case ast::op::ge:
                return c == 1 || c == 0;
            default:
                return false;
        }
    }

    /// -1, 0, 1, or 2 for values that do not compare.
    static auto order(const value& a, const value& b) -> int {
        if (a.is_number() && b.is_number()) {
            if (a._kind == kind::integer && b._kind == kind::integer) {
                return a._int < b._int ? -1 : (a._int > b._int ? 1 : 0);
            }
            const auto d = [](const value& v) {
                return v._kind == kind::integer            ? static_cast<double>(v._int)
                       : v._kind == kind::unsigned_integer ? static_cast<double>(v._uint)
                                                           : v._real;
            };
            const double x = d(a);
            const double y = d(b);
            return x < y ? -1 : (x > y ? 1 : (x == y ? 0 : 2));
        }
        if (a._kind != b._kind) {
            return 2;
        }
        switch (a._kind) {
            case kind::null:
                return 0;
            case kind::boolean:
                return a._bool == b._bool ? 0 : (a._bool ? 1 : -1);
            case kind::string:
                return a._str < b._str ? -1 : (a._str > b._str ? 1 : 0);
            case kind::array:
            case kind::object:
                return deep_equal(a, b) ? 0 : 2;
            default:
                return 2;
        }
    }

    static auto deep_equal(const value& a, const value& b) -> bool {
        if (a.is_number() && b.is_number()) {
            return order(a, b) == 0;
        }
        if (a._kind != b._kind) {
            return false;
        }
        switch (a._kind) {
            case kind::array:
                if (a._array.size() != b._array.size()) {
                    return false;
                }
                for (std::size_t i = 0; i < a._array.size(); ++i) {
                    if (!deep_equal(*a._array[i], *b._array[i])) {
                        return false;
                    }
                }
                return true;
            case kind::object:
                if (a._object.size() != b._object.size()) {
                    return false;
                }
                for (const auto& [k, v] : a._object) {
                    const auto* o = b.member(k);
                    if (o == nullptr || !deep_equal(*v, **o)) {
                        return false;
                    }
                }
                return true;
            default:
                return order(a, b) == 0;
        }
    }

    /// Rust `regex` syntax in ECMAScript's: an inline `(?i)` prefix turns
    /// into the case-insensitive flag.
    static auto rust_regex(std::string pattern) -> std::regex {
        auto flags = std::regex::ECMAScript;
        if (pattern.starts_with("(?i)")) {
            pattern.erase(0, 4);
            flags |= std::regex::icase;
        }
        return std::regex(pattern, flags);
    }
};

}  // namespace detail

/// Every value `p` selects in `root`, in the module's order, with where
/// each is. `track` false leaves the locations empty.
[[nodiscard]] inline auto select(const compiled& p, const node& root, bool track = true)
    -> std::vector<match> {
    detail::evaluator e{root, track};
    return e.run(p._elements, root, {});
}

}  // namespace kythira::redis_json::path
