// Copyright (c) 2027 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// The JSON type (redis-general-data-types task 49, Requirement 48.1): a
/// document tree with copy-on-write nodes, and its text in and out exactly
/// as Redis 8's JSON module (RedisJSON 2.8, built on serde_json) reads and
/// writes it, so a reply, an error and a stored value compare byte for byte
/// with the reference server's.
///
/// - **Reading** follows serde_json's slice reader step by step: which
///   character ends a number, where a string's escape fails, the 128-deep
///   recursion limit, and the "<message> at line L column C" position of
///   every error. Its float reading is serde_json's default (not
///   correctly rounded: the significand times a power of ten from a table,
///   both binary64), so a value reads to the same double everywhere.
///   Like RedisJSON, text after the first value is ignored.
/// - **Numbers** are an int64, a uint64 above int64's range, or a double,
///   as serde_json hands them to the module; a double is written as ryu's
///   shortest text (`1000.0`, `1e16`, `1e-6`, `-0.0`).
/// - **Objects** keep their keys' first insertion order; a key given
///   twice keeps its first place and its last value.
/// - **Copy-on-write**: children are shared immutable nodes, so a copy of
///   a document (a transaction's view, a snapshot) shares every node, and
///   a write copies only the nodes on its path.

#include <array>
#include <bit>
#include <charconv>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

namespace kythira::redis_json {

struct value;
using node = std::shared_ptr<const value>;

enum class kind : std::uint8_t {
    null = 0,
    boolean = 1,
    integer = 2,           // int64
    unsigned_integer = 3,  // uint64 above int64's range
    real = 4,
    string = 5,
    array = 6,
    object = 7,
};

struct value {
    kind _kind = kind::null;
    bool _bool = false;
    std::int64_t _int = 0;
    std::uint64_t _uint = 0;
    double _real = 0;
    std::string _str;
    std::vector<node> _array;
    /// Insertion order.
    std::vector<std::pair<std::string, node>> _object;
    /// Bytes this value and everything under it hold (`seal` sets it), for
    /// `MEMORY USAGE`, the size limits and eviction.
    std::size_t _bytes = 0;

    [[nodiscard]] auto is_number() const noexcept -> bool {
        return _kind == kind::integer || _kind == kind::unsigned_integer || _kind == kind::real;
    }
    /// The object member `k`, or null.
    [[nodiscard]] auto member(std::string_view k) const noexcept -> const node* {
        for (const auto& [name, v] : _object) {
            if (name == k) {
                return &v;
            }
        }
        return nullptr;
    }
};

/// `v` as a shared immutable node, its byte count set: every node is made
/// here, so a document's size is known without walking it.
[[nodiscard]] inline auto seal(value v) -> node {
    std::size_t n = sizeof(value) + v._str.size();
    for (const auto& e : v._array) {
        n += e->_bytes;
    }
    for (const auto& [k, e] : v._object) {
        n += k.size() + e->_bytes;
    }
    v._bytes = n;
    return std::make_shared<const value>(std::move(v));
}

[[nodiscard]] inline auto make_null() -> node {
    return seal(value{});
}
[[nodiscard]] inline auto make_bool(bool b) -> node {
    value v;
    v._kind = kind::boolean;
    v._bool = b;
    return seal(std::move(v));
}
[[nodiscard]] inline auto make_int(std::int64_t i) -> node {
    value v;
    v._kind = kind::integer;
    v._int = i;
    return seal(std::move(v));
}
[[nodiscard]] inline auto make_uint(std::uint64_t u) -> node {
    if (u <= static_cast<std::uint64_t>(INT64_MAX)) {
        return make_int(static_cast<std::int64_t>(u));
    }
    value v;
    v._kind = kind::unsigned_integer;
    v._uint = u;
    return seal(std::move(v));
}
[[nodiscard]] inline auto make_real(double d) -> node {
    value v;
    v._kind = kind::real;
    v._real = d;
    return seal(std::move(v));
}
[[nodiscard]] inline auto make_string(std::string s) -> node {
    value v;
    v._kind = kind::string;
    v._str = std::move(s);
    return seal(std::move(v));
}

/// The name `JSON.TYPE` answers for `v`.
[[nodiscard]] inline auto type_name(const value& v) noexcept -> std::string_view {
    switch (v._kind) {
        case kind::null:
            return "null";
        case kind::boolean:
            return "boolean";
        case kind::integer:
        case kind::unsigned_integer:
            return "integer";
        case kind::real:
            return "number";
        case kind::string:
            return "string";
        case kind::array:
            return "array";
        case kind::object:
            return "object";
    }
    return "null";
}

// ---- reading ------------------------------------------------------------------

/// A parse failure, worded as serde_json's `Display` (`message at line L
/// column C`).
struct parse_error {
    std::string _message;
    std::size_t _line = 0;
    std::size_t _column = 0;

    [[nodiscard]] auto text() const -> std::string {
        if (_line == 0) {
            return _message;
        }
        return _message + " at line " + std::to_string(_line) + " column " +
               std::to_string(_column);
    }
};

/// What reading a document gives: the value, or the error.
struct parse_result {
    node _value;
    std::optional<parse_error> _error;
};

namespace detail {

/// serde_json's power-of-ten table, 1e0 to 1e308, each the double nearest.
[[nodiscard]] inline auto pow10(std::size_t i) noexcept -> double {
    static const auto table = [] {
        std::array<double, 309> t{};
        for (std::size_t k = 0; k < t.size(); ++k) {
            const auto text = "1e" + std::to_string(k);
            double d = 0;
            std::from_chars(text.data(), text.data() + text.size(), d);
            t.at(k) = d;
        }
        return t;
    }();
    return table.at(i);
}

class reader {
public:
    explicit reader(std::string_view text) : _s(text) {}

    /// `strict`: serde_json's `from_str`, which refuses anything but
    /// whitespace after the value.
    auto parse(bool strict = false) -> parse_result {
        parse_result out;
        try {
            out._value = parse_value();
            if (strict && whitespace()) {
                peek_error("trailing characters");
            }
        } catch (const failure& f) {
            out._error = f._error;
        }
        return out;
    }

private:
    struct failure {
        parse_error _error;
    };

    std::string_view _s;
    std::size_t _i = 0;
    int _remaining_depth = 128;

    [[nodiscard]] auto at(std::size_t index) const -> parse_error {
        parse_error e;
        e._line = 1;
        e._column = 0;
        for (std::size_t k = 0; k < index && k < _s.size(); ++k) {
            if (_s[k] == '\n') {
                ++e._line;
                e._column = 0;
            } else {
                ++e._column;
            }
        }
        return e;
    }
    [[noreturn]] auto error(std::string_view message) const -> void {
        auto e = at(_i);
        e._message = std::string(message);
        throw failure{std::move(e)};
    }
    [[noreturn]] auto peek_error(std::string_view message) const -> void {
        auto e = at(std::min(_s.size(), _i + 1));
        e._message = std::string(message);
        throw failure{std::move(e)};
    }
    [[nodiscard]] auto peek() const -> std::optional<char> {
        if (_i < _s.size()) {
            return _s[_i];
        }
        return std::nullopt;
    }
    [[nodiscard]] auto peek_or_null() const -> char { return _i < _s.size() ? _s[_i] : '\0'; }
    auto next() -> std::optional<char> {
        if (_i < _s.size()) {
            return _s[_i++];
        }
        return std::nullopt;
    }
    auto eat() -> void { ++_i; }
    auto whitespace() -> std::optional<char> {
        while (_i < _s.size()) {
            const char c = _s[_i];
            if (c != ' ' && c != '\n' && c != '\t' && c != '\r') {
                return c;
            }
            ++_i;
        }
        return std::nullopt;
    }

    auto parse_value() -> node {
        const auto c = whitespace();
        if (!c) {
            error("EOF while parsing a value");
        }
        switch (*c) {
            case 'n':
                eat();
                ident("ull");
                return make_null();
            case 't':
                eat();
                ident("rue");
                return make_bool(true);
            case 'f':
                eat();
                ident("alse");
                return make_bool(false);
            case '-':
                eat();
                return integer(false);
            case '"': {
                eat();
                return make_string(string());
            }
            case '[':
                return array();
            case '{':
                return object();
            default:
                if (*c >= '0' && *c <= '9') {
                    return integer(true);
                }
                peek_error("expected value");
        }
    }

    auto ident(std::string_view rest) -> void {
        for (const char want : rest) {
            const auto c = next();
            if (!c) {
                error("EOF while parsing a value");
            }
            if (*c != want) {
                error("expected ident");
            }
        }
    }

    auto depth() -> void {
        if (--_remaining_depth == 0) {
            peek_error("recursion limit exceeded");
        }
    }

    auto array() -> node {
        depth();
        eat();
        value v;
        v._kind = kind::array;
        bool first = true;
        for (;;) {
            auto c = whitespace();
            if (c == ']') {
                eat();
                break;
            }
            if (c == ',' && !first) {
                eat();
                c = whitespace();
            } else if (c) {
                if (!first) {
                    peek_error("expected `,` or `]`");
                }
                first = false;
            } else {
                peek_error("EOF while parsing a list");
            }
            if (!c) {
                peek_error("EOF while parsing a value");
            }
            if (*c == ']') {
                peek_error("trailing comma");
            }
            v._array.push_back(parse_value());
        }
        ++_remaining_depth;
        return seal(std::move(v));
    }

    auto object() -> node {
        depth();
        eat();
        value v;
        v._kind = kind::object;
        bool first = true;
        for (;;) {
            auto c = whitespace();
            if (c == '}') {
                eat();
                break;
            }
            if (c == ',' && !first) {
                eat();
                c = whitespace();
            } else if (c) {
                if (!first) {
                    peek_error("expected `,` or `}`");
                }
                first = false;
            } else {
                peek_error("EOF while parsing an object");
            }
            if (!c) {
                peek_error("EOF while parsing a value");
            }
            if (*c == '}') {
                peek_error("trailing comma");
            }
            if (*c != '"') {
                peek_error("key must be a string");
            }
            eat();
            auto name = string();
            const auto colon = whitespace();
            if (colon == ':') {
                eat();
            } else if (colon) {
                peek_error("expected `:`");
            } else {
                peek_error("EOF while parsing an object");
            }
            auto member = parse_value();
            bool replaced = false;
            for (auto& [k, m] : v._object) {
                if (k == name) {
                    m = member;
                    replaced = true;
                    break;
                }
            }
            if (!replaced) {
                v._object.emplace_back(std::move(name), std::move(member));
            }
        }
        ++_remaining_depth;
        return seal(std::move(v));
    }

    // ---- strings

    auto string() -> std::string {
        std::string out;
        for (;;) {
            const auto start = _i;
            while (_i < _s.size()) {
                const auto b = static_cast<unsigned char>(_s[_i]);
                if (b < 0x20 || b == '"' || b == '\\') {
                    break;
                }
                ++_i;
            }
            out.append(_s.substr(start, _i - start));
            if (_i == _s.size()) {
                error("EOF while parsing a string");
            }
            const char c = _s[_i];
            if (c == '"') {
                ++_i;
                return out;
            }
            if (c == '\\') {
                ++_i;
                escape(out);
                continue;
            }
            ++_i;
            error("control character (\\u0000-\\u001F) found while parsing a string");
        }
    }

    auto escape(std::string& out) -> void {
        const auto c = next();
        if (!c) {
            error("EOF while parsing a string");
        }
        switch (*c) {
            case '"':
                out += '"';
                return;
            case '\\':
                out += '\\';
                return;
            case '/':
                out += '/';
                return;
            case 'b':
                out += '\b';
                return;
            case 'f':
                out += '\f';
                return;
            case 'n':
                out += '\n';
                return;
            case 'r':
                out += '\r';
                return;
            case 't':
                out += '\t';
                return;
            case 'u':
                unicode_escape(out);
                return;
            default:
                error("invalid escape");
        }
    }

    auto hex_escape() -> std::uint32_t {
        if (_s.size() - _i < 4) {
            _i = _s.size();
            error("EOF while parsing a string");
        }
        std::uint32_t n = 0;
        bool ok = true;
        for (int k = 0; k < 4; ++k) {
            const char h = _s[_i + static_cast<std::size_t>(k)];
            n <<= 4U;
            if (h >= '0' && h <= '9') {
                n |= static_cast<std::uint32_t>(h - '0');
            } else if (h >= 'a' && h <= 'f') {
                n |= static_cast<std::uint32_t>(h - 'a' + 10);
            } else if (h >= 'A' && h <= 'F') {
                n |= static_cast<std::uint32_t>(h - 'A' + 10);
            } else {
                ok = false;
            }
        }
        _i += 4;
        if (!ok) {
            error("invalid escape");
        }
        return n;
    }

    static auto utf8(std::uint32_t cp, std::string& out) -> void {
        if (cp < 0x80) {
            out += static_cast<char>(cp);
        } else if (cp < 0x800) {
            out += static_cast<char>(0xC0U | (cp >> 6U));
            out += static_cast<char>(0x80U | (cp & 0x3FU));
        } else if (cp < 0x10000) {
            out += static_cast<char>(0xE0U | (cp >> 12U));
            out += static_cast<char>(0x80U | ((cp >> 6U) & 0x3FU));
            out += static_cast<char>(0x80U | (cp & 0x3FU));
        } else {
            out += static_cast<char>(0xF0U | (cp >> 18U));
            out += static_cast<char>(0x80U | ((cp >> 12U) & 0x3FU));
            out += static_cast<char>(0x80U | ((cp >> 6U) & 0x3FU));
            out += static_cast<char>(0x80U | (cp & 0x3FU));
        }
    }

    auto unicode_escape(std::string& out) -> void {
        const auto n = hex_escape();
        if (n >= 0xDC00 && n <= 0xDFFF) {
            error("lone leading surrogate in hex escape");
        }
        if (n < 0xD800 || n > 0xDBFF) {
            utf8(n, out);
            return;
        }
        if (_i >= _s.size()) {
            error("EOF while parsing a string");
        }
        if (_s[_i] != '\\') {
            ++_i;
            error("unexpected end of hex escape");
        }
        ++_i;
        if (_i >= _s.size()) {
            error("EOF while parsing a string");
        }
        if (_s[_i] != 'u') {
            ++_i;
            error("unexpected end of hex escape");
        }
        ++_i;
        const auto n2 = hex_escape();
        if (n2 < 0xDC00 || n2 > 0xDFFF) {
            error("lone leading surrogate in hex escape");
        }
        utf8((((n - 0xD800) << 10U) | (n2 - 0xDC00)) + 0x10000, out);
    }

    // ---- numbers

    auto integer(bool positive) -> node {
        const auto c = next();
        if (!c) {
            error("EOF while parsing a value");
        }
        if (*c == '0') {
            const char p = peek_or_null();
            if (p >= '0' && p <= '9') {
                peek_error("invalid number");
            }
            return number(positive, 0);
        }
        if (*c < '1' || *c > '9') {
            error("invalid number");
        }
        auto significand = static_cast<std::uint64_t>(*c - '0');
        for (;;) {
            const char p = peek_or_null();
            if (p < '0' || p > '9') {
                return number(positive, significand);
            }
            const auto digit = static_cast<std::uint64_t>(p - '0');
            if (significand > (UINT64_MAX - digit) / 10) {
                return make_real(long_integer(positive, significand));
            }
            eat();
            significand = significand * 10 + digit;
        }
    }

    auto number(bool positive, std::uint64_t significand) -> node {
        const char p = peek_or_null();
        if (p == '.') {
            return make_real(decimal(positive, significand, 0));
        }
        if (p == 'e' || p == 'E') {
            return make_real(exponent(positive, significand, 0));
        }
        if (positive) {
            return make_uint(significand);
        }
        const auto neg = static_cast<std::int64_t>(0ULL - significand);
        if (neg >= 0) {
            return make_real(-static_cast<double>(significand));
        }
        return make_int(neg);
    }

    auto long_integer(bool positive, std::uint64_t significand) -> double {
        std::int32_t exp = 0;
        for (;;) {
            const char p = peek_or_null();
            if (p >= '0' && p <= '9') {
                eat();
                ++exp;
            } else if (p == '.') {
                return decimal(positive, significand, exp);
            } else if (p == 'e' || p == 'E') {
                return exponent(positive, significand, exp);
            } else {
                return from_parts(positive, significand, exp);
            }
        }
    }

    auto decimal(bool positive, std::uint64_t significand, std::int32_t before) -> double {
        eat();
        std::int32_t after = 0;
        for (;;) {
            const char p = peek_or_null();
            if (p < '0' || p > '9') {
                break;
            }
            const auto digit = static_cast<std::uint64_t>(p - '0');
            if (significand > (UINT64_MAX - digit) / 10) {
                // Every further digit is dropped.
                while (peek_or_null() >= '0' && peek_or_null() <= '9') {
                    eat();
                }
                const char e = peek_or_null();
                if (e == 'e' || e == 'E') {
                    return exponent(positive, significand, before + after);
                }
                return from_parts(positive, significand, before + after);
            }
            eat();
            significand = significand * 10 + digit;
            --after;
        }
        if (after == 0) {
            if (peek()) {
                peek_error("invalid number");
            }
            peek_error("EOF while parsing a value");
        }
        const char e = peek_or_null();
        if (e == 'e' || e == 'E') {
            return exponent(positive, significand, before + after);
        }
        return from_parts(positive, significand, before + after);
    }

    auto exponent(bool positive, std::uint64_t significand, std::int32_t starting) -> double {
        eat();
        bool positive_exp = true;
        if (peek_or_null() == '+') {
            eat();
        } else if (peek_or_null() == '-') {
            eat();
            positive_exp = false;
        }
        const auto c = next();
        if (!c) {
            error("EOF while parsing a value");
        }
        if (*c < '0' || *c > '9') {
            error("invalid number");
        }
        std::int32_t exp = *c - '0';
        for (;;) {
            const char p = peek_or_null();
            if (p < '0' || p > '9') {
                break;
            }
            eat();
            const std::int32_t digit = p - '0';
            if (exp > (INT32_MAX - digit) / 10) {
                if (significand != 0 && positive_exp) {
                    error("number out of range");
                }
                while (peek_or_null() >= '0' && peek_or_null() <= '9') {
                    eat();
                }
                return positive ? 0.0 : -0.0;
            }
            exp = exp * 10 + digit;
        }
        const auto sat = [](std::int64_t v) {
            return static_cast<std::int32_t>(std::clamp<std::int64_t>(v, INT32_MIN, INT32_MAX));
        };
        const auto final_exp = positive_exp ? sat(static_cast<std::int64_t>(starting) + exp)
                                            : sat(static_cast<std::int64_t>(starting) - exp);
        return from_parts(positive, significand, final_exp);
    }

    auto from_parts(bool positive, std::uint64_t significand, std::int32_t exp) -> double {
        auto f = static_cast<double>(significand);
        for (;;) {
            const auto abs = exp < 0 ? -static_cast<std::int64_t>(exp) : exp;
            if (abs <= 308) {
                if (exp >= 0) {
                    f *= pow10(static_cast<std::size_t>(abs));
                    if (std::isinf(f)) {
                        error("number out of range");
                    }
                } else {
                    f /= pow10(static_cast<std::size_t>(abs));
                }
                break;
            }
            if (f == 0.0) {
                break;
            }
            if (exp >= 0) {
                error("number out of range");
            }
            f /= 1e308;
            exp += 308;
        }
        return positive ? f : -f;
    }
};

[[nodiscard]] inline auto valid_utf8(std::string_view s) noexcept -> bool {
    std::size_t i = 0;
    while (i < s.size()) {
        const auto b = static_cast<unsigned char>(s[i]);
        std::size_t n = 0;
        std::uint32_t cp = 0;
        if (b < 0x80) {
            ++i;
            continue;
        }
        if ((b & 0xE0U) == 0xC0U) {
            n = 1;
            cp = b & 0x1FU;
        } else if ((b & 0xF0U) == 0xE0U) {
            n = 2;
            cp = b & 0x0FU;
        } else if ((b & 0xF8U) == 0xF0U) {
            n = 3;
            cp = b & 0x07U;
        } else {
            return false;
        }
        for (std::size_t k = 1; k <= n; ++k) {
            if (i + k >= s.size()) {
                return false;
            }
            const auto c = static_cast<unsigned char>(s[i + k]);
            if ((c & 0xC0U) != 0x80U) {
                return false;
            }
            cp = (cp << 6U) | (c & 0x3FU);
        }
        const bool overlong =
            (n == 1 && cp < 0x80) || (n == 2 && cp < 0x800) || (n == 3 && cp < 0x10000);
        if (overlong || cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF)) {
            return false;
        }
        i += n + 1;
    }
    return true;
}

}  // namespace detail

/// Reads `text` as RedisJSON does: it must be UTF-8, then one JSON value
/// (anything after it is ignored, unless `strict`: the arguments some
/// commands read with serde_json's own `from_str`).
[[nodiscard]] inline auto parse(std::string_view text, bool strict = false) -> parse_result {
    if (!detail::valid_utf8(text)) {
        parse_result out;
        out._error = parse_error{._message = "Couldn't parse as UTF-8 string"};
        return out;
    }
    return detail::reader(text).parse(strict);
}

// ---- writing ------------------------------------------------------------------

/// `d` as ryu writes a finite double (serde_json's number text): the
/// shortest digits that read back to `d`, as an integer with `.0` up to
/// 16 digits before the point, a plain decimal down to 1e-5, and
/// `<digits>e<exp>` otherwise.
[[nodiscard]] inline auto number_text(double d) -> std::string {
    if (!std::isfinite(d)) {
        return "null";
    }
    if (d == 0) {
        return std::signbit(d) ? "-0.0" : "0.0";
    }
    std::array<char, 64> buf{};
    const auto r =
        std::to_chars(buf.data(), buf.data() + buf.size(), d, std::chars_format::scientific);
    const std::string_view sci(buf.data(), static_cast<std::size_t>(r.ptr - buf.data()));
    // d[.ddd]e[+-]xx
    std::string out;
    std::size_t pos = 0;
    if (sci[0] == '-') {
        out += '-';
        pos = 1;
    }
    const auto e = sci.find('e');
    std::string digits;
    for (std::size_t k = pos; k < e; ++k) {
        if (sci[k] != '.') {
            digits += sci[k];
        }
    }
    int exp10 = 0;
    std::from_chars(sci.data() + e + 1 + (sci[e + 1] == '+' ? 1 : 0), sci.data() + sci.size(),
                    exp10);
    const auto length = static_cast<int>(digits.size());
    // ryu: the value is 0.<digits> * 10^kk.
    const int kk = exp10 + 1;
    const int k = kk - length;
    if (0 <= k && kk <= 16) {
        out += digits;
        out.append(static_cast<std::size_t>(k), '0');
        out += ".0";
    } else if (0 < kk && kk <= 16) {
        out += digits.substr(0, static_cast<std::size_t>(kk));
        out += '.';
        out += digits.substr(static_cast<std::size_t>(kk));
    } else if (-5 < kk && kk <= 0) {
        out += "0.";
        out.append(static_cast<std::size_t>(-kk), '0');
        out += digits;
    } else if (length == 1) {
        out += digits;
        out += 'e';
        out += std::to_string(kk - 1);
    } else {
        out += digits[0];
        out += '.';
        out += digits.substr(1);
        out += 'e';
        out += std::to_string(kk - 1);
    }
    return out;
}

/// `JSON.GET`'s formatting options: the text before each nested level, at
/// each line break, and after each object key's colon.
struct format {
    std::string _indent;
    std::string _newline;
    std::string _space;
};

namespace detail {

inline auto write_string(std::string_view s, std::string& out) -> void {
    static constexpr std::string_view hex = "0123456789abcdef";
    out += '"';
    for (const char ch : s) {
        const auto b = static_cast<unsigned char>(ch);
        switch (ch) {
            case '"':
                out += "\\\"";
                break;
            case '\\':
                out += "\\\\";
                break;
            case '\b':
                out += "\\b";
                break;
            case '\f':
                out += "\\f";
                break;
            case '\n':
                out += "\\n";
                break;
            case '\r':
                out += "\\r";
                break;
            case '\t':
                out += "\\t";
                break;
            default:
                if (b < 0x20) {
                    out += "\\u00";
                    out += hex[b >> 4U];
                    out += hex[b & 0xFU];
                } else {
                    out += ch;
                }
        }
    }
    out += '"';
}

inline auto write(const value& v, const format& f, std::size_t depth, std::string& out) -> void {
    const auto line = [&](std::size_t d) {
        out += f._newline;
        for (std::size_t k = 0; k < d; ++k) {
            out += f._indent;
        }
    };
    switch (v._kind) {
        case kind::null:
            out += "null";
            return;
        case kind::boolean:
            out += v._bool ? "true" : "false";
            return;
        case kind::integer:
            out += std::to_string(v._int);
            return;
        case kind::unsigned_integer:
            out += std::to_string(v._uint);
            return;
        case kind::real:
            out += number_text(v._real);
            return;
        case kind::string:
            write_string(v._str, out);
            return;
        case kind::array: {
            out += '[';
            if (v._array.empty()) {
                out += ']';
                return;
            }
            bool first = true;
            for (const auto& e : v._array) {
                if (!first) {
                    out += ',';
                }
                first = false;
                line(depth + 1);
                write(*e, f, depth + 1, out);
            }
            line(depth);
            out += ']';
            return;
        }
        case kind::object: {
            out += '{';
            if (v._object.empty()) {
                out += '}';
                return;
            }
            bool first = true;
            for (const auto& [k, e] : v._object) {
                if (!first) {
                    out += ',';
                }
                first = false;
                line(depth + 1);
                write_string(k, out);
                out += ':';
                out += f._space;
                write(*e, f, depth + 1, out);
            }
            line(depth);
            out += '}';
            return;
        }
    }
}

}  // namespace detail

/// `v`'s text, compact unless `f` says otherwise.
[[nodiscard]] inline auto to_text(const value& v, const format& f = {}) -> std::string {
    std::string out;
    detail::write(v, f, 0, out);
    return out;
}

/// `items` as one JSON array's text (a JSONPath reply).
[[nodiscard]] inline auto array_text(std::span<const node> items, const format& f = {})
    -> std::string {
    value a;
    a._kind = kind::array;
    a._array.assign(items.begin(), items.end());
    return to_text(a, f);
}

/// Bytes a value holds, for `JSON.DEBUG MEMORY`, `MEMORY USAGE` and
/// eviction: each node's own size plus its strings and children.
[[nodiscard]] inline auto bytes_of(const value& v) noexcept -> std::size_t {
    return v._bytes;
}

/// The bytes of `older` that `newer` does not share (null: all of them):
/// what dropping the older version of a document frees. A write copies the
/// nodes on its path and shares the rest, so this walks only what differs:
/// children are paired by position in arrays and by key in objects.
[[nodiscard]] inline auto unshared_bytes(const value& older, const value* newer) -> std::size_t {
    if (newer == &older) {
        return 0;
    }
    if (newer == nullptr || newer->_kind != older._kind) {
        return older._bytes;
    }
    std::size_t n = sizeof(value) + older._str.size();
    for (std::size_t i = 0; i < older._array.size(); ++i) {
        n += unshared_bytes(*older._array[i],
                            i < newer->_array.size() ? newer->_array[i].get() : nullptr);
    }
    for (const auto& [k, e] : older._object) {
        const auto* other = newer->member(k);
        n += k.size() + unshared_bytes(*e, other != nullptr ? other->get() : nullptr);
    }
    return n;
}

// ---- binary form ----------------------------------------------------------------

/// A document's exact binary form, for snapshots, engine rows and
/// `KYTHIRA.INSTALL`: text would not do, since reading a double back from
/// its shortest text is serde_json's reading, which is not correctly
/// rounded, so a replica that installed a snapshot could hold another
/// double than one that applied the log. Each value is a tag byte (0
/// null, 1 false, 2 true, 3 int64, 4 uint64, 5 double, 6 string, 7 array,
/// 8 object), then for numbers 8 bytes big-endian (a double's bits), for a
/// string `u32 BE length` and its bytes, for an array `u32 BE n` and its
/// values, for an object `u32 BE n` and each key (as a string) and value,
/// in the document's order.
inline auto encode(const value& v, std::string& out) -> void {
    const auto u32 = [&](std::size_t n) {
        for (int shift = 24; shift >= 0; shift -= 8) {
            out += static_cast<char>((n >> shift) & 0xFFU);
        }
    };
    const auto u64 = [&](std::uint64_t n) {
        for (int shift = 56; shift >= 0; shift -= 8) {
            out += static_cast<char>((n >> shift) & 0xFFU);
        }
    };
    switch (v._kind) {
        case kind::null:
            out += '\0';
            return;
        case kind::boolean:
            out += static_cast<char>(v._bool ? 2 : 1);
            return;
        case kind::integer:
            out += '\3';
            u64(static_cast<std::uint64_t>(v._int));
            return;
        case kind::unsigned_integer:
            out += '\4';
            u64(v._uint);
            return;
        case kind::real:
            out += '\5';
            u64(std::bit_cast<std::uint64_t>(v._real));
            return;
        case kind::string:
            out += '\6';
            u32(v._str.size());
            out += v._str;
            return;
        case kind::array:
            out += '\7';
            u32(v._array.size());
            for (const auto& e : v._array) {
                encode(*e, out);
            }
            return;
        case kind::object:
            out += '\x08';
            u32(v._object.size());
            for (const auto& [k, e] : v._object) {
                u32(k.size());
                out += k;
                encode(*e, out);
            }
            return;
    }
}

/// `v`'s binary form.
[[nodiscard]] inline auto encode(const value& v) -> std::string {
    std::string out;
    encode(v, out);
    return out;
}

namespace detail {

/// Reads one value of `encode`'s form at `at`; null when malformed.
[[nodiscard]] inline auto decode(std::string_view in, std::size_t& at, std::size_t depth) -> node {
    constexpr std::size_t k_depth = 4096;
    if (at >= in.size() || depth > k_depth) {
        return nullptr;
    }
    const auto take = [&](std::size_t n) -> std::optional<std::uint64_t> {
        if (in.size() - at < n) {
            return std::nullopt;
        }
        std::uint64_t out = 0;
        for (std::size_t i = 0; i < n; ++i) {
            out = (out << 8U) | static_cast<unsigned char>(in[at++]);
        }
        return out;
    };
    const auto bytes = [&]() -> std::optional<std::string> {
        const auto n = take(4);
        if (!n || in.size() - at < *n) {
            return std::nullopt;
        }
        std::string out(in.substr(at, *n));
        at += *n;
        return out;
    };
    const auto tag = static_cast<unsigned char>(in[at++]);
    switch (tag) {
        case 0:
            return make_null();
        case 1:
        case 2:
            return make_bool(tag == 2);
        case 3: {
            const auto n = take(8);
            return n ? make_int(static_cast<std::int64_t>(*n)) : nullptr;
        }
        case 4: {
            const auto n = take(8);
            if (!n || *n <= static_cast<std::uint64_t>(INT64_MAX)) {
                return nullptr;
            }
            return make_uint(*n);
        }
        case 5: {
            const auto n = take(8);
            return n ? make_real(std::bit_cast<double>(*n)) : nullptr;
        }
        case 6: {
            auto s = bytes();
            return s ? make_string(std::move(*s)) : nullptr;
        }
        case 7:
        case 8: {
            const auto n = take(4);
            if (!n || *n > in.size() - at) {
                return nullptr;
            }
            value v;
            v._kind = tag == 7 ? kind::array : kind::object;
            for (std::uint64_t i = 0; i < *n; ++i) {
                std::string k;
                if (tag == 8) {
                    auto key = bytes();
                    if (!key) {
                        return nullptr;
                    }
                    k = std::move(*key);
                }
                auto e = decode(in, at, depth + 1);
                if (!e) {
                    return nullptr;
                }
                if (tag == 7) {
                    v._array.push_back(std::move(e));
                } else {
                    v._object.emplace_back(std::move(k), std::move(e));
                }
            }
            return seal(std::move(v));
        }
        default:
            return nullptr;
    }
}

}  // namespace detail

/// The document `encode` wrote, all of `in`; null when malformed.
[[nodiscard]] inline auto decode(std::string_view in) -> node {
    std::size_t at = 0;
    auto out = detail::decode(in, at, 0);
    return at == in.size() ? out : nullptr;
}

}  // namespace kythira::redis_json
