// Copyright (c) 2027 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// `CLIENT INFO`, `LIST` and `KILL`'s pure parts (.kiro/specs/
// redis-general-data-types/ task 45, Requirement 45.2): the line Redis 7.4's
// catClientInfoString prints for a connection, the client types, the
// `CLIENT KILL` filter with Redis's parsing and errors, and the name rule
// of `CLIENT SETNAME`. The gateway fills a record per connection and runs
// the filter over every gateway's connections.

#include <kythira/redis/resp_protocol.hpp>

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

namespace kythira::redis_client_info {

/// Redis's client types, as `TYPE` names them.
enum class client_type : std::uint8_t {
    normal,
    replica,
    pubsub,
    master,
};

/// getClientTypeByName: `slave` is `replica`'s old name.
[[nodiscard]] inline auto parse_type(std::string_view name) -> std::optional<client_type> {
    const auto u = resp_to_upper(std::string(name));
    if (u == "NORMAL") {
        return client_type::normal;
    }
    if (u == "REPLICA" || u == "SLAVE") {
        return client_type::replica;
    }
    if (u == "PUBSUB") {
        return client_type::pubsub;
    }
    if (u == "MASTER") {
        return client_type::master;
    }
    return std::nullopt;
}

/// What one connection shows: the fields of Redis 7.4's client line. The
/// buffer and memory fields Redis reports describe its own buffers and
/// print 0 here.
struct record {
    std::uint64_t _id = 0;
    std::string _addr;
    std::string _laddr;
    std::int64_t _fd = -1;
    std::string _name;
    std::int64_t _age_s = 0;
    std::int64_t _idle_s = 0;
    bool _replica = false;
    /// `MONITOR`: Redis flags a monitor `O` in place of a replica's `S`.
    bool _monitor = false;
    bool _pubsub = false;
    bool _multi = false;
    bool _blocked = false;
    bool _tracking = false;
    /// `CLIENT TRACKING ... REDIRECT` whose target went away.
    bool _broken_redirect = false;
    bool _bcast = false;
    bool _readonly = false;
    bool _no_evict = false;
    bool _no_touch = false;
    /// The database the connection selected (task 44).
    std::uint32_t _db = 0;
    std::size_t _sub = 0;
    std::size_t _psub = 0;
    std::size_t _ssub = 0;
    /// Commands queued in `MULTI` (`multi=-1` outside one).
    std::size_t _multi_count = 0;
    std::size_t _watch = 0;
    /// The last command's full name (`client|info`), or `NULL`.
    std::string _cmd = "NULL";
    std::string _user;
    std::int64_t _redir = -1;
    int _resp = 2;
    std::string _lib_name;
    std::string _lib_ver;

    [[nodiscard]] auto type() const -> client_type {
        if (_replica) {
            return client_type::replica;
        }
        return _pubsub ? client_type::pubsub : client_type::normal;
    }
};

/// catClientInfoString's flags, in its order.
[[nodiscard]] inline auto flags(const record& r) -> std::string {
    std::string out;
    if (r._monitor) {
        out += 'O';
    } else if (r._replica) {
        out += 'S';
    }
    if (r._pubsub) {
        out += 'P';
    }
    if (r._multi) {
        out += 'x';
    }
    if (r._blocked) {
        out += 'b';
    }
    if (r._tracking) {
        out += 't';
    }
    if (r._broken_redirect) {
        out += 'R';
    }
    if (r._bcast) {
        out += 'B';
    }
    if (r._readonly) {
        out += 'r';
    }
    if (r._no_evict) {
        out += 'e';
    }
    if (r._no_touch) {
        out += 'T';
    }
    return out.empty() ? "N" : out;
}

/// One client line, without its newline.
[[nodiscard]] inline auto line(const record& r) -> std::string {
    std::string o;
    o.reserve(320);
    const auto field = [&o](std::string_view name, const std::string& value) {
        if (!o.empty()) {
            o += ' ';
        }
        o.append(name);
        o += '=';
        o += value;
    };
    const auto num = [](auto v) { return std::to_string(v); };
    field("id", num(r._id));
    field("addr", r._addr);
    field("laddr", r._laddr);
    field("fd", num(r._fd));
    field("name", r._name);
    field("age", num(r._age_s));
    field("idle", num(r._idle_s));
    field("flags", flags(r));
    field("db", num(r._db));
    field("sub", num(r._sub));
    field("psub", num(r._psub));
    field("ssub", num(r._ssub));
    field("multi", r._multi ? num(r._multi_count) : std::string("-1"));
    field("watch", num(r._watch));
    for (const auto* zero : {"qbuf", "qbuf-free", "argv-mem", "multi-mem", "rbs", "rbp", "obl",
                             "oll", "omem", "tot-mem"}) {
        field(zero, "0");
    }
    field("events", "r");
    field("cmd", r._cmd);
    field("user", r._user);
    field("redir", num(r._redir));
    field("resp", num(r._resp));
    field("lib-name", r._lib_name);
    field("lib-ver", r._lib_ver);
    return o;
}

/// A `CLIENT KILL` filter (the new form; the old `CLIENT KILL addr` is
/// `_addr` with `_skipme` off and `_old_form` on).
struct kill_filter {
    std::optional<std::string> _addr;
    std::optional<std::string> _laddr;
    std::optional<client_type> _type;
    std::uint64_t _id = 0;
    std::optional<std::string> _user;
    std::int64_t _max_age = 0;
    bool _skipme = true;
    bool _old_form = false;

    /// Whether `r` is to go. `self` is the asking connection.
    [[nodiscard]] auto matches(const record& r, bool self) const -> bool {
        if (_addr && r._addr != *_addr) {
            return false;
        }
        if (_laddr && r._laddr != *_laddr) {
            return false;
        }
        if (_type && r.type() != *_type) {
            return false;
        }
        if (_id != 0 && r._id != _id) {
            return false;
        }
        if (_user && r._user != *_user) {
            return false;
        }
        if (self && _skipme) {
            return false;
        }
        return _max_age == 0 || r._age_s >= _max_age;
    }

    /// The options as `CLIENT KILL` takes them, for another gateway to run
    /// (never SKIPME: the asking connection is not there).
    [[nodiscard]] auto args() const -> std::vector<std::string> {
        std::vector<std::string> out;
        if (_addr) {
            out.insert(out.end(), {"ADDR", *_addr});
        }
        if (_laddr) {
            out.insert(out.end(), {"LADDR", *_laddr});
        }
        if (_type) {
            constexpr std::string_view names[] = {"normal", "replica", "pubsub", "master"};
            out.insert(out.end(), {"TYPE", std::string(names[static_cast<std::size_t>(*_type)])});
        }
        if (_id != 0) {
            out.insert(out.end(), {"ID", std::to_string(_id)});
        }
        if (_user) {
            out.insert(out.end(), {"USER", *_user});
        }
        if (_max_age != 0) {
            out.insert(out.end(), {"MAXAGE", std::to_string(_max_age)});
        }
        out.insert(out.end(), {"SKIPME", "no"});
        return out;
    }
};

namespace detail {

/// getLongLongFromObject: Redis's string2ll.
inline auto to_ll(std::string_view s) -> std::optional<std::int64_t> {
    if (s.empty() || s.size() > 20) {
        return std::nullopt;
    }
    std::size_t i = 0;
    const bool negative = s[0] == '-';
    if (negative) {
        i = 1;
    }
    if (s == "0") {
        return 0;
    }
    if (i >= s.size() || s[i] < '1' || s[i] > '9') {
        return std::nullopt;
    }
    unsigned long long v = 0;
    for (; i < s.size(); ++i) {
        if (s[i] < '0' || s[i] > '9') {
            return std::nullopt;
        }
        const auto d = static_cast<unsigned long long>(s[i] - '0');
        if (v > (~0ULL - d) / 10) {
            return std::nullopt;
        }
        v = v * 10 + d;
    }
    constexpr auto limit = 9223372036854775807ULL;
    if ((!negative && v > limit) || (negative && v > limit + 1)) {
        return std::nullopt;
    }
    if (negative) {
        return v == limit + 1 ? INT64_MIN : -static_cast<std::int64_t>(v);
    }
    return static_cast<std::int64_t>(v);
}

}  // namespace detail

/// Parses `CLIENT KILL`'s arguments after the subcommand, as Redis 7.4
/// does: nullopt-free, either the filter or Redis's error text (without
/// `ERR `). `user_exists` answers `USER`'s check.
template<typename UserExists>
[[nodiscard]] auto parse_kill(const std::vector<std::string>& a, UserExists&& user_exists)
    -> std::variant<kill_filter, std::string> {
    kill_filter f;
    if (a.size() == 1) {
        f._addr = a[0];
        f._skipme = false;  // the old form may kill the caller
        f._old_form = true;
        return f;
    }
    if (a.empty()) {
        return std::string("syntax error");
    }
    for (std::size_t i = 0; i < a.size(); i += 2) {
        const bool more = i + 1 < a.size();
        const auto opt = resp_to_upper(a[i]);
        if (!more) {
            return std::string("syntax error");
        }
        const auto& v = a[i + 1];
        if (opt == "ID") {
            const auto n = detail::to_ll(v);
            if (!n || *n < 1) {
                return std::string("client-id should be greater than 0");
            }
            f._id = static_cast<std::uint64_t>(*n);
        } else if (opt == "MAXAGE") {
            const auto n = detail::to_ll(v);
            if (!n) {
                return std::string("maxage is not an integer or out of range");
            }
            if (*n <= 0) {
                return std::string("maxage should be greater than 0");
            }
            f._max_age = *n;
        } else if (opt == "TYPE") {
            f._type = parse_type(v);
            if (!f._type) {
                return "Unknown client type '" + v + "'";
            }
        } else if (opt == "ADDR") {
            f._addr = v;
        } else if (opt == "LADDR") {
            f._laddr = v;
        } else if (opt == "USER") {
            if (!user_exists(v)) {
                return "No such user '" + v + "'";
            }
            f._user = v;
        } else if (opt == "SKIPME") {
            const auto y = resp_to_upper(v);
            if (y == "YES") {
                f._skipme = true;
            } else if (y == "NO") {
                f._skipme = false;
            } else {
                return std::string("syntax error");
            }
        } else {
            return std::string("syntax error");
        }
    }
    return f;
}

/// validateClientName: every byte printable, no space.
[[nodiscard]] inline auto valid_name(std::string_view name) -> bool {
    for (const char c : name) {
        if (c < '!' || c > '~') {
            return false;
        }
    }
    return true;
}

/// Redis's commands with subcommands, whose full name is `name|sub`.
[[nodiscard]] inline auto full_name(const std::vector<std::string>& argv) -> std::string {
    if (argv.empty()) {
        return "NULL";
    }
    std::string name = argv[0];
    for (auto& c : name) {
        if (c >= 'A' && c <= 'Z') {
            c = static_cast<char>(c + 32);
        }
    }
    static constexpr std::string_view containers[] = {
        "acl",    "client", "cluster", "command", "config", "debug",   "function", "latency",
        "memory", "module", "object",  "pubsub",  "script", "slowlog", "xgroup",   "xinfo"};
    if (argv.size() >= 2) {
        for (const auto c : containers) {
            if (name == c) {
                std::string sub = argv[1];
                for (auto& ch : sub) {
                    if (ch >= 'A' && ch <= 'Z') {
                        ch = static_cast<char>(ch + 32);
                    }
                }
                return name + "|" + sub;
            }
        }
    }
    return name;
}

}  // namespace kythira::redis_client_info
