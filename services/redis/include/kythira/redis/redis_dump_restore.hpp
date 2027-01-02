// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file redis_dump_restore.hpp
/// `DUMP`, `RESTORE`, `MIGRATE` and `OBJECT` without the gateway around them
/// (.kiro/specs/redis-general-data-types/ task 43, Requirements 44.1-44.3):
/// argument parsing, the conversion between a stored entry and the RDB
/// codec's `rdb_value` (redis_rdb.hpp), and the computed `OBJECT` answers.
/// The front end (redis_front_end_impl.hpp) does the routing, the reads,
/// the proposals and the network.
///
/// | command   | arguments                                                         |
/// |-----------|-------------------------------------------------------------------|
/// | `DUMP`    | key                                                               |
/// | `RESTORE` | key ttl serialized [REPLACE] [ABSTTL] [IDLETIME s] [FREQ f]       |
/// | `MIGRATE` | host port key\|"" db timeout [COPY] [REPLACE] [AUTH pw]           |
/// |           | [AUTH2 user pw] [KEYS key ...]                                    |
///
/// `DUMP` answers in `rdb_dump_default_format` (RDB 11), which every pinned
/// Redis and Valkey restores. `RESTORE` reads RDB 9-12 and Valkey's 80.
/// `IDLETIME` and `FREQ` are checked as Redis checks them and otherwise
/// ignored: access statistics are leader-local and never replicated
/// (Requirement 44.3), so a restored key starts fresh on its leader.

#include <kythira/redis/redis_json.hpp>
#include <kythira/redis/redis_rdb.hpp>
#include <kythira/redis/redis_zset_exec.hpp>
#include <kythira/redis/redis_value.hpp>

#include <algorithm>
#include <charconv>
#include <iterator>
#include <cstdint>
#include <limits>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>
#include <variant>
#include <vector>

namespace kythira {

namespace redis_dump_detail {

[[nodiscard]] inline auto upper(std::string_view s) -> std::string {
    std::string out(s);
    for (auto& ch : out) {
        if (ch >= 'a' && ch <= 'z') {
            ch = static_cast<char>(ch - 'a' + 'A');
        }
    }
    return out;
}

[[nodiscard]] inline auto parse_i64(std::string_view s) -> std::optional<std::int64_t> {
    std::int64_t v = 0;
    const auto [ptr, ec] = std::from_chars(s.data(), s.data() + s.size(), v);
    if (s.empty() || ec != std::errc{} || ptr != s.data() + s.size()) {
        return std::nullopt;
    }
    return v;
}

}  // namespace redis_dump_detail

// ---------------------------------------------------------------------------
// RESTORE
// ---------------------------------------------------------------------------

struct redis_restore_options {
    std::uint64_t _ttl_ms = 0;
    bool _replace = false;
    bool _absttl = false;
    std::optional<std::int64_t> _idletime;
    std::optional<std::int64_t> _freq;
};

/// `RESTORE`'s options from its arguments (`argv[0]` is `RESTORE`), or the
/// error Redis answers for them.
[[nodiscard]] inline auto parse_redis_restore(const std::vector<std::string>& argv)
    -> std::variant<redis_restore_options, std::string> {
    using namespace redis_dump_detail;
    redis_restore_options o;
    const auto ttl = parse_i64(argv[2]);
    if (!ttl) {
        return std::string("ERR value is not an integer or out of range");
    }
    if (*ttl < 0) {
        return std::string("ERR Invalid TTL value, must be >= 0");
    }
    o._ttl_ms = static_cast<std::uint64_t>(*ttl);
    for (std::size_t i = 4; i < argv.size(); ++i) {
        const auto opt = upper(argv[i]);
        const bool more = i + 1 < argv.size();
        if (opt == "REPLACE") {
            o._replace = true;
        } else if (opt == "ABSTTL") {
            o._absttl = true;
        } else if (opt == "IDLETIME" && more && !o._freq) {
            const auto v = parse_i64(argv[++i]);
            if (!v) {
                return std::string("ERR value is not an integer or out of range");
            }
            if (*v < 0) {
                return std::string("ERR Invalid IDLETIME value, must be >= 0");
            }
            o._idletime = v;
        } else if (opt == "FREQ" && more && !o._idletime) {
            const auto v = parse_i64(argv[++i]);
            if (!v) {
                return std::string("ERR value is not an integer or out of range");
            }
            if (*v < 0 || *v > 255) {
                return std::string("ERR Invalid FREQ value, must be >= 0 and <= 255");
            }
            o._freq = v;
        } else {
            return std::string("ERR syntax error");
        }
    }
    return o;
}

/// A decoded stream as `KYTHIRA.INSTALL` stream elements (what
/// redis_install_exec.hpp's `stream_of` reads): the metadata, the consumer
/// groups, then each entry with ordinal 0, 1, 2... as if the entries were
/// appended in order, since an RDB value carries no ordinals. Every
/// replica installs the record's elements, so they all chunk the stream
/// alike. `_count` is the entries and `_bytes` as redis_stream counts them.
struct redis_stream_install {
    std::vector<std::string> _elements;
    std::size_t _count = 0;
    std::size_t _bytes = 0;
};

[[nodiscard]] inline auto redis_stream_install_of(rdb_stream st) -> redis_stream_install {
    redis_stream_install out;
    out._count = st._entries.size();
    std::size_t n = 6;
    for (const auto& e : st._entries) {
        n += 3 + e._fields.size();
    }
    out._elements.reserve(n);
    out._elements.push_back(st._last_id.text());
    out._elements.push_back(std::to_string(st._entries_added));
    out._elements.push_back(st._max_deleted_id.text());
    out._elements.push_back(st._first_id.text());
    out._elements.push_back(std::to_string(st._entries.size()));
    out._elements.push_back(std::to_string(st._groups.size()));
    for (auto& [name, g] : st._groups) {
        out._bytes += g.bytes(name);
        out._elements.push_back(name);
        out._elements.push_back(g._last_id.text());
        out._elements.push_back(std::to_string(g._entries_read));
        out._elements.push_back(std::to_string(g._consumers.size()));
        for (const auto& [consumer, k] : g._consumers) {
            out._elements.push_back(consumer);
            out._elements.push_back(std::to_string(k._seen_time));
            out._elements.push_back(std::to_string(k._active_time));
        }
        out._elements.push_back(std::to_string(g._pel.size()));
        for (auto& [id, nack] : g._pel) {
            out._elements.push_back(id.text());
            out._elements.push_back(std::move(nack._consumer));
            out._elements.push_back(std::to_string(nack._delivery_time));
            out._elements.push_back(std::to_string(nack._delivery_count));
        }
    }
    std::uint64_t ordinal = 0;
    for (auto& e : st._entries) {
        redis_stream_entry counted{e._id, ordinal, {}};
        counted._fields = std::move(e._fields);
        out._bytes += counted.bytes();
        out._elements.push_back(e._id.text());
        out._elements.push_back(std::to_string(ordinal++));
        out._elements.push_back(std::to_string(counted._fields.size()));
        std::ranges::move(counted._fields, std::back_inserter(out._elements));
    }
    return out;
}

/// A decoded value as `KYTHIRA.INSTALL` elements: the type name and the
/// elements, hash fields and set members in byte order (the order the
/// install record requires). A hash with field expirations is a
/// `hashttl` (task 42).
struct redis_restore_value {
    std::string _type;
    std::vector<std::string> _elements;
    std::size_t _count = 0;  ///< elements (hash: fields) for the size limits
    std::size_t _bytes = 0;  ///< as redis_value.hpp counts a collection's
};

/// A `ReJSON-RL` value's JSON text as `KYTHIRA.INSTALL` elements: the
/// document read as `JSON.SET` reads a value, in the install record's
/// binary form; the reason when it does not read.
[[nodiscard]] inline auto redis_json_install_of(std::string_view text)
    -> std::variant<redis_restore_value, std::string> {
    auto parsed = redis_json::parse(text);
    if (parsed._error) {
        return "ERR Bad data format: " + parsed._error->text();
    }
    redis_restore_value out;
    out._type = "json";
    out._bytes = redis_json::bytes_of(*parsed._value);
    out._elements.push_back(redis_json::encode(*parsed._value));
    return out;
}

[[nodiscard]] inline auto redis_restore_value_of(rdb_value v)
    -> std::variant<redis_restore_value, std::string> {
    redis_restore_value out;
    switch (v._kind) {
        case rdb_value_kind::string:
            out._type = "string";
            out._bytes = v._string.size();
            out._elements.push_back(std::move(v._string));
            return out;
        case rdb_value_kind::list:
        case rdb_value_kind::set:
            out._type = v._kind == rdb_value_kind::list ? "list" : "set";
            if (v._kind == rdb_value_kind::set) {
                std::ranges::sort(v._elements);
            }
            out._count = v._elements.size();
            for (const auto& e : v._elements) {
                out._bytes += e.size() + k_redis_element_overhead;
            }
            out._elements = std::move(v._elements);
            return out;
        case rdb_value_kind::hash: {
            // A hash with field expirations installs as `hashttl` (task
            // 42): field, value and deadline (0: none).
            const bool ttl = v.has_field_expiry();
            std::ranges::sort(v._fields, {}, &rdb_hash_field::_field);
            out._type = ttl ? "hashttl" : "hash";
            out._count = v._fields.size();
            out._elements.reserve((ttl ? 3 : 2) * v._fields.size());
            for (auto& f : v._fields) {
                if (f._expire_ms < 0) {
                    return std::string("ERR Bad data format: a negative field expiration");
                }
                out._bytes += f._field.size() + f._value.size() + k_redis_element_overhead;
                out._elements.push_back(std::move(f._field));
                out._elements.push_back(std::move(f._value));
                if (ttl) {
                    out._elements.push_back(std::to_string(f._expire_ms));
                }
            }
            return out;
        }
        case rdb_value_kind::zset: {
            std::ranges::sort(v._scored, [](const rdb_zset_member& a, const rdb_zset_member& b) {
                return redis_zset_less(a._score, a._member, b._score, b._member);
            });
            out._type = "zset";
            out._count = v._scored.size();
            out._elements.reserve(2 * v._scored.size());
            for (auto& m : v._scored) {
                out._bytes += m._member.size() + sizeof(double) + k_redis_element_overhead;
                out._elements.push_back(std::move(m._member));
                out._elements.push_back(redis_zset_detail::score_arg(m._score));
            }
            return out;
        }
        case rdb_value_kind::stream: {
            auto installed = redis_stream_install_of(std::move(v._stream));
            out._type = "stream";
            out._count = installed._count;
            out._bytes = installed._bytes;
            out._elements = std::move(installed._elements);
            return out;
        }
        case rdb_value_kind::json:
            return redis_json_install_of(v._string);
    }
    return std::string("ERR Bad data format");
}

/// Check and decode a `RESTORE` payload into install elements, answering
/// Redis's errors: a bad footer is `ERR DUMP payload version or checksum
/// are wrong`, a value that does not decode is `ERR Bad data format`
/// (with the reason, which Redis does not give).
[[nodiscard]] inline auto redis_restore_payload(std::string_view serialized,
                                                rdb_value_limits limits = {})
    -> std::variant<redis_restore_value, std::string> {
    rdb_dump_parts parts;
    try {
        parts = rdb_dump_unwrap(serialized);
    } catch (const rdb_error&) {
        return std::string("ERR DUMP payload version or checksum are wrong");
    }
    try {
        return redis_restore_value_of(
            rdb_decode_value(parts._format, parts._type, parts._payload, limits));
    } catch (const rdb_error& e) {
        std::string why = e.what();
        // "RDB <kind> at byte N: <reason>" -> "<reason>"
        if (const auto colon = why.find(": "); colon != std::string::npos) {
            why = why.substr(colon + 2);
        }
        return std::string("ERR Bad data format: ") + why;
    }
}

// ---------------------------------------------------------------------------
// DUMP
// ---------------------------------------------------------------------------

/// The `rdb_value` a stored entry holds. `string_bytes` is a string's value
/// (the caller reads it, since a store may keep it apart from the entry).
template<typename Entry>
[[nodiscard]] auto redis_rdb_value_of(const Entry& e, std::string_view string_bytes) -> rdb_value {
    switch (redis_entry_type(e)) {
        case redis_value_type::string:
            return rdb_value::make_string(std::string(string_bytes));
        case redis_value_type::hash: {
            std::vector<rdb_hash_field> fields;
            if constexpr (requires { e._hash; }) {
                fields.reserve(e._hash->size());
                e._hash->for_each([&](const std::string& f, const std::string& v) {
                    fields.push_back({f, v, static_cast<std::int64_t>(e._hash->deadline(f))});
                });
            }
            return rdb_value::make_hash(std::move(fields));
        }
        case redis_value_type::set: {
            std::vector<std::string> members;
            if constexpr (requires { e._set; }) {
                members.reserve(e._set->size());
                e._set->for_each([&](const std::string& m) { members.push_back(m); });
            }
            return rdb_value::make_set(std::move(members));
        }
        case redis_value_type::list: {
            std::vector<std::string> elements;
            if constexpr (requires { e._list; }) {
                elements.reserve(e._list->size());
                if (!e._list->empty()) {
                    e._list->visit(0, e._list->size() - 1, [&](std::size_t, const std::string& v) {
                        elements.push_back(v);
                        return true;
                    });
                }
            }
            return rdb_value::make_list(std::move(elements));
        }
        case redis_value_type::zset: {
            std::vector<rdb_zset_member> members;
            if constexpr (requires { e._zset; }) {
                members.reserve(e._zset->size());
                e._zset->for_each(
                    [&](const redis_zset_entry& z) { members.push_back({z._member, z._score}); });
            }
            return rdb_value::make_zset(std::move(members));
        }
        case redis_value_type::stream: {
            rdb_stream st;
            if constexpr (requires { e._stream; }) {
                const auto& m = e._stream->meta();
                st._last_id = m._last_id;
                st._first_id = m._first_id;
                st._max_deleted_id = m._max_deleted_id;
                st._entries_added = m._entries_added;
                st._entries.reserve(e._stream->size());
                for (const auto& c : e._stream->chunks()) {
                    for (const auto& x : *c) {
                        st._entries.push_back({x._id, x._fields});
                    }
                }
                for (const auto& [name, g] : e._stream->groups()) {
                    st._groups.emplace_hint(st._groups.end(), name, *g);
                }
            }
            return rdb_value::make_stream(std::move(st));
        }
        case redis_value_type::json:
            // RedisJSON's own form: the document's compact JSON text.
            if constexpr (requires { e._json; }) {
                return rdb_value::make_json(redis_json::to_text(*e._json));
            }
            break;
        case redis_value_type::bloom:
            // RedisBloom's MBbloom-- encoding comes with task 50's fifth
            // part; until then DUMP and the RDB writers refuse it.
            throw rdb_error(rdb_error_kind::unsupported_type, 0,
                            "Bloom filters have no RDB encoding in this build yet");
        case redis_value_type::cuckoo:
            throw rdb_error(rdb_error_kind::unsupported_type, 0,
                            "cuckoo filters have no RDB encoding in this build yet");
    }
    return rdb_value::make_string(std::string(string_bytes));
}

// ---------------------------------------------------------------------------
// MIGRATE
// ---------------------------------------------------------------------------

struct redis_migrate_options {
    std::string _host;
    std::uint16_t _port = 0;
    std::int64_t _db = 0;
    std::int64_t _timeout_ms = 0;
    bool _copy = false;
    bool _replace = false;
    std::optional<std::string> _user;
    std::optional<std::string> _password;
    std::vector<std::string> _keys;
};

/// `MIGRATE`'s options (`argv[0]` is `MIGRATE`), or Redis's error for them.
[[nodiscard]] inline auto parse_redis_migrate(const std::vector<std::string>& argv)
    -> std::variant<redis_migrate_options, std::string> {
    using namespace redis_dump_detail;
    redis_migrate_options o;
    o._host = argv[1];
    const auto port = parse_i64(argv[2]);
    const auto db = parse_i64(argv[4]);
    const auto timeout = parse_i64(argv[5]);
    if (!port || !db || !timeout) {
        return std::string("ERR value is not an integer or out of range");
    }
    if (*port <= 0 || *port > 65535) {
        return std::string("ERR Invalid port");
    }
    o._port = static_cast<std::uint16_t>(*port);
    o._db = *db;
    o._timeout_ms = *timeout <= 0 ? 1000 : *timeout;
    bool keys_option = false;
    for (std::size_t i = 6; i < argv.size(); ++i) {
        const auto opt = upper(argv[i]);
        const std::size_t left = argv.size() - i - 1;
        if (opt == "COPY") {
            o._copy = true;
        } else if (opt == "REPLACE") {
            o._replace = true;
        } else if (opt == "AUTH" && left >= 1) {
            o._password = argv[++i];
            o._user.reset();
        } else if (opt == "AUTH2" && left >= 2) {
            o._user = argv[++i];
            o._password = argv[++i];
        } else if (opt == "KEYS") {
            if (!argv[3].empty()) {
                return std::string(
                    "ERR When using MIGRATE KEYS option, the key argument must be set to the "
                    "empty string");
            }
            keys_option = true;
            o._keys.assign(argv.begin() + static_cast<std::ptrdiff_t>(i) + 1, argv.end());
            break;
        } else {
            return std::string("ERR syntax error");
        }
    }
    if (!keys_option) {
        o._keys.push_back(argv[3]);
    }
    return o;
}

// ---------------------------------------------------------------------------
// OBJECT
// ---------------------------------------------------------------------------

/// Redis keeps the integers 0-9999 as shared objects (OBJ_SHARED_INTEGERS),
/// whose `OBJECT REFCOUNT` is INT_MAX; any other value answers 1. Computed
/// from the value, as `OBJECT ENCODING` is (D16).
[[nodiscard]] inline auto redis_object_refcount(redis_value_type type, std::string_view bytes)
    -> std::int64_t {
    if (type == redis_value_type::string) {
        if (const auto v = rdb_value_detail::canonical_int64(bytes); v && *v >= 0 && *v < 10000) {
            return std::numeric_limits<std::int32_t>::max();
        }
    }
    return 1;
}

/// What `OBJECT FREQ` answers without an LFU policy, which Kythira does not
/// have until memory policies (task 47).
inline constexpr std::string_view k_redis_object_freq_error =
    "ERR An LFU maxmemory policy is not selected, access frequency not tracked. Please note "
    "that when switching between policies at runtime LRU and LFU data will take some time to "
    "adjust.";

/// `OBJECT HELP`, as Redis 7 words it.
[[nodiscard]] inline auto redis_object_help() -> std::vector<std::string> {
    return {
        "OBJECT <subcommand> [<arg> [value] [opt] ...]. Subcommands are:",
        "ENCODING <key>",
        "    Return the kind of internal representation used in order to store the value",
        "    associated with a <key>.",
        "FREQ <key>",
        "    Return the access frequency index of the <key>. The returned integer is",
        "    proportional to the logarithm of the recent access frequency of the key.",
        "IDLETIME <key>",
        "    Return the idle time of the <key>, that is the approximated number of",
        "    seconds elapsed since the last access to the key.",
        "REFCOUNT <key>",
        "    Return the number of references of the value associated with the specified",
        "    <key>.",
        "HELP",
        "    Print this help.",
    };
}

}  // namespace kythira
