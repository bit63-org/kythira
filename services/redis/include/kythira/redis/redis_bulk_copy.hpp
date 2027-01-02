// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file redis_bulk_copy.hpp
/// Bulk copy into Kythira from a server that refuses replication
/// (.kiro/specs/redis-migration-tooling/ task 7, design Component 5;
/// Requirements 7.1-7.5).
///
///     KYTHIRA.MIGRATE FROM <endpoint> [USER name]
///                     [PASSWORD secret | PASSWORD-FILE file | PASSWORD-ENV name]
///                     [TLS [INSECURE] [CACERT file] [CERT file KEY file]]
///                     [DB n] [MATCH pattern] [COUNT n]
///                     [RATE keys-per-second] [BYTES bytes-per-second]
///                     [ON-CONFLICT replace|skip|fail] [PREFIX old new]
///                     [NOTIFY auto|enable|off] [THRESHOLD n] [VERIFY] [WAIT]
///
/// The copier walks the source with `SCAN` (each primary's, for a cluster-
/// mode source found by `CLUSTER SLOTS`), reads each key with a pipeline
/// of `PTTL` and `DUMP`, decodes the payload with the value codec and hands
/// it to the key writer. A source that refuses `DUMP`, or writes a payload
/// version Kythira does not read, is read type by type instead (`GET`,
/// `HGETALL`, `SMEMBERS`, `LRANGE`); the key writer installs each value
/// whole, so no reader sees a half-built collection.
///
/// Final pass (Requirement 7.4): when the source's keyspace notifications
/// are on (`NOTIFY auto`), or the copier may turn them on (`NOTIFY
/// enable`, restored afterwards), it subscribes to `__keyspace@<db>__:*`
/// before the first `SCAN` and records every key that changes; after the
/// walk it copies those again (deleting the ones that are gone) until
/// fewer than `THRESHOLD` remain. Without notifications (`NOTIFY off`, or
/// a source that refuses `CONFIG`, as ElastiCache and MemoryDB do unless
/// the parameter group sets `notify-keyspace-events`) it walks the source a
/// second time, and the job says that writes during that pass need a
/// cut-over with writes stopped (deviation M5).
///
/// `RATE` and `BYTES` (Requirement 7.5) pace the reads so a production
/// source is not overloaded; `-BUSY` and `-LOADING` back off.
///
/// `KYTHIRA.MIGRATE TO host:port ...` (the same options but `NOTIFY` and
/// `THRESHOLD`) is the reverse: this cluster's keys go out with pipelined
/// `RESTORE` to each target primary by slot, or type by type under a
/// temporary name (`redis_copy_temp_key`) renamed into place when the
/// target refuses `RESTORE`; the final pass is always a second walk.

#include <kythira/redis/redis_double_text.hpp>
#include <kythira/redis/redis_key_writer.hpp>
#include <kythira/redis/redis_psync.hpp>
#include <kythira/redis/redis_reply.hpp>
#include <kythira/redis/resp_protocol.hpp>

#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

namespace kythira {

/// `host:port`, `[v6]:port`; nullopt when malformed.
[[nodiscard]] inline auto redis_parse_endpoint(std::string_view e)
    -> std::optional<std::pair<std::string, std::uint16_t>> {
    const auto colon = e.rfind(':');
    if (colon == std::string_view::npos || colon == 0) {
        return std::nullopt;
    }
    std::string host(e.substr(0, colon));
    if (host.front() == '[') {
        if (host.back() != ']' || host.size() < 3) {
            return std::nullopt;
        }
        host = host.substr(1, host.size() - 2);
    }
    unsigned port = 0;
    const auto p = e.substr(colon + 1);
    if (p.empty() ||
        std::from_chars(p.data(), p.data() + p.size(), port).ptr != p.data() + p.size() ||
        port == 0 || port > 65535) {
        return std::nullopt;
    }
    return std::make_pair(host, static_cast<std::uint16_t>(port));
}

enum class redis_copy_notify : std::uint8_t {
    automatic,  ///< use notifications when the source has them on
    enable,     ///< turn them on (CONFIG SET) and restore them afterwards
    off,        ///< always a second full pass
};

struct redis_copy_options {
    redis_replicaof_options _endpoint;  ///< host, port and credentials
    std::int64_t _db = 0;
    std::string _match;
    std::size_t _count = 1000;
    std::uint64_t _keys_per_second = 0;   ///< 0: unpaced
    std::uint64_t _bytes_per_second = 0;  ///< 0: unpaced
    redis_on_conflict _on_conflict = redis_on_conflict::replace;
    std::optional<std::pair<std::string, std::string>> _prefix;
    redis_copy_notify _notify = redis_copy_notify::automatic;
    std::size_t _threshold = 0;
    bool _wait = false;
    bool _out = false;     ///< `TO`: this cluster is the source
    bool _verify = false;  ///< `VERIFY`: a full verification when the copy is done
};

[[nodiscard]] inline auto redis_copy_notify_name(redis_copy_notify n) -> std::string_view {
    switch (n) {
        case redis_copy_notify::automatic:
            return "auto";
        case redis_copy_notify::enable:
            return "enable";
        case redis_copy_notify::off:
            return "off";
    }
    return "auto";
}

[[nodiscard]] inline auto parse_redis_copy_notify(std::string_view s)
    -> std::optional<redis_copy_notify> {
    if (resp_iequals(s, "auto")) {
        return redis_copy_notify::automatic;
    }
    if (resp_iequals(s, "enable")) {
        return redis_copy_notify::enable;
    }
    if (resp_iequals(s, "off")) {
        return redis_copy_notify::off;
    }
    return std::nullopt;
}

/// Parse `KYTHIRA.MIGRATE FROM ...` or `KYTHIRA.MIGRATE TO ...` (`argv[1]`
/// is `FROM` or `TO`). `TO` takes neither `NOTIFY` nor `THRESHOLD`: the
/// final pass of a copy out is always a second walk (this cluster
/// publishes no keyspace notifications).
[[nodiscard]] inline auto parse_redis_copy_from(const std::vector<std::string>& argv)
    -> std::variant<redis_copy_options, std::string> {
    redis_copy_options o;
    o._out = argv.size() > 1 && resp_iequals(argv[1], "TO");
    if (argv.size() < 3) {
        return std::string(o._out ? "ERR wrong number of arguments for 'kythira.migrate|to' command"
                                  : "ERR wrong number of arguments for 'kythira.migrate|from' "
                                    "command");
    }
    std::string url_error;
    if (redis_parse_endpoint_url(argv[2], o._endpoint, url_error)) {
        if (!url_error.empty()) {
            return url_error;
        }
    } else if (auto ep = redis_parse_endpoint(argv[2])) {
        o._endpoint._host = ep->first;
        o._endpoint._port = ep->second;
    } else {
        return std::string(o._out ? "ERR the target must be host:port"
                                  : "ERR the source must be host:port");
    }
    const auto number = [](const std::string& s) -> std::optional<std::uint64_t> {
        std::uint64_t v = 0;
        const auto* end = s.data() + s.size();
        if (s.empty() || std::from_chars(s.data(), end, v).ptr != end) {
            return std::nullopt;
        }
        return v;
    };
    for (std::size_t i = 3; i < argv.size(); ++i) {
        const auto opt = resp_to_upper(argv[i]);
        const bool has_next = i + 1 < argv.size();
        if (redis_take_endpoint_option(opt, argv, i, o._endpoint)) {
            continue;
        }
        if (opt == "DB" && has_next) {
            auto n = number(argv[++i]);
            if (!n || *n > 1U << 20U) {
                return std::string("ERR DB must be a database number");
            }
            o._db = static_cast<std::int64_t>(*n);
        } else if (opt == "MATCH" && has_next) {
            o._match = argv[++i];
        } else if (opt == "COUNT" && has_next) {
            auto n = number(argv[++i]);
            if (!n || *n == 0 || *n > 100000) {
                return std::string("ERR COUNT must be 1 to 100000");
            }
            o._count = static_cast<std::size_t>(*n);
        } else if (opt == "RATE" && has_next) {
            auto n = number(argv[++i]);
            if (!n) {
                return std::string("ERR RATE must be keys per second");
            }
            o._keys_per_second = *n;
        } else if (opt == "BYTES" && has_next) {
            auto n = number(argv[++i]);
            if (!n) {
                return std::string("ERR BYTES must be bytes per second");
            }
            o._bytes_per_second = *n;
        } else if (opt == "ON-CONFLICT" && has_next) {
            auto c = parse_redis_on_conflict(argv[++i]);
            if (!c) {
                return std::string("ERR ON-CONFLICT must be replace, skip or fail");
            }
            o._on_conflict = *c;
        } else if (opt == "PREFIX" && i + 2 < argv.size()) {
            o._prefix = std::make_pair(argv[i + 1], argv[i + 2]);
            i += 2;
        } else if ((opt == "NOTIFY" || opt == "THRESHOLD") && o._out) {
            return std::string("ERR NOTIFY and THRESHOLD are for KYTHIRA.MIGRATE FROM");
        } else if (opt == "NOTIFY" && has_next) {
            auto n = parse_redis_copy_notify(argv[++i]);
            if (!n) {
                return std::string("ERR NOTIFY must be auto, enable or off");
            }
            o._notify = *n;
        } else if (opt == "THRESHOLD" && has_next) {
            auto n = number(argv[++i]);
            if (!n) {
                return std::string("ERR THRESHOLD must be a key count");
            }
            o._threshold = static_cast<std::size_t>(*n);
        } else if (opt == "WAIT") {
            o._wait = true;
        } else if (opt == "VERIFY") {
            o._verify = true;
        } else {
            return std::string("ERR syntax error");
        }
    }
    if (o._verify && o._prefix) {
        return std::string("ERR VERIFY compares keys by name; it cannot follow PREFIX");
    }
    if (auto err = redis_check_endpoint_options(o._endpoint)) {
        return *err;
    }
    return o;
}

/// Pipelined RESP2 commands over a byte link, and pushed messages for a
/// subscriber connection.
class redis_remote_client {
public:
    explicit redis_remote_client(redis_psync_link& link) : _link(link) {}

    void send(const std::vector<std::string>& argv) { _link.write(encode(argv)); }

    auto call(const std::vector<std::string>& argv) -> redis_reply {
        send(argv);
        return read();
    }

    /// Every command written at once, then every reply in order.
    auto pipeline(const std::vector<std::vector<std::string>>& cmds) -> std::vector<redis_reply> {
        std::string wire;
        for (const auto& c : cmds) {
            wire += encode(c);
        }
        if (!wire.empty()) {
            _link.write(wire);
        }
        std::vector<redis_reply> out;
        out.reserve(cmds.size());
        for (std::size_t i = 0; i < cmds.size(); ++i) {
            out.push_back(read());
        }
        return out;
    }

    /// One reply.
    auto read() -> redis_reply {
        for (;;) {
            if (auto r = take()) {
                return std::move(*r);
            }
            fill();
        }
    }

    /// A pushed message if one starts arriving within `timeout`.
    auto poll(std::chrono::milliseconds timeout) -> std::optional<redis_reply> {
        if (auto r = take()) {
            return r;
        }
        // A message split over several reads is waited for piece by piece.
        while (_link.wait_readable(timeout)) {
            fill();
            if (auto r = take()) {
                return r;
            }
        }
        return std::nullopt;
    }

private:
    [[nodiscard]] static auto encode(const std::vector<std::string>& argv) -> std::string {
        std::string out = "*" + std::to_string(argv.size()) + "\r\n";
        for (const auto& a : argv) {
            out += "$" + std::to_string(a.size()) + "\r\n";
            out += a;
            out += "\r\n";
        }
        return out;
    }

    auto take() -> std::optional<redis_reply> {
        if (_pos == _buf.size()) {
            return std::nullopt;
        }
        const std::string_view rest(_buf.data() + _pos, _buf.size() - _pos);
        std::size_t len = 0;
        try {
            len = resp_reply_length(rest);
        } catch (const std::exception& e) {
            throw redis_psync_error(std::string("malformed reply: ") + e.what(), true);
        }
        if (len == 0) {
            return std::nullopt;
        }
        auto r = parse_resp2_reply(rest.substr(0, len));
        if (!r) {
            throw redis_psync_error("unreadable reply", true);
        }
        _pos += len;
        if (_pos == _buf.size()) {
            _buf.clear();
            _pos = 0;
        }
        return r;
    }

    void fill() {
        if (_pos > 0 && _pos >= 1024U * 1024U) {
            _buf.erase(0, _pos);
            _pos = 0;
        }
        std::array<char, 64U * 1024U> chunk{};
        const auto n = _link.read_some(chunk);
        if (n == 0) {
            throw redis_psync_error("the server closed the connection", true);
        }
        _buf.append(chunk.data(), n);
    }

    redis_psync_link& _link;
    std::string _buf;
    std::size_t _pos = 0;
};

/// Redis Cluster's key slot (CRC16/XMODEM of the key or its `{tag}`).
[[nodiscard]] inline auto redis_key_slot(std::string_view key) noexcept -> std::uint16_t {
    if (const auto open = key.find('{'); open != std::string_view::npos) {
        if (const auto close = key.find('}', open + 1);
            close != std::string_view::npos && close > open + 1) {
            key = key.substr(open + 1, close - open - 1);
        }
    }
    std::uint16_t crc = 0;
    for (const char ch : key) {
        crc ^= static_cast<std::uint16_t>(static_cast<std::uint8_t>(ch) << 8U);
        for (int i = 0; i < 8; ++i) {
            crc = (crc & 0x8000U) != 0 ? static_cast<std::uint16_t>((crc << 1U) ^ 0x1021U)
                                       : static_cast<std::uint16_t>(crc << 1U);
        }
    }
    return static_cast<std::uint16_t>(crc & 16383U);
}

/// A cluster-mode source's primaries and the slots each serves.
struct redis_cluster_shard {
    std::string _host;
    std::uint16_t _port = 0;
    std::vector<std::pair<std::uint16_t, std::uint16_t>> _slots;
};

/// The primaries of a `CLUSTER SLOTS` reply, ordered by their first slot.
/// An empty host (a node that does not know its address) means
/// `default_host`.
[[nodiscard]] inline auto redis_cluster_shards(const redis_reply& slots,
                                               const std::string& default_host)
    -> std::vector<redis_cluster_shard> {
    std::map<std::pair<std::string, std::uint16_t>, redis_cluster_shard> by_node;
    if (slots._kind != redis_reply_kind::array) {
        return {};
    }
    for (const auto& range : slots._elements) {
        if (range._kind != redis_reply_kind::array || range._elements.size() < 3) {
            continue;
        }
        const auto& primary = range._elements[2];
        if (primary._kind != redis_reply_kind::array || primary._elements.size() < 2) {
            continue;
        }
        std::string host = primary._elements[0]._text;
        if (host.empty() || host == "?") {
            host = default_host;
        }
        const auto port = static_cast<std::uint16_t>(primary._elements[1]._integer);
        auto& shard = by_node[{host, port}];
        shard._host = host;
        shard._port = port;
        shard._slots.emplace_back(static_cast<std::uint16_t>(range._elements[0]._integer),
                                  static_cast<std::uint16_t>(range._elements[1]._integer));
    }
    std::vector<redis_cluster_shard> out;
    for (auto& [node, shard] : by_node) {
        std::ranges::sort(shard._slots);
        out.push_back(std::move(shard));
    }
    std::ranges::sort(out, {}, [](const redis_cluster_shard& s) { return s._slots.front().first; });
    return out;
}

/// The shard serving `slot`, or nullopt.
[[nodiscard]] inline auto redis_shard_of(const std::vector<redis_cluster_shard>& shards,
                                         std::uint16_t slot) -> std::optional<std::size_t> {
    for (std::size_t i = 0; i < shards.size(); ++i) {
        for (const auto& [lo, hi] : shards[i]._slots) {
            if (slot >= lo && slot <= hi) {
                return i;
            }
        }
    }
    return std::nullopt;
}

/// A `-MOVED slot host:port` or `-ASK slot host:port` error.
struct redis_redirect {
    bool _ask = false;
    std::string _host;
    std::uint16_t _port = 0;
};

[[nodiscard]] inline auto redis_parse_redirect(const redis_reply& r)
    -> std::optional<redis_redirect> {
    if (!r.is_error()) {
        return std::nullopt;
    }
    const std::string_view t = r._text;
    const bool moved = t.starts_with("MOVED ");
    const bool ask = t.starts_with("ASK ");
    if (!moved && !ask) {
        return std::nullopt;
    }
    const auto last = t.rfind(' ');
    auto ep = redis_parse_endpoint(t.substr(last + 1));
    if (!ep) {
        return std::nullopt;
    }
    return redis_redirect{ask, ep->first, ep->second};
}

/// Whether `notify-keyspace-events` flags publish every key change on the
/// keyspace channel: `K` with `A` (or every class `A` stands for).
[[nodiscard]] inline auto redis_notify_covers_writes(std::string_view flags) noexcept -> bool {
    if (flags.find('K') == std::string_view::npos) {
        return false;
    }
    if (flags.find('A') != std::string_view::npos) {
        return true;
    }
    for (const char c : std::string_view("g$lshzxetd")) {
        if (flags.find(c) == std::string_view::npos) {
            return false;
        }
    }
    return true;
}

/// The key a keyspace notification names (`pmessage`, pattern,
/// `__keyspace@<db>__:<key>`, event), or nullopt for anything else.
[[nodiscard]] inline auto redis_keyspace_key(const redis_reply& m) -> std::optional<std::string> {
    if (m._kind != redis_reply_kind::array || m._elements.size() != 4 ||
        m._elements[0]._text != "pmessage") {
        return std::nullopt;
    }
    const std::string& channel = m._elements[2]._text;
    if (!channel.starts_with("__keyspace@")) {
        return std::nullopt;
    }
    const auto sep = channel.find("__:");
    if (sep == std::string::npos) {
        return std::nullopt;
    }
    return channel.substr(sep + 3);
}

/// The commands that read a key of `type` without `DUMP`, and the value
/// they answer; nullopt for a type Kythira does not hold (the type name is
/// the refusal's detail).
[[nodiscard]] inline auto redis_copy_fallback_read(std::string_view type, const std::string& key)
    -> std::optional<std::vector<std::string>> {
    if (type == "string") {
        return std::vector<std::string>{"GET", key};
    }
    if (type == "hash") {
        return std::vector<std::string>{"HGETALL", key};
    }
    if (type == "set") {
        return std::vector<std::string>{"SMEMBERS", key};
    }
    if (type == "list") {
        return std::vector<std::string>{"LRANGE", key, "0", "-1"};
    }
    return std::nullopt;
}

/// The value a fallback read answered (nullopt: the key went away).
[[nodiscard]] inline auto redis_copy_fallback_value(std::string_view type, const redis_reply& r)
    -> std::optional<rdb_value> {
    if (r._kind == redis_reply_kind::null) {
        return std::nullopt;
    }
    if (type == "string") {
        if (r._kind != redis_reply_kind::bulk) {
            return std::nullopt;
        }
        return rdb_value::make_string(r._text);
    }
    if (r._kind != redis_reply_kind::array || r._elements.empty()) {
        return std::nullopt;  // an empty collection is a missing key
    }
    std::vector<std::string> items;
    items.reserve(r._elements.size());
    for (const auto& e : r._elements) {
        items.push_back(e._text);
    }
    if (type == "hash") {
        std::vector<rdb_hash_field> fields;
        for (std::size_t i = 0; i + 1 < items.size(); i += 2) {
            fields.push_back(rdb_hash_field{std::move(items[i]), std::move(items[i + 1]), 0});
        }
        return rdb_value::make_hash(std::move(fields));
    }
    if (type == "set") {
        return rdb_value::make_set(std::move(items));
    }
    return rdb_value::make_list(std::move(items));
}

/// Whether a `RESTORE` refusal says the payload's RDB version is newer than
/// the target reads (Redis and Valkey: `DUMP payload version or checksum
/// are wrong`; older Redis: `Bad data format`).
[[nodiscard]] inline auto redis_restore_version_refused(std::string_view error) noexcept -> bool {
    return error.find("payload version") != std::string_view::npos ||
           error.find("Bad data format") != std::string_view::npos;
}

/// A temporary name for building `key` type by type: the key with a
/// suffix (so ACL key patterns that allow the key mostly allow it too), or
/// for a cluster-mode target one in the same slot so the final `RENAME` is
/// legal there; nullopt when no such name exists (a key whose braces make
/// every suffix change its slot).
[[nodiscard]] inline auto redis_copy_temp_key(const std::string& key, std::string_view tag,
                                              bool cluster) -> std::optional<std::string> {
    const std::string suffix = std::string(".kythira-copy-") + std::string(tag);
    if (!cluster) {
        return key + suffix;
    }
    const auto slot = redis_key_slot(key);
    for (auto candidate : {key + suffix, "{" + key + "}" + suffix}) {
        if (redis_key_slot(candidate) == slot) {
            return candidate;
        }
    }
    return std::nullopt;
}

/// The writes that build `value` under `name` type by type, at most `chunk`
/// elements a command. A hash's field deadlines follow its fields as
/// `HPEXPIREAT`, one per deadline (Redis 7.4 and later: an older target
/// answers an error and the key is refused, never copied without them).
/// A stream is one `XADD` per entry with its own
/// ID, then `XSETID` for its last ID, entries-added and largest deleted
/// ID (Redis 7.0 and later); an empty one starts as an `XADD MAXLEN 0`,
/// which makes the key and keeps no entry.
[[nodiscard]] inline auto redis_copy_fallback_writes(const std::string& name,
                                                     const rdb_value& value, std::size_t chunk)
    -> std::vector<std::vector<std::string>> {
    chunk = std::max<std::size_t>(chunk, 1);
    std::vector<std::vector<std::string>> out;
    switch (value._kind) {
        case rdb_value_kind::string:
            out.push_back({"SET", name, value._string});
            break;
        case rdb_value_kind::hash:
            for (std::size_t i = 0; i < value._fields.size(); i += chunk) {
                std::vector<std::string> c{"HSET", name};
                for (std::size_t j = i; j < std::min(value._fields.size(), i + chunk); ++j) {
                    c.push_back(value._fields[j]._field);
                    c.push_back(value._fields[j]._value);
                }
                out.push_back(std::move(c));
            }
            if (value.has_field_expiry()) {
                std::map<std::int64_t, std::vector<std::string>> by_deadline;
                for (const auto& f : value._fields) {
                    if (f._expire_ms != 0) {
                        by_deadline[f._expire_ms].push_back(f._field);
                    }
                }
                for (const auto& [at, fields] : by_deadline) {
                    for (std::size_t i = 0; i < fields.size(); i += chunk) {
                        const auto end = std::min(fields.size(), i + chunk);
                        std::vector<std::string> c{"HPEXPIREAT", name, std::to_string(at), "FIELDS",
                                                   std::to_string(end - i)};
                        c.insert(c.end(), fields.begin() + static_cast<std::ptrdiff_t>(i),
                                 fields.begin() + static_cast<std::ptrdiff_t>(end));
                        out.push_back(std::move(c));
                    }
                }
            }
            break;
        case rdb_value_kind::set:
        case rdb_value_kind::list:
            for (std::size_t i = 0; i < value._elements.size(); i += chunk) {
                std::vector<std::string> c{value._kind == rdb_value_kind::set ? "SADD" : "RPUSH",
                                           name};
                c.insert(c.end(), value._elements.begin() + static_cast<std::ptrdiff_t>(i),
                         value._elements.begin() + static_cast<std::ptrdiff_t>(std::min(
                                                       value._elements.size(), i + chunk)));
                out.push_back(std::move(c));
            }
            break;
        case rdb_value_kind::zset:
            for (std::size_t i = 0; i < value._scored.size(); i += chunk) {
                std::vector<std::string> c{"ZADD", name};
                for (std::size_t j = i; j < std::min(value._scored.size(), i + chunk); ++j) {
                    // Redis reads back exactly the double its d2string text
                    // names.
                    c.push_back(redis_double_text(value._scored[j]._score));
                    c.push_back(value._scored[j]._member);
                }
                out.push_back(std::move(c));
            }
            break;
        case rdb_value_kind::stream: {
            const auto& st = value._stream;
            if (st._entries.empty()) {
                out.push_back({"XADD", name, "MAXLEN", "0", "0-1", "f", "v"});
            }
            for (const auto& e : st._entries) {
                std::vector<std::string> c{"XADD", name, e._id.text()};
                c.insert(c.end(), e._fields.begin(), e._fields.end());
                out.push_back(std::move(c));
            }
            out.push_back({"XSETID", name, st._last_id.text(), "ENTRIESADDED",
                           std::to_string(st._entries_added), "MAXDELETEDID",
                           st._max_deleted_id.text()});
            break;
        }
        case rdb_value_kind::json:
            out.push_back({"JSON.SET", name, "$", value._string});
            break;
    }
    return out;
}

/// Paces work to `per_second` units: `wait_ms(done)` is how long to sleep
/// before the work after `done` units, since `start_ms`.
class redis_copy_pacer {
public:
    redis_copy_pacer(std::uint64_t per_second, std::uint64_t start_ms)
        : _rate(per_second), _start(start_ms) {}

    [[nodiscard]] auto wait_ms(std::uint64_t done, std::uint64_t now_ms) const noexcept
        -> std::uint64_t {
        if (_rate == 0) {
            return 0;
        }
        const std::uint64_t due = _start + done * 1000U / _rate;
        return due > now_ms ? due - now_ms : 0;
    }

private:
    std::uint64_t _rate;
    std::uint64_t _start;
};

/// Each library's code from `FUNCTION LIST WITHCODE` (RESP2: a flat
/// name/value array per library). Copies carry libraries this way, not by
/// `FUNCTION DUMP`, whose payload differs between Redis and Kythira.
[[nodiscard]] inline auto redis_library_codes(const redis_reply& list) -> std::vector<std::string> {
    std::vector<std::string> out;
    if (list.is_error() || list._kind != redis_reply_kind::array) {
        return out;
    }
    for (const auto& lib : list._elements) {
        for (std::size_t i = 0; i + 1 < lib._elements.size(); i += 2) {
            if (lib._elements[i]._text == "library_code") {
                out.push_back(lib._elements[i + 1]._text);
            }
        }
    }
    return out;
}

}  // namespace kythira
