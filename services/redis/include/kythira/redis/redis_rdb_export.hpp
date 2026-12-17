// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file redis_rdb_export.hpp
/// `KYTHIRA.RDB EXPORT`: write the cluster's keys as an RDB file
/// (.kiro/specs/redis-migration-tooling/ task 4; Requirements 4.1-4.3, 2.2,
/// 1.3).
///
///     KYTHIRA.RDB EXPORT <file> [DB n|ALL] [VERSION v] [WAIT]
///
/// - `VERSION` is the RDB version to write: `10` (Redis 7.0, and what
///   ElastiCache's and MemoryDB's Redis OSS 7.1 engines write), `11`
///   (Redis 7.2 and Valkey 7.2-8.x; the default, which every pinned server
///   loads), `12` (Redis 7.4 and later), or `80` (Valkey 9). The value
///   codec picks each type's encoding for that version; a value the
///   version cannot hold is reported by name and left out (Requirement
///   2.2).
/// - `DB n` exports one database, `ALL` (default) every one; only database
///   0 exists until multiple databases ship.
/// - `WAIT` answers when the job ends, with its status.
///
/// Each Raft group is read at its own applied index, from this node's
/// replica (after a read barrier where this node leads; a follower's
/// replica may trail its leader by the replication lag): every key of the
/// group and its entry are taken in one pass under the group's state
/// machine, which costs a pointer per key since entries are immutable and
/// shared, and the values are then encoded and written outside it. So the
/// file is consistent per group, not across groups (deviation M3); it
/// records each group's index in an `AUX` field (`kythira-group`, as
/// `<group>:<index>`) and says so in `kythira-consistency`. The snapshot
/// build's single-timestamp export is a follow-up.
///
/// The file is written beside the destination and renamed over it once
/// synced, so a reader never sees half a file; an interrupted export
/// leaves no destination and starts over when resumed.

#include <kythira/redis/redis_rdb.hpp>
#include <kythira/redis/redis_rdb_file.hpp>

#include <cctype>
#include <charconv>
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

namespace kythira {

struct redis_rdb_export_options {
    std::string _destination;
    std::optional<std::int64_t> _db;  ///< nullopt: ALL
    rdb_format _format{rdb_magic::redis, 11};
    bool _wait = false;
};

/// The format `VERSION v` names, or nullopt.
[[nodiscard]] inline auto redis_rdb_export_format(std::string_view v) -> std::optional<rdb_format> {
    unsigned n = 0;
    const auto* end = v.data() + v.size();
    if (v.empty() || std::from_chars(v.data(), end, n).ptr != end) {
        return std::nullopt;
    }
    if (n >= 10 && n <= rdb_max_redis_version) {
        return rdb_format{rdb_magic::redis, static_cast<std::uint16_t>(n)};
    }
    if (n == rdb_valkey_version) {
        return rdb_format{rdb_magic::valkey, rdb_valkey_version};
    }
    return std::nullopt;
}

/// Parse `KYTHIRA.RDB EXPORT ...` (`argv[1]` is `EXPORT`).
[[nodiscard]] inline auto parse_redis_rdb_export(const std::vector<std::string>& argv)
    -> std::variant<redis_rdb_export_options, std::string> {
    if (argv.size() < 3) {
        return std::string("ERR wrong number of arguments for 'kythira.rdb|export' command");
    }
    redis_rdb_export_options o;
    o._destination = argv[2];
    if (o._destination.empty()) {
        return std::string("ERR KYTHIRA.RDB EXPORT needs a destination");
    }
    auto upper = [](std::string s) {
        for (auto& c : s) {
            c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
        }
        return s;
    };
    for (std::size_t i = 3; i < argv.size(); ++i) {
        const auto opt = upper(argv[i]);
        const bool has_next = i + 1 < argv.size();
        if (opt == "DB" && has_next) {
            const auto v = upper(argv[++i]);
            if (v == "ALL") {
                o._db.reset();
                continue;
            }
            std::int64_t n = 0;
            const auto* end = v.data() + v.size();
            if (v.empty() || std::from_chars(v.data(), end, n).ptr != end || n < 0) {
                return std::string("ERR DB must be a database number or ALL");
            }
            o._db = n;
        } else if (opt == "VERSION" && has_next) {
            auto f = redis_rdb_export_format(argv[++i]);
            if (!f) {
                return std::string("ERR VERSION must be 10, 11, 12 or 80");
            }
            o._format = *f;
        } else if (opt == "WAIT") {
            o._wait = true;
        } else {
            return std::string("ERR syntax error");
        }
    }
    return o;
}

/// Writes keys into an RDB file of one format, reporting the ones the
/// format cannot hold instead of failing the file.
class redis_rdb_export_writer {
public:
    redis_rdb_export_writer(rdb_byte_sink& sink, rdb_format format,
                            const std::vector<std::pair<std::string, std::string>>& aux)
        : _writer(sink, format) {
        for (const auto& [k, v] : aux) {
            _writer.aux(k, v);
        }
    }

    void select_db(std::uint64_t db) { _writer.select_db(db); }

    /// One function library (`FUNCTION2`), its code as `FUNCTION LOAD`
    /// took it (redis-migration-tooling task 11b). Written before the keys,
    /// where Redis puts them, so a loader has the functions first.
    void library(std::string_view code) { _writer.function(code); }

    /// Write one key; the reason it was left out otherwise.
    auto add(const std::string& key, const rdb_value& value, std::uint64_t expire_at_ms)
        -> std::optional<std::string> {
        rdb_encoded_value enc;
        try {
            enc = rdb_encode_value(value, _writer.format());
        } catch (const rdb_error& e) {
            std::string why = e.what();
            if (const auto colon = why.find(": "); colon != std::string::npos) {
                why = why.substr(colon + 2);
            }
            return why;
        }
        rdb_key k;
        k._key = key;
        k._type = enc._type;
        k._payload = std::move(enc._payload);
        if (expire_at_ms != 0) {
            k._expire_ms = static_cast<std::int64_t>(expire_at_ms);
        }
        if (!_writer.key(k)) {
            return "type " + std::to_string(enc._type) + " cannot be written in RDB version " +
                   std::to_string(_writer.format()._version);
        }
        return std::nullopt;
    }

    void finish() { _writer.finish(); }
    [[nodiscard]] auto bytes_written() const noexcept -> std::uint64_t {
        return _writer.bytes_written();
    }

private:
    rdb_writer _writer;
};

}  // namespace kythira
