// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file redis_peer.hpp
/// What the other side of a migration is (.kiro/specs/redis-migration-
/// tooling/ task 8; Requirement 1.5).
///
/// Before a copy or a verification starts, the worker asks the other side
/// `INFO server` and `CONFIG GET databases`, and names itself:
///
/// - **Redis**: no `server_name`, or `server_name:redis`.
/// - **Valkey**: `server_name:valkey` (its `valkey_version` is the
///   version; `redis_version` stays 7.2.4 for clients).
/// - **Kythira**: `server_name:kythira` (`kythira_version`).
/// - **ElastiCache** and **MemoryDB** are Redis or Valkey that refuse
///   `CONFIG`; the endpoint's name (`*.cache.amazonaws.com`,
///   `*.memorydb.<region>.amazonaws.com`) tells which.
///
/// The worker picks the `RESTORE` payload version from the answer (RDB 9
/// for Redis before 7.0, 10 for 7.0 and 7.1, 11 from 7.2 and for every
/// Valkey and Kythira), and still steps down if the other side refuses
/// it. The peer is recorded in the job's `peer` option.
///
/// Kythira names itself in every connection it opens: `CLIENT SETINFO
/// LIB-NAME kythira-migrate` and `LIB-VER <version>` (Redis before 7.2
/// answers an error, which is ignored), so the other side's `CLIENT LIST`
/// shows who is copying. That includes the replication link `REPLICAOF`
/// opens, which also asks `INFO server` before `PSYNC` and records the
/// primary in the job's `peer`.

#include <charconv>
#include <cstdint>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace kythira {

enum class redis_peer_kind : std::uint8_t {
    unknown,
    redis,
    valkey,
    kythira,
};

enum class redis_peer_service : std::uint8_t {
    self_managed,
    elasticache,
    memorydb,
    managed,  ///< refuses CONFIG, by an endpoint name not known
};

struct redis_peer {
    redis_peer_kind _kind = redis_peer_kind::unknown;
    std::string _version;  ///< the product's own version, e.g. 7.0.15 or 9.0.0
    redis_peer_service _service = redis_peer_service::self_managed;
};

/// One `INFO` field's value; empty when absent.
[[nodiscard]] inline auto redis_info_field(std::string_view info, std::string_view name)
    -> std::string {
    std::size_t at = 0;
    while (at < info.size()) {
        auto end = info.find('\n', at);
        if (end == std::string_view::npos) {
            end = info.size();
        }
        auto line = info.substr(at, end - at);
        if (line.ends_with('\r')) {
            line.remove_suffix(1);
        }
        if (line.size() > name.size() && line.starts_with(name) && line[name.size()] == ':') {
            return std::string(line.substr(name.size() + 1));
        }
        at = end + 1;
    }
    return {};
}

/// The peer `INFO server` describes; `host` is the endpoint as given and
/// `config_refused` whether `CONFIG GET` was refused as an unknown
/// command (a managed service).
[[nodiscard]] inline auto redis_detect_peer(std::string_view info, std::string_view host,
                                            bool config_refused) -> redis_peer {
    redis_peer p;
    const auto name = redis_info_field(info, "server_name");
    if (name == "kythira") {
        p._kind = redis_peer_kind::kythira;
        p._version = redis_info_field(info, "kythira_version");
    } else if (name == "valkey") {
        p._kind = redis_peer_kind::valkey;
        p._version = redis_info_field(info, "valkey_version");
        if (p._version.empty()) {
            p._version = redis_info_field(info, "redis_version");
        }
    } else if (name.empty() || name == "redis") {
        p._version = redis_info_field(info, "redis_version");
        p._kind = p._version.empty() ? redis_peer_kind::unknown : redis_peer_kind::redis;
    }
    std::string lower(host);
    for (auto& c : lower) {
        if (c >= 'A' && c <= 'Z') {
            c = static_cast<char>(c - 'A' + 'a');
        }
    }
    if (lower.ends_with(".cache.amazonaws.com") || lower.ends_with(".cache.amazonaws.com.cn")) {
        p._service = redis_peer_service::elasticache;
    } else if (lower.find(".memorydb.") != std::string::npos &&
               (lower.ends_with(".amazonaws.com") || lower.ends_with(".amazonaws.com.cn"))) {
        p._service = redis_peer_service::memorydb;
    } else if (config_refused && p._kind != redis_peer_kind::kythira) {
        p._service = redis_peer_service::managed;
    }
    return p;
}

/// `major.minor` of a version string, 0.0 when unreadable.
[[nodiscard]] inline auto redis_version_pair(std::string_view v) -> std::pair<int, int> {
    int major = 0;
    int minor = 0;
    const auto* p = v.data();
    const auto* end = v.data() + v.size();
    auto r = std::from_chars(p, end, major);
    if (r.ec != std::errc{} || r.ptr == end || *r.ptr != '.') {
        return {major, 0};
    }
    (void)std::from_chars(r.ptr + 1, end, minor);
    return {major, minor};
}

/// The newest `RESTORE` payload version the peer reads: 9, 10 or 11.
[[nodiscard]] inline auto redis_peer_payload_version(const redis_peer& p) -> int {
    if (p._kind != redis_peer_kind::redis) {
        return 11;  // every Valkey (7.2+) and Kythira read RDB 11; unknown: try it
    }
    const auto [major, minor] = redis_version_pair(p._version);
    if (major == 0 || major > 7 || (major == 7 && minor >= 2)) {
        return 11;
    }
    if (major == 7) {
        return 10;
    }
    return 9;
}

/// "redis 7.0.15", "valkey 9.0.0 (ElastiCache)", "unknown".
[[nodiscard]] inline auto redis_peer_describe(const redis_peer& p) -> std::string {
    std::string out;
    switch (p._kind) {
        case redis_peer_kind::unknown:
            out = "unknown";
            break;
        case redis_peer_kind::redis:
            out = "redis";
            break;
        case redis_peer_kind::valkey:
            out = "valkey";
            break;
        case redis_peer_kind::kythira:
            out = "kythira";
            break;
    }
    if (!p._version.empty()) {
        out += " " + p._version;
    }
    switch (p._service) {
        case redis_peer_service::self_managed:
            break;
        case redis_peer_service::elasticache:
            out += " (ElastiCache)";
            break;
        case redis_peer_service::memorydb:
            out += " (MemoryDB)";
            break;
        case redis_peer_service::managed:
            out += " (managed: CONFIG refused)";
            break;
    }
    return out;
}

/// The commands that name Kythira to the other side, sent on every
/// connection a migration opens (their replies are read and ignored).
[[nodiscard]] inline auto redis_peer_introduction(const std::string& version)
    -> std::vector<std::vector<std::string>> {
    std::string ver = version.empty() ? std::string("0") : version;
    for (auto& c : ver) {
        if (c == ' ' || c == '\n' || c == '\r') {
            c = '-';  // CLIENT SETINFO refuses spaces and line breaks
        }
    }
    return {{"CLIENT", "SETINFO", "LIB-NAME", "kythira-migrate"},
            {"CLIENT", "SETINFO", "LIB-VER", std::move(ver)}};
}

}  // namespace kythira
