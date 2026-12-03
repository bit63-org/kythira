// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file redis_cluster.hpp
/// @brief The Redis Cluster protocol's pure parts: hash slots, node ids
///        and the topology text (.kiro/specs/redis-general-data-types/
///        task 32, Requirement 34, design Component 16).
///
/// Kythira does not need the Cluster protocol to scale: any gateway answers
/// any key. The protocol is a compatibility mode for clients that will not
/// connect without `CLUSTER SLOTS` (redis-py `RedisCluster`, go-redis
/// `ClusterClient`, Lettuce cluster, ElastiCache cluster-mode endpoints).
/// Over the ordered keyspace a gateway answers as a one-node cluster that
/// owns every slot, naming itself (or its announced address), so a client
/// sends everything to the gateway it reached, which forwards as usual.
/// The slot keyspace (the second half of task 32) maps each group's slot
/// range to the gateways near its leader instead.
///
/// The slot of a key is Redis's: `CRC16(hashtag(key)) mod 16384`, CRC16 the
/// XMODEM variant (polynomial 0x1021, initial 0), and the hashtag the bytes
/// between the first `{` and the next `}` when that is not empty.

#include <kythira/redis/redis_command_types.hpp>

#include <openssl/evp.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace kythira::redis_cluster {

/// Slots in a Redis cluster.
inline constexpr std::uint16_t k_slots = 16384;

/// CRC16/XMODEM, the checksum Redis Cluster hashes keys with.
[[nodiscard]] constexpr auto crc16(std::string_view bytes) noexcept -> std::uint16_t {
    std::uint16_t crc = 0;
    for (const char c : bytes) {
        crc = static_cast<std::uint16_t>(
            crc ^ (static_cast<std::uint16_t>(static_cast<unsigned char>(c)) << 8U));
        for (int bit = 0; bit < 8; ++bit) {
            crc = (crc & 0x8000U) != 0 ? static_cast<std::uint16_t>((crc << 1U) ^ 0x1021U)
                                       : static_cast<std::uint16_t>(crc << 1U);
        }
    }
    return crc;
}

/// The part of `key` that is hashed: the bytes between the first `{` and
/// the first `}` after it when there is at least one, else the whole key.
[[nodiscard]] constexpr auto hashtag(std::string_view key) noexcept -> std::string_view {
    const auto open = key.find('{');
    if (open == std::string_view::npos) {
        return key;
    }
    const auto close = key.find('}', open + 1);
    if (close == std::string_view::npos || close == open + 1) {
        return key;
    }
    return key.substr(open + 1, close - open - 1);
}

/// `CLUSTER KEYSLOT`.
[[nodiscard]] constexpr auto key_slot(std::string_view key) noexcept -> std::uint16_t {
    return static_cast<std::uint16_t>(crc16(hashtag(key)) % k_slots);
}

static_assert(crc16("123456789") == 0x31C3);  // the XMODEM check value

/// The slot every key of `keys` hashes to, or nothing when they differ
/// (Redis's `-CROSSSLOT`). Empty `keys` hash to no slot and agree.
template<typename Range>
[[nodiscard]] auto common_slot(const Range& keys) -> std::optional<std::optional<std::uint16_t>> {
    std::optional<std::uint16_t> slot;
    for (const auto& k : keys) {
        const auto s = key_slot(std::string_view(k));
        if (slot && *slot != s) {
            return std::nullopt;
        }
        slot = s;
    }
    return slot;
}

/// The keys of `argv` (the command name first) by `info`'s key triple or,
/// for a `movablekeys` command, its `numkeys` argument: the scripts and
/// functions (`EVAL script numkeys key...`), `BLMPOP timeout numkeys
/// key...`, and `LMPOP`/`SINTERCARD numkeys key...`. Another movable
/// command names no keys here. A malformed count names none either: the
/// command's own parser refuses it.
[[nodiscard]] inline auto command_keys(const redis_command_info& info,
                                       std::span<const std::string> argv)
    -> std::vector<std::string_view> {
    std::vector<std::string_view> keys;
    const auto args = static_cast<std::int64_t>(argv.size());
    if ((info.flags & redis_command_flag::movablekeys) != 0) {
        std::int64_t at = 0;
        if (info.name == "EVAL" || info.name == "EVALSHA" || info.name == "EVAL_RO" ||
            info.name == "EVALSHA_RO" || info.name == "FCALL" || info.name == "FCALL_RO" ||
            info.name == "BLMPOP") {
            at = 2;
        } else if (info.name == "LMPOP" || info.name == "SINTERCARD") {
            at = 1;
        } else {
            return keys;
        }
        if (at >= args) {
            return keys;
        }
        std::int64_t n = 0;
        for (const char c : argv[static_cast<std::size_t>(at)]) {
            if (c < '0' || c > '9' || n > args) {
                return keys;
            }
            n = n * 10 + (c - '0');
        }
        for (std::int64_t i = at + 1; i <= at + n && i < args; ++i) {
            keys.emplace_back(argv[static_cast<std::size_t>(i)]);
        }
        return keys;
    }
    const std::int64_t first{info.first_key};
    const std::int64_t last_key{info.last_key};
    const std::int64_t key_step{info.step};
    if (first <= 0) {
        return keys;
    }
    const std::int64_t last = last_key < 0 ? args + last_key : last_key;
    const std::int64_t step = key_step > 0 ? key_step : 1;
    for (std::int64_t i = first; i <= last && i < args; i += step) {
        keys.emplace_back(argv[static_cast<std::size_t>(i)]);
    }
    return keys;
}

/// A 40-hex-digit node id, stable for a member id: the SHA-1 of
/// `kythira-redis-node:<member>`. Redis's node ids are random and kept in
/// nodes.conf; a Kythira gateway keeps no such file, so the id comes from
/// the member id the layers already give it.
[[nodiscard]] inline auto node_id_of(std::string_view member) -> std::string {
    const std::string input = "kythira-redis-node:" + std::string(member);
    std::array<unsigned char, EVP_MAX_MD_SIZE> digest{};
    unsigned int len = 0;
    if (EVP_Digest(input.data(), input.size(), digest.data(), &len, EVP_sha1(), nullptr) != 1 ||
        len != 20) {
        throw std::runtime_error("redis cluster: SHA-1 failed");
    }
    static constexpr std::string_view hex = "0123456789abcdef";
    std::string out;
    out.reserve(40);
    for (unsigned int i = 0; i < len; ++i) {
        out += hex[digest[i] >> 4U];
        out += hex[digest[i] & 0x0FU];
    }
    return out;
}

/// A gateway as clients reach it.
struct endpoint {
    std::string _host;
    std::uint16_t _port = 0;
};

/// `host:port` or `[v6]:port`; nothing when it is not one.
[[nodiscard]] inline auto parse_endpoint(std::string_view text) -> std::optional<endpoint> {
    std::string_view host;
    std::string_view port;
    if (text.starts_with('[')) {
        const auto close = text.find(']');
        if (close == std::string_view::npos || close + 1 >= text.size() || text[close + 1] != ':') {
            return std::nullopt;
        }
        host = text.substr(1, close - 1);
        port = text.substr(close + 2);
    } else {
        const auto colon = text.rfind(':');
        if (colon == std::string_view::npos) {
            return std::nullopt;
        }
        host = text.substr(0, colon);
        port = text.substr(colon + 1);
        if (host.find(':') != std::string_view::npos) {
            return std::nullopt;  // a bare IPv6 address needs brackets
        }
    }
    if (host.empty() || port.empty() || port.size() > 5) {
        return std::nullopt;
    }
    unsigned value = 0;
    for (const char c : port) {
        if (c < '0' || c > '9') {
            return std::nullopt;
        }
        value = value * 10 + static_cast<unsigned>(c - '0');
    }
    if (value == 0 || value > 65535) {
        return std::nullopt;
    }
    return endpoint{._host = std::string(host), ._port = static_cast<std::uint16_t>(value)};
}

/// One shard of the topology: an inclusive slot range, its primary, and
/// its replicas.
struct shard {
    std::uint16_t _first = 0;
    std::uint16_t _last = k_slots - 1;
    std::string _primary_id;
    endpoint _primary;
    std::vector<std::pair<std::string, endpoint>> _replicas;
};

/// The bus port `CLUSTER NODES` shows after `@`; Redis's default offset.
/// Kythira runs no cluster bus, and clients do not dial it.
[[nodiscard]] constexpr auto bus_port(std::uint16_t port) noexcept -> std::uint32_t {
    return std::uint32_t{port} + 10000U;
}

/// The host as `CLUSTER NODES` writes it: an IPv6 address bracketed.
[[nodiscard]] inline auto nodes_host(const std::string& host) -> std::string {
    return host.find(':') != std::string::npos ? "[" + host + "]" : host;
}

/// `CLUSTER NODES`: one line per node, `myself` on `self_id`'s.
[[nodiscard]] inline auto nodes_text(const std::vector<shard>& shards, std::string_view self_id)
    -> std::string {
    std::string out;
    const auto line = [&](const std::string& id, const endpoint& e, bool primary,
                          const std::string& primary_id, const std::string& slots) {
        out += id + " " + nodes_host(e._host) + ":" + std::to_string(e._port) + "@" +
               std::to_string(bus_port(e._port)) + " ";
        out += id == self_id ? "myself," : "";
        out += primary ? "master - " : "slave " + primary_id + " ";
        out += "0 0 1 connected";
        out += slots;
        out += "\n";
    };
    for (const auto& s : shards) {
        const auto slots = s._first == s._last
                               ? " " + std::to_string(s._first)
                               : " " + std::to_string(s._first) + "-" + std::to_string(s._last);
        line(s._primary_id, s._primary, true, {}, slots);
        for (const auto& [id, e] : s._replicas) {
            line(id, e, false, s._primary_id, {});
        }
    }
    return out;
}

/// `CLUSTER INFO` for a healthy cluster of `shards`.
[[nodiscard]] inline auto info_text(const std::vector<shard>& shards) -> std::string {
    std::size_t nodes = 0;
    for (const auto& s : shards) {
        nodes += 1 + s._replicas.size();
    }
    return "cluster_state:ok\r\n"
           "cluster_slots_assigned:16384\r\n"
           "cluster_slots_ok:16384\r\n"
           "cluster_slots_pfail:0\r\n"
           "cluster_slots_fail:0\r\n"
           "cluster_known_nodes:" +
           std::to_string(nodes) +
           "\r\n"
           "cluster_size:" +
           std::to_string(shards.size()) +
           "\r\n"
           "cluster_current_epoch:1\r\n"
           "cluster_my_epoch:1\r\n"
           "cluster_stats_messages_sent:0\r\n"
           "cluster_stats_messages_received:0\r\n"
           "total_cluster_links_buffer_limit_exceeded:0\r\n";
}

/// The reply to a `CLUSTER` subcommand that manages Redis's own topology
/// (`ADDSLOTS`, `MEET`, `FAILOVER`, ...): Kythira's groups and leaders are
/// its own, so these are refused rather than ignored.
inline constexpr std::string_view k_managed_error =
    "ERR Kythira manages the cluster topology itself; this CLUSTER subcommand is not "
    "supported";

/// Redis's reply when cluster mode is off.
inline constexpr std::string_view k_disabled_error =
    "ERR This instance has cluster support disabled";

}  // namespace kythira::redis_cluster
