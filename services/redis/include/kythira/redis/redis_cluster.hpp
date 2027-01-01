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
#include <kythira/redis/redis_geo.hpp>
#include <kythira/redis/redis_key_order.hpp>
#include <kythira/redis/redis_sort.hpp>

#include <openssl/evp.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <iterator>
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
/// functions (`EVAL script numkeys key...`), `BLMPOP`/`BZMPOP timeout
/// numkeys key...`, `LMPOP`/`SINTERCARD` and the sorted-set `ZMPOP`,
/// `ZUNION`, `ZINTER`, `ZDIFF` and `ZINTERCARD numkeys key...`, and the
/// `Z*STORE destination numkeys key...` forms, and `GEORADIUS` and
/// `GEORADIUSBYMEMBER` (the source and any `STORE` key), `SORT` (the same),
/// `XREAD`'s and
/// `XREADGROUP`'s streams (the first half of what follows `STREAMS`), and
/// the key of `XINFO` and `XGROUP`, third. Another movable
/// command names no keys here. A malformed count names none either: the
/// command's own parser refuses it.
[[nodiscard]] inline auto command_keys(const redis_command_info& info,
                                       std::span<const std::string> argv)
    -> std::vector<std::string_view> {
    std::vector<std::string_view> keys;
    const auto args = static_cast<std::int64_t>(argv.size());
    // The source, then a STORE or STOREDIST destination (task 38).
    if (info.name == "GEORADIUS" || info.name == "GEORADIUSBYMEMBER") {
        if (args > 1) {
            keys.emplace_back(argv[1]);
        }
        if (const auto at = redis_geo::radius_store_key(argv)) {
            keys.emplace_back(argv[*at]);
        }
        return keys;
    }
    // The key to sort, then a STORE destination (task 42; SORT_RO has
    // none).
    if (info.name == "SORT" || info.name == "SORT_RO") {
        if (args > 1) {
            keys.emplace_back(argv[1]);
        }
        if (info.name == "SORT") {
            if (const auto at = redis_sort_store_key(argv)) {
                keys.emplace_back(argv[*at]);
            }
        }
        return keys;
    }
    // A stream container's subcommands name their key third (the key
    // specs of `XINFO|STREAM` and `XGROUP|CREATE`); `HELP` names none.
    if (info.name == "XINFO" || info.name == "XGROUP") {
        if (args > 2) {
            keys.emplace_back(argv[2]);
        }
        return keys;
    }
    // The keys after `STREAMS`: the first half of what follows (task 39;
    // XREADGROUP's from task 40).
    if (info.name == "XREAD" || info.name == "XREADGROUP") {
        for (std::size_t i = 1; i < argv.size(); ++i) {
            std::string word = argv[i];
            for (auto& c : word) {
                c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
            }
            if (word == "STREAMS") {
                const auto rest = argv.size() - i - 1;
                if (rest % 2 == 0) {
                    for (std::size_t k = i + 1; k <= i + rest / 2; ++k) {
                        keys.emplace_back(argv[k]);
                    }
                }
                break;
            }
        }
        return keys;
    }
    if ((info.flags & redis_command_flag::movablekeys) != 0) {
        std::int64_t at = 0;
        const bool store =
            info.name == "ZUNIONSTORE" || info.name == "ZINTERSTORE" || info.name == "ZDIFFSTORE";
        if (info.name == "EVAL" || info.name == "EVALSHA" || info.name == "EVAL_RO" ||
            info.name == "EVALSHA_RO" || info.name == "FCALL" || info.name == "FCALL_RO" ||
            info.name == "BLMPOP" || info.name == "BZMPOP" || store) {
            at = 2;
        } else if (info.name == "LMPOP" || info.name == "SINTERCARD" || info.name == "ZMPOP" ||
                   info.name == "ZUNION" || info.name == "ZINTER" || info.name == "ZDIFF" ||
                   info.name == "ZINTERCARD") {
            at = 1;
        } else {
            return keys;
        }
        if (at >= args) {
            return keys;
        }
        if (store) {
            // The destination, then the sources (Redis's two key specs).
            keys.emplace_back(argv[1]);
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
/// `kythira-redis-node:MEMBER`. Redis's node ids are random and kept in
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

/// The slot ranges `shards` give each primary, by its id, in the order
/// each primary first appears: a node of `CLUSTER NODES` or a shard of
/// `CLUSTER SHARDS` (a gateway may lead several groups' ranges).
struct primary_ranges {
    std::string _id;
    endpoint _endpoint;
    std::vector<std::pair<std::uint16_t, std::uint16_t>> _ranges;
    std::vector<std::pair<std::string, endpoint>> _replicas;
};

[[nodiscard]] inline auto by_primary(const std::vector<shard>& shards)
    -> std::vector<primary_ranges> {
    std::vector<primary_ranges> out;
    for (const auto& s : shards) {
        auto it = std::find_if(out.begin(), out.end(),
                               [&](const primary_ranges& p) { return p._id == s._primary_id; });
        if (it == out.end()) {
            out.push_back(primary_ranges{s._primary_id, s._primary, {}, {}});
            it = std::prev(out.end());
        }
        it->_ranges.emplace_back(s._first, s._last);
        for (const auto& r : s._replicas) {
            if (std::none_of(it->_replicas.begin(), it->_replicas.end(),
                             [&](const auto& have) { return have.first == r.first; })) {
                it->_replicas.push_back(r);
            }
        }
    }
    return out;
}

/// `CLUSTER NODES`: one line per node, `myself` on `self_id`'s. A node
/// that leads any range is a master listing every range it leads; a node
/// that only follows is a replica of the first primary it follows.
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
    const auto primaries = by_primary(shards);
    std::vector<std::string> written;
    for (const auto& p : primaries) {
        std::string slots;
        for (const auto& [first, last] : p._ranges) {
            slots += first == last ? " " + std::to_string(first)
                                   : " " + std::to_string(first) + "-" + std::to_string(last);
        }
        line(p._id, p._endpoint, true, {}, slots);
        written.push_back(p._id);
    }
    for (const auto& p : primaries) {
        for (const auto& [id, e] : p._replicas) {
            if (std::find(written.begin(), written.end(), id) == written.end()) {
                line(id, e, false, p._id, {});
                written.push_back(id);
            }
        }
    }
    return out;
}

/// `CLUSTER INFO` for a healthy cluster of `shards`.
[[nodiscard]] inline auto info_text(const std::vector<shard>& shards) -> std::string {
    std::vector<std::string> nodes;
    const auto add = [&](const std::string& id) {
        if (std::find(nodes.begin(), nodes.end(), id) == nodes.end()) {
            nodes.push_back(id);
        }
    };
    for (const auto& s : shards) {
        add(s._primary_id);
        for (const auto& r : s._replicas) {
            add(r.first);
        }
    }
    return "cluster_state:ok\r\n"
           "cluster_slots_assigned:16384\r\n"
           "cluster_slots_ok:16384\r\n"
           "cluster_slots_pfail:0\r\n"
           "cluster_slots_fail:0\r\n"
           "cluster_known_nodes:" +
           std::to_string(nodes.size()) +
           "\r\n"
           "cluster_size:" +
           std::to_string(by_primary(shards).size()) +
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
