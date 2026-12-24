// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file redis_cluster_member_view.hpp
/// @brief The Redis Cluster as a Kythira member sees it, for the gateway's
///        clients: `CLUSTER NODES|SLOTS|SHARDS|INFO|MYID|MYSHARDID` and
///        the `-MOVED` redirect for a slot no member owns
///        (.kiro/specs/redis-migration-tooling/ task 13c; Requirement
///        15.1 "answer `CLUSTER` commands consistently with the Redis
///        nodes"; design Component 8 "Members").
///
/// The member's engine lives on its bus thread. Every tick the member's
/// worker copies what clients need into an immutable view
/// (`redis_member_view_of`) and publishes it; a client's command reads the
/// latest view without touching the bus. A view is at most one tick
/// (100 ms) behind the engine, which is the same order as a Redis node's
/// own gossip delay.
///
/// What the answers look like follows the pinned versions as observed:
///
/// - `CLUSTER NODES` lines are `<id> <ip>:<port>@<bus>[,<hostname>]
///   <flags> <primary|-> <ping-sent> <pong-received> <config-epoch>
///   <connected|disconnected> <slots...>`, flags in Redis's order
///   (`myself,master,slave,fail?,fail,handshake,noaddr,nofailover`,
///   `noflags` when none), and on this member's own line its imports as
///   `[<slot>-<-<source id>]`, as Redis shows its own.
/// - `CLUSTER SLOTS` gives each contiguous range of one owner, the owner
///   first and then its replicas that are not `FAIL`; a node entry is ip,
///   port, id and the hostname metadata (Redis 7.0+ shape).
/// - `CLUSTER SHARDS` gives one shard per primary, with or without slots,
///   and `health` `online` or `failed` (`FAIL` or `PFAIL`).
///
/// A key's slot owned by a Kythira member is served here: every gateway
/// serves every member's slots from the slot keyspace (Requirement 15.2).
/// A slot a Redis node owns is answered `-MOVED <slot> <ip>:<port>`, and an
/// unowned slot `-CLUSTERDOWN Hash slot not served`, as a Redis node does.

#include <kythira/redis/redis_cluster_member.hpp>

#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace kythira {

/// One node of the view.
struct redis_member_view_node {
    std::string _id;  ///< 40 hex
    std::string _ip;
    std::uint16_t _port = 0;
    std::uint16_t _bus_port = 0;
    std::uint16_t _flags = 0;
    std::string _primary;  ///< a replica's primary id; empty for a primary
    std::uint64_t _config_epoch = 0;
    std::uint64_t _ping_sent_ms = 0;
    std::uint64_t _pong_received_ms = 0;
    bool _connected = false;
    std::string _hostname;
    std::string _shard_id;
    std::uint64_t _offset = 0;
    /// A Kythira member (this one, or one named `kythira-<n>`): its slots
    /// are served by any gateway.
    bool _kythira = false;
    /// Owned slots, as inclusive ranges in order.
    std::vector<std::pair<std::uint16_t, std::uint16_t>> _ranges;

    [[nodiscard]] auto is(std::uint16_t f) const -> bool { return (_flags & f) != 0; }
    [[nodiscard]] auto is_primary() const -> bool { return !is(redis_bus_node_flag::replica); }
};

/// Where a key's slot is served.
struct redis_member_route {
    enum class kind : std::uint8_t {
        here,     ///< a Kythira member owns it
        moved,    ///< a Redis node owns it: `-MOVED`
        unowned,  ///< nobody does: `-CLUSTERDOWN`
    };
    kind _kind = kind::here;
    std::string _address;  ///< ip:port for `moved`
};

/// The cluster as one member sees it.
struct redis_member_view {
    static constexpr std::uint16_t k_unowned = 0xFFFF;

    std::string _self;      ///< this member's node id
    std::string _shard_id;  ///< this member's shard id
    std::uint64_t _current_epoch = 0;
    std::uint64_t _config_epoch = 0;
    bool _ok = false;
    /// Every node, this member first.
    std::vector<redis_member_view_node> _nodes;
    /// Slots this member is importing (task 14), and the source's id.
    std::map<std::uint16_t, std::string> _importing;
    /// Slot -> index in `_nodes`, or `k_unowned`.
    std::vector<std::uint16_t> _owner = std::vector<std::uint16_t>(redis_bus_slots, k_unowned);

    [[nodiscard]] auto owner_of(std::uint16_t slot) const -> const redis_member_view_node* {
        if (slot >= _owner.size() || _owner[slot] == k_unowned) {
            return nullptr;
        }
        return &_nodes[_owner[slot]];
    }

    /// Where a command on `slot` goes. `asking`: the client sent `ASKING`
    /// (or the command is `RESTORE-ASKING`), so a slot being imported here
    /// is served, as a Redis node serves its `IMPORTING` slots.
    [[nodiscard]] auto route(std::uint16_t slot, bool asking = false) const -> redis_member_route {
        if (asking && _importing.contains(slot)) {
            return {redis_member_route::kind::here, {}};
        }
        const auto* n = owner_of(slot);
        if (n == nullptr) {
            return {redis_member_route::kind::unowned, {}};
        }
        if (n->_kythira) {
            return {redis_member_route::kind::here, {}};
        }
        return {redis_member_route::kind::moved, n->_ip + ":" + std::to_string(n->_port)};
    }

    /// The error a client gets for `slot`, or none when it is served here.
    [[nodiscard]] auto redirect(std::uint16_t slot, bool asking = false) const
        -> std::optional<std::string> {
        const auto r = route(slot, asking);
        switch (r._kind) {
            case redis_member_route::kind::here:
                return std::nullopt;
            case redis_member_route::kind::moved:
                return "MOVED " + std::to_string(slot) + " " + r._address;
            case redis_member_route::kind::unowned:
                break;
        }
        return std::string("CLUSTERDOWN Hash slot not served");
    }

    /// Replicas of the primary at `_nodes[primary]`, in node order.
    [[nodiscard]] auto replicas_of(std::size_t primary) const -> std::vector<std::size_t> {
        std::vector<std::size_t> out;
        for (std::size_t i = 0; i < _nodes.size(); ++i) {
            if (_nodes[i].is(redis_bus_node_flag::replica) &&
                _nodes[i]._primary == _nodes[primary]._id) {
                out.push_back(i);
            }
        }
        return out;
    }
};

namespace redis_member_view_detail {

[[nodiscard]] inline auto ranges_of(const std::vector<std::uint16_t>& owner, std::uint16_t who)
    -> std::vector<std::pair<std::uint16_t, std::uint16_t>> {
    std::vector<std::pair<std::uint16_t, std::uint16_t>> out;
    for (std::size_t s = 0; s < owner.size(); ++s) {
        if (owner[s] != who) {
            continue;
        }
        const auto slot = static_cast<std::uint16_t>(s);
        if (!out.empty() && out.back().second + 1U == slot) {
            out.back().second = slot;
        } else {
            out.emplace_back(slot, slot);
        }
    }
    return out;
}

[[nodiscard]] inline auto is_kythira_name(const std::string& name) -> bool {
    return name.starts_with("kythira-");
}

}  // namespace redis_member_view_detail

/// Copy what clients need out of the engine (call on the bus thread).
/// A forgotten node is gone from the engine's table, so it is gone here.
[[nodiscard]] inline auto redis_member_view_of(const redis_cluster_member& m) -> redis_member_view {
    using namespace redis_member_view_detail;
    redis_member_view v;
    const auto& c = m.config();
    v._self = redis_bus_id_text(c._id);
    v._shard_id = redis_bus_id_text(c._shard_id);
    v._current_epoch = m.current_epoch();
    v._config_epoch = m.config_epoch();
    v._ok = m.cluster_ok();
    for (const auto& [slot, from] : m.importing()) {
        v._importing[slot] = redis_bus_id_text(from);
    }

    redis_member_view_node self;
    self._id = v._self;
    self._ip = c._ip;
    self._port = c._port;
    self._bus_port = c._bus_port;
    self._flags = redis_bus_node_flag::myself | redis_bus_node_flag::primary;
    self._config_epoch = m.config_epoch();
    self._connected = true;
    self._hostname = c._name;
    self._shard_id = v._shard_id;
    self._kythira = true;
    v._nodes.push_back(std::move(self));

    std::map<redis_bus_node_id, std::uint16_t> index;
    index[c._id] = 0;
    for (const auto& [id, n] : m.nodes()) {
        redis_member_view_node x;
        x._id = redis_bus_id_text(id);
        x._ip = n._ip;
        x._port = n._port;
        x._bus_port = n._bus_port;
        x._flags = n._flags;
        if (n.is(redis_bus_node_flag::replica) && n._replica_of != redis_bus_node_id{}) {
            x._primary = redis_bus_id_text(n._replica_of);
        }
        x._config_epoch = n._config_epoch;
        x._ping_sent_ms = n._ping_sent_ms;
        x._pong_received_ms = n._pong_received_ms;
        x._connected = n._link_since_ms != 0;
        x._hostname = n._hostname;
        x._shard_id = redis_bus_id_text(n._shard_id);
        x._offset = n._offset;
        x._kythira = is_kythira_name(n._human_name) || is_kythira_name(n._hostname);
        index[id] = static_cast<std::uint16_t>(v._nodes.size());
        v._nodes.push_back(std::move(x));
    }
    for (std::size_t s = 0; s < redis_bus_slots; ++s) {
        const auto owner = m.slot_owner(static_cast<std::uint16_t>(s));
        if (owner == redis_bus_node_id{}) {
            continue;
        }
        if (auto it = index.find(owner); it != index.end()) {
            v._owner[s] = it->second;
        }
    }
    for (std::size_t i = 0; i < v._nodes.size(); ++i) {
        v._nodes[i]._ranges = ranges_of(v._owner, static_cast<std::uint16_t>(i));
    }
    return v;
}

/// The flags field of a `CLUSTER NODES` line.
[[nodiscard]] inline auto redis_member_view_flags(std::uint16_t f) -> std::string {
    std::string out;
    const auto add = [&](std::uint16_t bit, const char* name) {
        if ((f & bit) != 0) {
            if (!out.empty()) {
                out += ',';
            }
            out += name;
        }
    };
    add(redis_bus_node_flag::myself, "myself");
    add(redis_bus_node_flag::primary, "master");
    add(redis_bus_node_flag::replica, "slave");
    add(redis_bus_node_flag::pfail, "fail?");
    add(redis_bus_node_flag::fail, "fail");
    add(redis_bus_node_flag::handshake, "handshake");
    add(redis_bus_node_flag::noaddr, "noaddr");
    add(redis_bus_node_flag::nofailover, "nofailover");
    return out.empty() ? std::string("noflags") : out;
}

/// `CLUSTER NODES`.
[[nodiscard]] inline auto redis_member_view_nodes_text(const redis_member_view& v) -> std::string {
    std::string out;
    for (const auto& n : v._nodes) {
        out += n._id;
        out += ' ';
        out += n._ip + ":" + std::to_string(n._port) + "@" + std::to_string(n._bus_port);
        if (!n._hostname.empty()) {
            out += "," + n._hostname;
        }
        out += ' ';
        out += redis_member_view_flags(n._flags);
        out += ' ';
        out += n._primary.empty() ? std::string("-") : n._primary;
        out += ' ' + std::to_string(n._ping_sent_ms) + ' ' + std::to_string(n._pong_received_ms) +
               ' ' + std::to_string(n._config_epoch) + ' ';
        out += n._connected ? "connected" : "disconnected";
        for (const auto& [first, last] : n._ranges) {
            out += ' ';
            out += first == last ? std::to_string(first)
                                 : std::to_string(first) + "-" + std::to_string(last);
        }
        if (n.is(redis_bus_node_flag::myself)) {
            for (const auto& [slot, from] : v._importing) {
                out += " [" + std::to_string(slot) + "-<-" + from + "]";
            }
        }
        out += '\n';
    }
    return out;
}

/// `CLUSTER INFO`.
[[nodiscard]] inline auto redis_member_view_info_text(const redis_member_view& v) -> std::string {
    std::size_t assigned = 0;
    std::size_t pfail = 0;
    std::size_t fail = 0;
    for (std::size_t s = 0; s < v._owner.size(); ++s) {
        const auto* n = v.owner_of(static_cast<std::uint16_t>(s));
        if (n == nullptr) {
            continue;
        }
        ++assigned;
        if (n->is(redis_bus_node_flag::fail)) {
            ++fail;
        } else if (n->is(redis_bus_node_flag::pfail)) {
            ++pfail;
        }
    }
    std::size_t size = 0;
    for (const auto& n : v._nodes) {
        if (n.is_primary() && !n._ranges.empty()) {
            ++size;
        }
    }
    const auto line = [](const char* k, auto value) {
        return std::string(k) + ":" + std::to_string(value) + "\r\n";
    };
    return std::string("cluster_state:") + (v._ok ? "ok" : "fail") + "\r\n" +
           line("cluster_slots_assigned", assigned) +
           line("cluster_slots_ok", assigned - pfail - fail) + line("cluster_slots_pfail", pfail) +
           line("cluster_slots_fail", fail) + line("cluster_known_nodes", v._nodes.size()) +
           line("cluster_size", size) + line("cluster_current_epoch", v._current_epoch) +
           line("cluster_my_epoch", v._config_epoch) + line("cluster_stats_messages_sent", 0) +
           line("cluster_stats_messages_received", 0) +
           line("total_cluster_links_buffer_limit_exceeded", 0);
}

/// `CLUSTER SLOTS` rows: a range and the nodes serving it (owner first,
/// then its replicas that are not `FAIL`), as indexes into `_nodes`.
struct redis_member_view_slot_row {
    std::uint16_t _first = 0;
    std::uint16_t _last = 0;
    std::vector<std::size_t> _nodes;
};

[[nodiscard]] inline auto redis_member_view_slots(const redis_member_view& v)
    -> std::vector<redis_member_view_slot_row> {
    std::vector<redis_member_view_slot_row> out;
    std::size_t s = 0;
    while (s < v._owner.size()) {
        const auto who = v._owner[s];
        std::size_t e = s;
        while (e + 1 < v._owner.size() && v._owner[e + 1] == who) {
            ++e;
        }
        if (who != redis_member_view::k_unowned) {
            redis_member_view_slot_row row{static_cast<std::uint16_t>(s),
                                           static_cast<std::uint16_t>(e),
                                           {static_cast<std::size_t>(who)}};
            for (auto r : v.replicas_of(who)) {
                if (!v._nodes[r].is(redis_bus_node_flag::fail)) {
                    row._nodes.push_back(r);
                }
            }
            out.push_back(std::move(row));
        }
        s = e + 1;
    }
    return out;
}

/// `CLUSTER SHARDS`: each primary (slots or none, as Redis lists them)
/// and its replicas, as indexes into `_nodes`.
[[nodiscard]] inline auto redis_member_view_shards(const redis_member_view& v)
    -> std::vector<std::vector<std::size_t>> {
    std::vector<std::vector<std::size_t>> out;
    for (std::size_t i = 0; i < v._nodes.size(); ++i) {
        const auto& n = v._nodes[i];
        if (!n.is_primary() || n.is(redis_bus_node_flag::handshake) ||
            n.is(redis_bus_node_flag::noaddr)) {
            continue;
        }
        std::vector<std::size_t> shard{i};
        for (auto r : v.replicas_of(i)) {
            shard.push_back(r);
        }
        out.push_back(std::move(shard));
    }
    return out;
}

/// `health` of a node in `CLUSTER SHARDS`.
[[nodiscard]] inline auto redis_member_view_health(const redis_member_view_node& n) -> std::string {
    return n.is(redis_bus_node_flag::fail) || n.is(redis_bus_node_flag::pfail) ? "failed"
                                                                               : "online";
}

/// A keyed command's reply, as a member's cluster client gets it.
///
/// Kythira answers a command that could not reach its shard for a moment
/// (no leader elected yet, a data node that did not answer in time, a
/// route that changed under it) with `-ERR <why>, retry`. A Redis Cluster
/// client knows no such convention: redis-py raises a plain
/// `ResponseError` and go-redis returns it, so the application sees the
/// failure. A Redis node in the same state (its slot's primary failed and
/// no replica took over yet) answers `-CLUSTERDOWN`, which every cluster
/// client retries after refreshing its slot map: redis-py up to its
/// retry count with a pause each time, go-redis up to its redirect limit
/// with back-off. So a member's client gets the retry error as
/// `-CLUSTERDOWN <why>, retry`, with the same text after the code.
///
/// As with a socket timeout, which these clients also retry, a write that
/// timed out on its way to the shard may still commit, so a retried
/// command may apply twice; the retry error has always carried that.
///
/// Only a whole reply that is one `-ERR ..., retry` error changes: an
/// array (EXEC's, say) or any other error passes through.
[[nodiscard]] inline auto redis_member_client_reply(std::string reply) -> std::string {
    constexpr std::string_view err = "-ERR ";
    constexpr std::string_view retry = ", retry\r\n";
    if (!reply.starts_with(err) || !reply.ends_with(retry) ||
        reply.find("\r\n") != reply.size() - 2) {
        return reply;
    }
    return "-CLUSTERDOWN " + reply.substr(err.size());
}

}  // namespace kythira
