// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file redis_cluster_member.hpp
/// @brief A Kythira member's side of the Redis Cluster bus: the node
///        table, gossip, failure detection, `FAIL`, `UPDATE`, epochs and
///        failover votes (.kiro/specs/redis-migration-tooling/ task 13;
///        Requirements 15.1, 15.3; design Component 8 "Members").
///
/// This is the protocol engine with no I/O: the bus service
/// (`redis_cluster_member_service.hpp`) owns the sockets and calls in with
/// each frame, link change and timer tick, and sends what comes back. A
/// test drives it directly.
///
/// The rules are the published Redis Cluster specification's, as the
/// pinned versions behave (checked against them, not their source):
///
/// - **Links.** The member keeps one outbound link to every node it knows
///   (`wanted_links`) and answers `PING`/`MEET` on any inbound link with a
///   `PONG` on the same link. A node is known from its own `MEET`/`PING`
///   header, or from gossip, which starts a handshake: the member dials
///   the gossiped address and pings; the node's `PONG` confirms it.
/// - **Pings.** Every second the member pings the node with the oldest
///   `PONG` among five picked at random; every tick it pings any node
///   whose last `PONG` is older than half the node timeout. Each ping
///   gossips about a tenth of the other nodes (at least three) and every
///   node it holds as `PFAIL`, and carries the hostname, human nodename
///   and shard id extensions (and, toward Redis 8, the cluster's internal
///   secret as the nodes advertise it).
/// - **Failure detection.** A ping unanswered for the node timeout marks
///   the node `PFAIL`; a link that has carried no `PONG` for half the node
///   timeout after a ping is dropped and redialled. Gossip from a primary
///   that names a node `PFAIL` or `FAIL` is a failure report, kept for two
///   node timeouts; with reports from a majority of the primaries that
///   own slots (this member counting as one, as a primary does) a `PFAIL`
///   node becomes `FAIL` and the member broadcasts `FAIL`. A `FAIL` is
///   cleared when the node answers again and it is a replica or a primary
///   without slots, or after two node timeouts for a primary with slots
///   that no replica took over.
/// - **Configuration.** A primary's header claims its slots under its
///   config epoch; a slot moves to the claimant when its epoch is higher
///   than the owner's, and a claimant with a lower epoch is sent `UPDATE`
///   about the owner. `UPDATE` itself reassigns slots the same way. The
///   current epoch follows the highest seen. Two primaries with the same
///   config epoch: the one with the larger node id takes a new epoch.
/// - **Votes.** A `FAILOVER_AUTH_REQUEST` from a replica is granted when
///   this member owns slots, the request's current epoch is the member's,
///   the member has not voted in this epoch, the replica's primary is
///   `FAIL` (or the request asks for a forced acknowledgement), no replica
///   of that primary got this member's vote within two node timeouts, and
///   no slot the replica claims belongs to a node with a higher config
///   epoch than the request's. `vote_guard` records the vote before the
///   `ACK` is sent, so a gateway taking the member over cannot vote twice
///   in an epoch (M4: the record is in the catalog).
///
/// A Kythira member is always a primary and never starts a failover: it
/// has no Redis replicas (design M4).

#include <kythira/redis/redis_cluster_bus.hpp>

#include <algorithm>
#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <random>
#include <string>
#include <utility>
#include <vector>

namespace kythira {

struct redis_member_config {
    redis_bus_node_id _id{};
    std::string _ip;  ///< announced; empty lets each node use the link's address
    std::uint16_t _port = 0;
    std::uint16_t _bus_port = 0;
    std::uint16_t _secondary_port = 0;
    /// The hostname and human nodename extensions: `kythira-<n>`
    /// (Requirement 15.7), so operators can tell members from Redis nodes.
    std::string _name;
    redis_bus_node_id _shard_id{};
    /// Redis's `cluster-node-timeout`, which the join reads from the seed.
    std::uint64_t _node_timeout_ms = 15000;
    redis_bus_dialect _dialect;
};

/// A node the member knew, as a new lease holder needs it to rejoin.
struct redis_member_peer {
    redis_bus_node_id _id{};
    std::string _ip;
    std::uint16_t _port = 0;
    std::uint16_t _bus_port = 0;

    auto operator==(const redis_member_peer&) const -> bool = default;
};

/// What a lease holder records so another gateway can take the member
/// over (task 13b): its epochs, its slots and the nodes it knew. The
/// node table is rebuilt from the peers' own pings; only this member's
/// state has no other source.
struct redis_member_snapshot {
    std::uint64_t _current_epoch = 0;
    std::uint64_t _config_epoch = 0;
    std::uint64_t _last_vote_epoch = 0;
    redis_bus_slot_bitmap _slots{};
    std::vector<redis_member_peer> _peers;

    auto operator==(const redis_member_snapshot&) const -> bool = default;
};

/// One node as this member sees it.
struct redis_member_node {
    redis_bus_node_id _id{};
    std::string _ip;
    std::uint16_t _port = 0;
    std::uint16_t _bus_port = 0;
    std::uint16_t _secondary_port = 0;
    std::uint16_t _flags = 0;  ///< primary/replica, pfail, fail, handshake, noaddr
    redis_bus_node_id _replica_of{};
    std::uint64_t _config_epoch = 0;
    redis_bus_slot_bitmap _slots{};
    std::uint64_t _ping_sent_ms = 0;  ///< 0: no ping in flight
    std::uint64_t _pong_received_ms = 0;
    std::uint64_t _fail_time_ms = 0;
    std::uint64_t _voted_time_ms = 0;  ///< last vote for a replica of this primary
    std::uint64_t _link_since_ms = 0;  ///< 0: no outbound link
    std::uint64_t _added_ms = 0;
    std::string _hostname;
    std::string _human_name;
    redis_bus_node_id _shard_id{};
    std::uint64_t _offset = 0;
    /// Reporter -> when it last said this node is failing.
    std::map<redis_bus_node_id, std::uint64_t> _fail_reports;

    [[nodiscard]] auto is(std::uint16_t f) const -> bool { return (_flags & f) != 0; }
    [[nodiscard]] auto is_primary() const -> bool { return is(redis_bus_node_flag::primary); }
    [[nodiscard]] auto slot_count() const -> std::size_t {
        std::size_t n = 0;
        for (auto b : _slots) {
            n += static_cast<std::size_t>(std::popcount(b));
        }
        return n;
    }
};

/// What the engine wants done after a call.
struct redis_member_actions {
    /// Frames for the link the input came on (a `PONG` to a `PING`).
    std::vector<std::string> _reply;
    /// Frames for the outbound link to a node (dialled first if down).
    std::vector<std::pair<redis_bus_node_id, std::string>> _send;
    /// Outbound links to drop (and redial later).
    std::vector<redis_bus_node_id> _reset;
    /// What happened, for the log.
    std::vector<std::string> _events;
    /// `PUBLISH` / `PUBLISHSHARD` messages from the cluster.
    std::vector<std::pair<bool, redis_bus_publish>> _published;

    void merge(redis_member_actions&& o) {
        auto move_all = [](auto& to, auto& from) {
            to.insert(to.end(), std::make_move_iterator(from.begin()),
                      std::make_move_iterator(from.end()));
        };
        move_all(_reply, o._reply);
        move_all(_send, o._send);
        move_all(_reset, o._reset);
        move_all(_events, o._events);
        move_all(_published, o._published);
    }
};

/// Called before a vote is sent: `epoch` the election's, `primary` the
/// failed primary. Returns false if this member (on any gateway) already
/// voted in `epoch`, which refuses the vote. The default allows every
/// vote; the gateway's guard writes the catalog.
using redis_member_vote_guard =
    std::function<bool(std::uint64_t epoch, const redis_bus_node_id& primary)>;

class redis_cluster_member {
public:
    explicit redis_cluster_member(redis_member_config config, std::uint64_t seed = 0x6b79)
        : _config(std::move(config)), _rng(seed) {}

    void set_vote_guard(redis_member_vote_guard g) { _vote_guard = std::move(g); }

    [[nodiscard]] auto config() const -> const redis_member_config& { return _config; }
    [[nodiscard]] auto nodes() const -> const std::map<redis_bus_node_id, redis_member_node>& {
        return _nodes;
    }
    [[nodiscard]] auto node(const redis_bus_node_id& id) const -> const redis_member_node* {
        const auto it = _nodes.find(id);
        return it == _nodes.end() ? nullptr : &it->second;
    }
    [[nodiscard]] auto current_epoch() const -> std::uint64_t { return _current_epoch; }
    [[nodiscard]] auto config_epoch() const -> std::uint64_t { return _config_epoch; }
    [[nodiscard]] auto last_vote_epoch() const -> std::uint64_t { return _last_vote_epoch; }
    [[nodiscard]] auto slots() const -> const redis_bus_slot_bitmap& { return _slots; }
    /// The owner of every slot as this member sees it (zero id: unowned).
    [[nodiscard]] auto slot_owner(std::uint16_t slot) const -> redis_bus_node_id {
        return slot < redis_bus_slots ? _owner[slot] : redis_bus_node_id{};
    }

    /// Restore state a previous lease holder recorded (task 13b).
    void restore(std::uint64_t current_epoch, std::uint64_t config_epoch,
                 std::uint64_t last_vote_epoch) {
        _current_epoch = std::max(_current_epoch, current_epoch);
        _config_epoch = std::max(_config_epoch, config_epoch);
        _last_vote_epoch = std::max(_last_vote_epoch, last_vote_epoch);
    }

    /// This member's own state, for the member record.
    [[nodiscard]] auto snapshot() const -> redis_member_snapshot {
        redis_member_snapshot out;
        out._current_epoch = _current_epoch;
        out._config_epoch = _config_epoch;
        out._last_vote_epoch = _last_vote_epoch;
        out._slots = _slots;
        for (const auto& [id, n] : _nodes) {
            if (!n.is(redis_bus_node_flag::handshake) && !n.is(redis_bus_node_flag::noaddr) &&
                !n._ip.empty() && n._bus_port != 0) {
                out._peers.push_back({id, n._ip, n._port, n._bus_port});
            }
        }
        return out;
    }

    /// Take the member over from a previous lease holder: its epochs and
    /// slots, and its peers as known nodes. The first frame to each peer
    /// is a `PING` (not `MEET`: the node knows this id), and a node that
    /// gets a `PING` from a known node at a new address takes the new
    /// address (Redis and Valkey both do, on a `PING` only), so the member
    /// moves between gateways without leaving the cluster. The peers
    /// count as just answered, so none is `PFAIL` before it can answer.
    void restore(const redis_member_snapshot& s, std::uint64_t now) {
        restore(s._current_epoch, s._config_epoch, s._last_vote_epoch);
        for (std::uint16_t slot = 0; slot < redis_bus_slots; ++slot) {
            if (redis_bus_slot_owned(s._slots, slot)) {
                set_owner(slot, _config._id);
            }
        }
        for (const auto& p : s._peers) {
            if (p._id == _config._id || _nodes.contains(p._id)) {
                continue;
            }
            redis_member_node n;
            n._id = p._id;
            n._ip = p._ip;
            n._port = p._port;
            n._bus_port = p._bus_port;
            n._flags = redis_bus_node_flag::primary;
            n._added_ms = now;
            n._pong_received_ms = now;
            _nodes[p._id] = std::move(n);
        }
    }

    /// Take `slots` under a new config epoch (the end of a slot import,
    /// `CLUSTER SETSLOT ... NODE` with an epoch bump; task 14). Returns the
    /// new config epoch.
    auto claim_slots(const std::vector<std::uint16_t>& slots) -> std::uint64_t {
        _current_epoch += 1;
        _config_epoch = _current_epoch;
        for (auto s : slots) {
            if (s < redis_bus_slots) {
                set_owner(s, _config._id);
            }
        }
        return _config_epoch;
    }

    /// Mark `slot` as being imported from `from` (`CLUSTER SETSLOT ...
    /// IMPORTING` on the member; task 14): clients that were sent here by
    /// `-ASK` are served for it. `from` zero clears the mark.
    void set_importing(std::uint16_t slot, const redis_bus_node_id& from) {
        if (slot >= redis_bus_slots) {
            return;
        }
        if (from == redis_bus_node_id{}) {
            _importing.erase(slot);
        } else {
            _importing[slot] = from;
        }
    }
    /// Slots being imported, and the node each comes from.
    [[nodiscard]] auto importing() const -> const std::map<std::uint16_t, redis_bus_node_id>& {
        return _importing;
    }

    /// Take `slot` at the end of its import: the mark goes and the slot is
    /// claimed under a new config epoch. Returns the epoch.
    auto finish_import(std::uint16_t slot) -> std::uint64_t {
        _importing.erase(slot);
        return claim_slots({slot});
    }

    /// Take several slots at the end of one import step, under one new
    /// config epoch. Returns the epoch.
    auto finish_imports(const std::vector<std::uint16_t>& slots) -> std::uint64_t {
        for (auto s : slots) {
            _importing.erase(s);
        }
        return claim_slots(slots);
    }

    /// Give `slot` up to `to` (the end of a slot export).
    void release_slot(std::uint16_t slot, const redis_bus_node_id& to) {
        if (slot < redis_bus_slots && _owner[slot] == _config._id) {
            set_owner(slot, to);
        }
    }

    /// Introduce this member to a node at `ip`: dial its bus port and
    /// send `MEET` (`KYTHIRA.CLUSTER JOIN`). The node is known by address
    /// until its `PONG` names it.
    auto meet(const std::string& ip, std::uint16_t port, std::uint16_t bus_port, std::uint64_t now)
        -> redis_bus_node_id {
        redis_member_node n;
        n._id = handshake_id();
        n._ip = ip;
        n._port = port;
        n._bus_port = bus_port;
        n._flags = redis_bus_node_flag::handshake | redis_bus_node_flag::meet;
        n._added_ms = now;
        _nodes[n._id] = n;
        return n._id;
    }

    /// Nodes there should be an outbound link to, with their bus address.
    [[nodiscard]] auto wanted_links() const
        -> std::vector<std::tuple<redis_bus_node_id, std::string, std::uint16_t>> {
        std::vector<std::tuple<redis_bus_node_id, std::string, std::uint16_t>> out;
        for (const auto& [id, n] : _nodes) {
            if (!n.is(redis_bus_node_flag::noaddr) && !n._ip.empty() && n._bus_port != 0) {
                out.emplace_back(id, n._ip, n._bus_port);
            }
        }
        return out;
    }

    /// The outbound link to `id` is connected: the first frame on it.
    auto on_link_up(const redis_bus_node_id& id, std::uint64_t now) -> redis_member_actions {
        redis_member_actions a;
        auto it = _nodes.find(id);
        if (it == _nodes.end()) {
            return a;
        }
        auto& n = it->second;
        n._link_since_ms = now;
        const auto type =
            n.is(redis_bus_node_flag::meet) ? redis_bus_type::meet : redis_bus_type::ping;
        n._flags = static_cast<std::uint16_t>(n._flags & ~redis_bus_node_flag::meet);
        n._ping_sent_ms = now;
        a._send.emplace_back(id, ping_frame(type, &n));
        return a;
    }

    void on_link_down(const redis_bus_node_id& id) {
        if (auto it = _nodes.find(id); it != _nodes.end()) {
            it->second._link_since_ms = 0;
        }
    }

    /// A frame arrived. `outbound` is the node whose outbound link carried
    /// it (a `PONG`, `FAILOVER_AUTH_ACK`), or nothing for an inbound link;
    /// `peer_ip` is the link's remote address.
    auto on_message(const redis_bus_message& m, const std::optional<redis_bus_node_id>& outbound,
                    const std::string& peer_ip, std::uint64_t now) -> redis_member_actions {
        redis_member_actions a;
        if (m._light) {
            if (const auto* p = std::get_if<redis_bus_publish>(&m._payload)) {
                a._published.emplace_back(m.type() == redis_bus_type::publishshard, *p);
            }
            return a;
        }
        const auto& h = m._header;
        const auto type = m.type();
        if (h._sender == _config._id) {
            return a;  // our own frame looped back, or a node id clash
        }
        // Pub/sub does not depend on the view: deliver it from any sender.
        if (type == redis_bus_type::publish || type == redis_bus_type::publishshard) {
            a._published.emplace_back(type == redis_bus_type::publishshard,
                                      std::get<redis_bus_publish>(m._payload));
        }
        _current_epoch = std::max(_current_epoch, h._current_epoch);
        redis_member_node* sender = find(h._sender);
        const bool pingish = type == redis_bus_type::ping || type == redis_bus_type::meet;

        // A PONG on an outbound link to a handshake entry names the node.
        if (outbound && type == redis_bus_type::pong) {
            auto it = _nodes.find(*outbound);
            if (it != _nodes.end() && it->second.is(redis_bus_node_flag::handshake)) {
                auto n = it->second;
                _nodes.erase(it);
                a._reset.push_back(*outbound);
                if (sender == nullptr) {
                    n._id = h._sender;
                    n._flags = 0;
                    _nodes[n._id] = n;
                    sender = &_nodes[n._id];
                    a._events.push_back("node " + redis_bus_id_text(n._id) + " at " + n._ip +
                                        " joined the view");
                }
            }
        }
        // MEET from a node this member does not know: take its header's word,
        // and dial it back.
        if (sender == nullptr && type == redis_bus_type::meet) {
            redis_member_node n;
            n._id = h._sender;
            n._added_ms = now;
            _nodes[n._id] = n;
            sender = &_nodes[n._id];
            a._events.push_back("met by " + redis_bus_id_text(n._id));
        }
        if (sender != nullptr) {
            update_from_header(*sender, h, peer_ip, now);
        }
        if (pingish) {
            a._reply.push_back(ping_frame(redis_bus_type::pong, sender));
        }
        if (sender == nullptr) {
            return a;  // nodes not in the view are only answered
        }

        if (type == redis_bus_type::pong && outbound && *outbound == sender->_id) {
            sender->_pong_received_ms = now;
            sender->_ping_sent_ms = 0;
            clear_failure_if_needed(*sender, now, a);
        }
        if (type == redis_bus_type::ping || type == redis_bus_type::pong ||
            type == redis_bus_type::meet) {
            sender->_flags = static_cast<std::uint16_t>(
                (sender->_flags & (redis_bus_node_flag::pfail | redis_bus_node_flag::fail)) |
                (h._flags & (redis_bus_node_flag::primary | redis_bus_node_flag::replica |
                             redis_bus_node_flag::nofailover)));
            sender->_replica_of = h._replica_of;
            const auto& p = std::get<redis_bus_ping>(m._payload);
            read_extensions(*sender, p);
            process_gossip(*sender, p, now, a);
        }
        if (sender->is_primary()) {
            claim_from(*sender, h._config_epoch, h._slots, a);
        }
        switch (type) {
            case redis_bus_type::fail: {
                const auto& f = std::get<redis_bus_fail>(m._payload);
                if (auto* n = find(f._node);
                    n != nullptr && f._node != _config._id && !n->is(redis_bus_node_flag::fail)) {
                    n->_flags = static_cast<std::uint16_t>((n->_flags | redis_bus_node_flag::fail) &
                                                           ~redis_bus_node_flag::pfail);
                    n->_fail_time_ms = now;
                    a._events.push_back(redis_bus_id_text(sender->_id) + " says " +
                                        redis_bus_id_text(f._node) + " failed");
                }
                break;
            }
            case redis_bus_type::update: {
                const auto& u = std::get<redis_bus_update>(m._payload);
                if (auto* n = find(u._node); n != nullptr && u._node != _config._id) {
                    claim_from(*n, u._config_epoch, u._slots, a);
                }
                break;
            }
            case redis_bus_type::failover_auth_request:
                maybe_vote(*sender, h, now, a);
                break;
            default:
                break;
        }
        return a;
    }

    /// Timers; call every 100 ms or so.
    auto tick(std::uint64_t now) -> redis_member_actions {
        redis_member_actions a;
        const auto timeout = _config._node_timeout_ms;
        // Handshakes that never answered.
        for (auto it = _nodes.begin(); it != _nodes.end();) {
            const auto& n = it->second;
            if (n.is(redis_bus_node_flag::handshake) &&
                now - n._added_ms > std::max<std::uint64_t>(timeout, 1000)) {
                a._reset.push_back(it->first);
                a._events.push_back("handshake with " + n._ip + " timed out");
                it = _nodes.erase(it);
            } else {
                ++it;
            }
        }
        // Once a second, ping the stalest of five random nodes.
        if (now - _last_random_ping_ms >= 1000) {
            _last_random_ping_ms = now;
            std::vector<redis_bus_node_id> candidates;
            for (const auto& [id, n] : _nodes) {
                if (n._link_since_ms != 0 && n._ping_sent_ms == 0 &&
                    !n.is(redis_bus_node_flag::handshake)) {
                    candidates.push_back(id);
                }
            }
            std::shuffle(candidates.begin(), candidates.end(), _rng);
            candidates.resize(std::min<std::size_t>(candidates.size(), 5));
            const redis_member_node* stalest = nullptr;
            for (const auto& id : candidates) {
                const auto& n = _nodes.at(id);
                if (stalest == nullptr || n._pong_received_ms < stalest->_pong_received_ms) {
                    stalest = &n;
                }
            }
            if (stalest != nullptr) {
                send_ping(_nodes.at(stalest->_id), now, a);
            }
        }
        for (auto& [id, n] : _nodes) {
            if (n.is(redis_bus_node_flag::handshake)) {
                continue;
            }
            // A link that carried a ping but no PONG for half the timeout is
            // redialled (the node may only have lost this connection).
            if (n._link_since_ms != 0 && now - n._link_since_ms > timeout && n._ping_sent_ms != 0 &&
                now - n._ping_sent_ms > timeout / 2) {
                a._reset.push_back(id);
                n._link_since_ms = 0;
            }
            if (n._link_since_ms != 0 && n._ping_sent_ms == 0 &&
                now - n._pong_received_ms > timeout / 2) {
                send_ping(n, now, a);
            }
            const auto waited =
                n._ping_sent_ms != 0
                    ? now - n._ping_sent_ms
                    : (n._link_since_ms == 0 && n._pong_received_ms != 0 ? now - n._pong_received_ms
                                                                         : 0);
            if (waited > timeout && !n.is(redis_bus_node_flag::pfail) &&
                !n.is(redis_bus_node_flag::fail)) {
                n._flags |= redis_bus_node_flag::pfail;
                a._events.push_back(redis_bus_id_text(id) + " is not answering (PFAIL)");
            }
        }
        return a;
    }

    /// The cluster is "ok" when every slot has an owner that is not `FAIL`.
    [[nodiscard]] auto cluster_ok() const -> bool {
        for (std::size_t s = 0; s < redis_bus_slots; ++s) {
            const auto& owner = _owner[s];
            if (owner == redis_bus_node_id{}) {
                return false;
            }
            if (owner == _config._id) {
                continue;
            }
            const auto* n = node(owner);
            if (n == nullptr || n->is(redis_bus_node_flag::fail)) {
                return false;
            }
        }
        return true;
    }

    /// The internal secret extension to echo toward Redis 8: the smallest
    /// any node advertised.
    [[nodiscard]] auto internal_secret() const -> const std::optional<std::array<char, 40>>& {
        return _internal_secret;
    }

    /// A frame of `type` from this member, gossiping toward `to` (may be
    /// null). Public so tests and the service can build `MEET`s.
    [[nodiscard]] auto ping_frame(redis_bus_type type, const redis_member_node* to) -> std::string {
        redis_bus_message m;
        m._type = static_cast<std::uint16_t>(type);
        m._header = own_header();
        redis_bus_ping p;
        // Gossip: a tenth of the nodes (at least 3), then every PFAIL node.
        std::vector<const redis_member_node*> fresh;
        for (const auto& [id, n] : _nodes) {
            if ((to != nullptr && id == to->_id) ||
                n.is(redis_bus_node_flag::handshake | redis_bus_node_flag::noaddr) ||
                n.is(redis_bus_node_flag::pfail)) {
                continue;
            }
            if (n._link_since_ms == 0 && n.slot_count() == 0) {
                continue;
            }
            fresh.push_back(&n);
        }
        std::shuffle(fresh.begin(), fresh.end(), _rng);
        const auto wanted =
            std::min(fresh.size(), std::max<std::size_t>(3, (_nodes.size() + 1) / 10));
        fresh.resize(wanted);
        for (const auto& [id, n] : _nodes) {
            if (n.is(redis_bus_node_flag::pfail) && !n.is(redis_bus_node_flag::handshake)) {
                fresh.push_back(&n);
            }
        }
        for (const auto* n : fresh) {
            redis_bus_gossip g;
            g._node = n->_id;
            g._ping_sent = static_cast<std::uint32_t>(n->_ping_sent_ms / 1000);
            g._pong_received = static_cast<std::uint32_t>(n->_pong_received_ms / 1000);
            g._ip = n->_ip;
            g._port = n->_port;
            g._bus_port = n->_bus_port;
            g._secondary_port = n->_secondary_port;
            g._flags = n->_flags;
            p._gossip.push_back(std::move(g));
        }
        if (!_config._name.empty()) {
            p._extensions.emplace_back(redis_bus_ext_hostname{_config._name});
            p._extensions.emplace_back(redis_bus_ext_human_nodename{_config._name});
        }
        p._extensions.emplace_back(redis_bus_ext_shard_id{_config._shard_id});
        if (_config._dialect.reads_internal_secret() && _internal_secret) {
            p._extensions.emplace_back(redis_bus_ext_internal_secret{*_internal_secret});
        }
        m._payload = std::move(p);
        return redis_bus_encode(m);
    }

    [[nodiscard]] auto fail_frame(const redis_bus_node_id& failed) const -> std::string {
        redis_bus_message m;
        m._type = static_cast<std::uint16_t>(redis_bus_type::fail);
        m._header = own_header();
        m._payload = redis_bus_fail{failed};
        return redis_bus_encode(m);
    }

private:
    [[nodiscard]] auto own_header() const -> redis_bus_header {
        redis_bus_header h;
        h._port = _config._port;
        h._current_epoch = _current_epoch;
        h._config_epoch = _config_epoch;
        h._sender = _config._id;
        h._slots = _slots;
        h._ip = _config._ip;
        h._secondary_port = _config._secondary_port;
        h._bus_port = _config._bus_port;
        // Never the light-header bits: the member reads light frames but
        // does not ask for them.
        h._flags = redis_bus_node_flag::primary | redis_bus_node_flag::myself;
        if (_config._dialect._flavour == redis_bus_flavour::valkey &&
            _config._dialect.at_least(9, 0)) {
            h._flags |= redis_bus_node_flag::extensions_supported;
        }
        h._state = cluster_ok() ? 0 : 1;
        h._message_flags[0] = redis_bus_message_flag::ext_data;
        return h;
    }

    auto find(const redis_bus_node_id& id) -> redis_member_node* {
        const auto it = _nodes.find(id);
        return it == _nodes.end() ? nullptr : &it->second;
    }

    auto handshake_id() -> redis_bus_node_id {
        static constexpr char hex[] = "0123456789abcdef";
        redis_bus_node_id id{};
        for (auto& c : id) {
            c = hex[_rng() % 16];
        }
        return id;
    }

    void send_ping(redis_member_node& n, std::uint64_t now, redis_member_actions& a) {
        n._ping_sent_ms = now;
        a._send.emplace_back(n._id, ping_frame(redis_bus_type::ping, &n));
    }

    void update_from_header(redis_member_node& n, const redis_bus_header& h,
                            const std::string& peer_ip, std::uint64_t /*now*/) {
        // The node's own word on its address: announced, or the link's.
        n._ip = h._ip.empty() ? peer_ip : h._ip;
        n._port = h._port;
        n._bus_port = h._bus_port;
        n._secondary_port = h._secondary_port;
        n._offset = h._offset;
        if (h._config_epoch > n._config_epoch) {
            n._config_epoch = h._config_epoch;
        }
        // Epoch collision between two primaries: the larger id moves on.
        if (n.is_primary() && h._config_epoch == _config_epoch && _config_epoch != 0 &&
            n._id < _config._id) {
            _current_epoch += 1;
            _config_epoch = _current_epoch;
        }
    }

    void read_extensions(redis_member_node& n, const redis_bus_ping& p) {
        for (const auto& e : p._extensions) {
            if (const auto* x = std::get_if<redis_bus_ext_hostname>(&e)) {
                n._hostname = x->_name;
            } else if (const auto* y = std::get_if<redis_bus_ext_human_nodename>(&e)) {
                n._human_name = y->_name;
            } else if (const auto* z = std::get_if<redis_bus_ext_shard_id>(&e)) {
                n._shard_id = z->_shard;
            } else if (const auto* s = std::get_if<redis_bus_ext_internal_secret>(&e)) {
                if (!_internal_secret || s->_secret < *_internal_secret) {
                    _internal_secret = s->_secret;
                }
            }
        }
    }

    void process_gossip(redis_member_node& sender, const redis_bus_ping& p, std::uint64_t now,
                        redis_member_actions& a) {
        for (const auto& g : p._gossip) {
            if (g._node == _config._id) {
                continue;
            }
            auto* n = find(g._node);
            if (n == nullptr) {
                if ((g._flags & (redis_bus_node_flag::noaddr | redis_bus_node_flag::handshake)) ==
                        0 &&
                    !forgotten(g._node, now)) {
                    // Known by gossip only: dial and ping it; its PONG adds it
                    // under its own word.
                    redis_member_node h;
                    h._id = handshake_id();
                    h._ip = g._ip.empty() ? sender._ip : g._ip;
                    h._port = g._port;
                    h._bus_port = g._bus_port;
                    h._flags = redis_bus_node_flag::handshake;
                    h._added_ms = now;
                    bool dialling = false;
                    for (const auto& [id, other] : _nodes) {
                        dialling =
                            dialling || (other.is(redis_bus_node_flag::handshake) &&
                                         other._ip == h._ip && other._bus_port == h._bus_port);
                    }
                    if (!dialling) {
                        _nodes[h._id] = h;
                    }
                }
                continue;
            }
            if (sender.is_primary() && sender._id != g._node) {
                const bool failing =
                    (g._flags & (redis_bus_node_flag::pfail | redis_bus_node_flag::fail)) != 0;
                if (failing) {
                    n->_fail_reports[sender._id] = now;
                    mark_failing_if_needed(*n, now, a);
                } else {
                    n->_fail_reports.erase(sender._id);
                }
            }
            // A fresher PONG another node saw counts, while this member has
            // no ping in flight and no report against the node.
            const std::uint64_t pong = static_cast<std::uint64_t>(g._pong_received) * 1000;
            if (!n->is(redis_bus_node_flag::pfail | redis_bus_node_flag::fail) &&
                n->_ping_sent_ms == 0 && n->_fail_reports.empty() && pong <= now + 500 &&
                pong > n->_pong_received_ms) {
                n->_pong_received_ms = pong;
            }
        }
    }

    void mark_failing_if_needed(redis_member_node& n, std::uint64_t now, redis_member_actions& a) {
        const auto validity = _config._node_timeout_ms * 2;
        for (auto it = n._fail_reports.begin(); it != n._fail_reports.end();) {
            it = now - it->second > validity ? n._fail_reports.erase(it) : std::next(it);
        }
        if (!n.is(redis_bus_node_flag::pfail) || n.is(redis_bus_node_flag::fail)) {
            return;
        }
        std::size_t voters = 0;
        std::size_t reports = 1;  // this member, a primary
        for (const auto& [id, other] : _nodes) {
            if (other.is_primary() && other.slot_count() > 0) {
                ++voters;
            }
        }
        if (slot_count() > 0) {
            ++voters;
        }
        for (const auto& [reporter, when] : n._fail_reports) {
            const auto* r = node(reporter);
            if (r != nullptr && r->is_primary()) {
                ++reports;
            }
        }
        if (reports < voters / 2 + 1) {
            return;
        }
        n._flags = static_cast<std::uint16_t>((n._flags | redis_bus_node_flag::fail) &
                                              ~redis_bus_node_flag::pfail);
        n._fail_time_ms = now;
        a._events.push_back(redis_bus_id_text(n._id) + " marked FAIL");
        const auto frame = fail_frame(n._id);
        for (const auto& [id, other] : _nodes) {
            if (!other.is(redis_bus_node_flag::handshake)) {
                a._send.emplace_back(id, frame);
            }
        }
    }

    void clear_failure_if_needed(redis_member_node& n, std::uint64_t now, redis_member_actions& a) {
        n._flags = static_cast<std::uint16_t>(n._flags & ~redis_bus_node_flag::pfail);
        if (!n.is(redis_bus_node_flag::fail)) {
            return;
        }
        const bool slotless_or_replica = !n.is_primary() || n.slot_count() == 0;
        if (slotless_or_replica || now - n._fail_time_ms > 2 * _config._node_timeout_ms) {
            n._flags = static_cast<std::uint16_t>(n._flags & ~redis_bus_node_flag::fail);
            a._events.push_back(redis_bus_id_text(n._id) + " is reachable again: FAIL cleared");
        }
    }

    [[nodiscard]] auto slot_count() const -> std::size_t {
        std::size_t n = 0;
        for (auto b : _slots) {
            n += static_cast<std::size_t>(std::popcount(b));
        }
        return n;
    }

    void set_owner(std::uint16_t s, const redis_bus_node_id& to) {
        const auto& from = _owner[s];
        if (from == _config._id) {
            redis_bus_set_slot(_slots, s, false);
        } else if (auto* n = find(from); n != nullptr) {
            redis_bus_set_slot(n->_slots, s, false);
        }
        _owner[s] = to;
        if (to == _config._id) {
            redis_bus_set_slot(_slots, s, true);
        } else if (auto* n = find(to); n != nullptr) {
            redis_bus_set_slot(n->_slots, s, true);
        }
    }

    [[nodiscard]] auto epoch_of(const redis_bus_node_id& id) const -> std::uint64_t {
        if (id == _config._id) {
            return _config_epoch;
        }
        const auto* n = node(id);
        return n == nullptr ? 0 : n->_config_epoch;
    }

    /// `claimant` (a primary) says it owns `slots` under `epoch`.
    void claim_from(redis_member_node& claimant, std::uint64_t epoch,
                    const redis_bus_slot_bitmap& slots, redis_member_actions& a) {
        std::optional<redis_bus_node_id> newer_owner;
        for (std::uint16_t s = 0; s < redis_bus_slots; ++s) {
            const bool claims = redis_bus_slot_owned(slots, s);
            const auto& owner = _owner[s];
            if (!claims) {
                // A node that stops claiming a slot no longer holds it.
                if (owner == claimant._id && epoch >= claimant._config_epoch) {
                    // Keep the owner until someone else claims it: Redis
                    // nodes do the same (a slot is reassigned, not freed).
                }
                continue;
            }
            if (owner == claimant._id) {
                continue;
            }
            const bool unowned = owner == redis_bus_node_id{};
            if (unowned || epoch_of(owner) < epoch) {
                if (owner == _config._id) {
                    a._events.push_back("slot " + std::to_string(s) + " taken by " +
                                        redis_bus_id_text(claimant._id) + " at epoch " +
                                        std::to_string(epoch));
                }
                set_owner(s, claimant._id);
            } else if (epoch_of(owner) > epoch) {
                newer_owner = owner;
            }
        }
        claimant._config_epoch = std::max(claimant._config_epoch, epoch);
        if (newer_owner) {
            // Tell the stale claimant who owns its slots now.
            redis_bus_message u;
            u._type = static_cast<std::uint16_t>(redis_bus_type::update);
            u._header = own_header();
            redis_bus_update up;
            up._node = *newer_owner;
            up._config_epoch = epoch_of(*newer_owner);
            up._slots = *newer_owner == _config._id ? _slots : node(*newer_owner)->_slots;
            u._payload = up;
            a._send.emplace_back(claimant._id, redis_bus_encode(u));
        }
    }

    void maybe_vote(redis_member_node& replica, const redis_bus_header& h, std::uint64_t now,
                    redis_member_actions& a) {
        auto refuse = [&](const std::string& why) {
            a._events.push_back("vote refused to " + redis_bus_id_text(replica._id) + ": " + why);
        };
        if (slot_count() == 0) {
            return;  // only primaries with slots vote
        }
        if (h._current_epoch < _current_epoch) {
            return refuse("its epoch " + std::to_string(h._current_epoch) + " is old");
        }
        if (_last_vote_epoch == _current_epoch) {
            return refuse("already voted in epoch " + std::to_string(_current_epoch));
        }
        if (replica.is_primary() || !redis_bus_id_valid(h._replica_of)) {
            return refuse("it is not a replica");
        }
        auto* primary = find(h._replica_of);
        if (primary == nullptr) {
            return refuse("its primary is unknown");
        }
        const bool forced = (h._message_flags[0] & redis_bus_message_flag::force_ack) != 0;
        if (!primary->is(redis_bus_node_flag::fail) && !forced) {
            return refuse("its primary is not failed");
        }
        if (now - primary->_voted_time_ms < 2 * _config._node_timeout_ms &&
            primary->_voted_time_ms != 0) {
            return refuse("voted for a replica of the same primary recently");
        }
        for (std::uint16_t s = 0; s < redis_bus_slots; ++s) {
            if (redis_bus_slot_owned(h._slots, s) && epoch_of(_owner[s]) > h._config_epoch) {
                return refuse("slot " + std::to_string(s) + " has a newer owner");
            }
        }
        if (_vote_guard && !_vote_guard(_current_epoch, primary->_id)) {
            return refuse("this member already voted in epoch " + std::to_string(_current_epoch));
        }
        _last_vote_epoch = _current_epoch;
        primary->_voted_time_ms = now;
        redis_bus_message ack;
        ack._type = static_cast<std::uint16_t>(redis_bus_type::failover_auth_ack);
        ack._header = own_header();
        ack._payload = std::monostate{};
        a._send.emplace_back(replica._id, redis_bus_encode(ack));
        a._events.push_back("voted for " + redis_bus_id_text(replica._id) + " in epoch " +
                            std::to_string(_current_epoch));
    }

    [[nodiscard]] auto forgotten(const redis_bus_node_id& id, std::uint64_t now) const -> bool {
        const auto it = _forgotten.find(id);
        return it != _forgotten.end() && it->second > now;
    }

public:
    /// `CLUSTER FORGET` on this member: drop `id` and ignore gossip about it
    /// for a minute, as Redis does.
    void forget(const redis_bus_node_id& id, std::uint64_t now) {
        _nodes.erase(id);
        _forgotten[id] = now + 60000;
        for (auto& o : _owner) {
            if (o == id) {
                o = redis_bus_node_id{};
            }
        }
    }

private:
    redis_member_config _config;
    std::mt19937_64 _rng;
    redis_member_vote_guard _vote_guard;
    std::map<redis_bus_node_id, redis_member_node> _nodes;
    std::map<redis_bus_node_id, std::uint64_t> _forgotten;
    std::map<std::uint16_t, redis_bus_node_id> _importing;
    std::array<redis_bus_node_id, redis_bus_slots> _owner{};
    redis_bus_slot_bitmap _slots{};
    std::uint64_t _current_epoch = 0;
    std::uint64_t _config_epoch = 0;
    std::uint64_t _last_vote_epoch = 0;
    std::uint64_t _last_random_ping_ms = 0;
    std::optional<std::array<char, 40>> _internal_secret;
};

}  // namespace kythira
