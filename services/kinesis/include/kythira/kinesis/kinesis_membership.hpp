// Copyright (c) 2027 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0
#pragma once

/// @file kinesis_membership.hpp
/// @brief Kinesis's side of the layer membership group
///        (.kiro/specs/kinesis-independent-layers/ tasks 11 and 12,
///        Requirements 10.1-10.5).
///
/// With `KINESIS_MEMBERSHIP` set, a small fixed set of nodes (three or
/// five, named there) hold the group: one Raft group whose state machine is
/// core's `layers::layer_membership_state_machine`, on the node's Raft
/// transport, holding no stream data. Every other node is a member without
/// a replica: it reaches the group through a voter's members route
///
/// - `GET  /_kythira/kinesis/members/v1/list`: the member list, JSON;
/// - `POST /_kythira/kinesis/members/v1/propose`: one membership command
///   (the body), answered with the state machine's one byte, or 409 when
///   that voter cannot commit it (not the leader), so the caller asks the
///   next one.
///
/// Both are signed with the forward secret over the method, path and body,
/// or made by a caller whose layer identity holds any role (every layer
/// announces itself).
///
/// Every node runs a `member_round` each `KINESIS_MEMBERSHIP_INTERVAL_MS`:
/// it announces itself (again whenever the group forgot it or it changed),
/// reports its load, follows the drain state the group holds for it, and
/// hands the live member lists to the layers that route over them: a
/// gateway's front ends (affinity, task 8) and a front end's data nodes
/// (route seeds, task 7). Configuration (`KINESIS_FRONT_ENDS`,
/// `KINESIS_DATA_NODES`) stays the fallback while the group lists none
/// (Requirement 10.2).
///
/// Everything here is testable without a node: the routes take the
/// replica's two hooks, the client takes a transport, and the round takes
/// its counters and outputs as functions.

#include <kythira/kinesis/kinesis_forward.hpp>
#include <kythira/kinesis/kinesis_peer_client.hpp>

#include <raft/layer_load_meter.hpp>
#include <raft/layer_membership.hpp>
#include <raft/layer_roles.hpp>

#include <boost/beast/http/verb.hpp>
#include <boost/json.hpp>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace kythira::kinesis::membership {

inline constexpr std::string_view k_prefix = "/_kythira/kinesis/members/v1/";
inline constexpr std::string_view k_list_path = "/_kythira/kinesis/members/v1/list";
inline constexpr std::string_view k_propose_path = "/_kythira/kinesis/members/v1/propose";

/// The answer of a voter that cannot commit a proposal.
inline constexpr unsigned k_not_leader = 409;

/// What a members call's signature covers.
[[nodiscard]] inline auto signed_text(std::string_view method, std::string_view path,
                                      std::string_view body) -> std::string {
    std::string out(method);
    out.push_back('\n');
    out.append(path);
    out.push_back('\n');
    out.append(body);
    return out;
}

// ---- the member list on the wire ----------------------------------------------

[[nodiscard]] inline auto encode_members(const std::vector<layers::layer_member>& members)
    -> std::string {
    boost::json::array out;
    for (const auto& m : members) {
        out.push_back(layers::layer_membership_core::member_to_json(m));
    }
    return boost::json::serialize(out);
}

/// nullopt when the bytes do not parse, so a damaged answer is never taken
/// for an empty layer.
[[nodiscard]] inline auto decode_members(std::string_view bytes)
    -> std::optional<std::vector<layers::layer_member>> {
    try {
        const auto v = boost::json::parse(bytes);
        std::vector<layers::layer_member> out;
        for (const auto& m : v.as_array()) {
            out.push_back(layers::layer_membership_core::member_from_json(m.as_object()));
        }
        return out;
    } catch (const std::exception&) {
        return std::nullopt;
    }
}

// ---- a voter's routes ------------------------------------------------------------

/// A voter's replica, as its routes use it.
struct replica_hooks {
    std::function<std::optional<std::vector<std::byte>>(std::vector<std::byte>)> _propose;
    std::function<std::vector<layers::layer_member>()> _read;
};

struct route_answer {
    unsigned _status = 404;
    std::string _body;
};

/// Serves one members call the caller has already been authenticated for.
/// A node that holds no replica answers 404, so a misconfigured member
/// skips it as it skips a voter that is down.
[[nodiscard]] inline auto serve(const replica_hooks* replica, boost::beast::http::verb method,
                                std::string_view path, std::string_view body) -> route_answer {
    using boost::beast::http::verb;
    if (replica == nullptr || !replica->_read || !replica->_propose) {
        return {404, "this node holds no replica of the layer membership group\n"};
    }
    if (path == k_list_path) {
        if (method != verb::get) {
            return {405, "method not allowed\n"};
        }
        return {200, encode_members(replica->_read())};
    }
    if (path == k_propose_path) {
        if (method != verb::post) {
            return {405, "method not allowed\n"};
        }
        const auto* p = reinterpret_cast<const std::byte*>(body.data());
        auto answer = replica->_propose(std::vector<std::byte>(p, p + body.size()));
        if (!answer || answer->size() != 1) {
            return {k_not_leader, "not committed here\n"};
        }
        return {200, std::string(1, static_cast<char>((*answer)[0]))};
    }
    return {404, "not found\n"};
}

// ---- a member's client -----------------------------------------------------------

/// One members call to one voter: the status and body, or nullopt when the
/// voter did not answer.
using transport = std::function<std::optional<std::pair<unsigned, std::string>>(
    const std::string& voter, boost::beast::http::verb method, std::string_view path,
    std::string body)>;

/// The transport over the nodes' peer client, signed with `secret` when it
/// is set (a caller with a layer identity is admitted by it instead).
[[nodiscard]] inline auto http_transport(const peer_client& client, std::string secret)
    -> transport {
    return [&client, secret = std::move(secret)](
               const std::string& voter, boost::beast::http::verb method, std::string_view path,
               std::string body) -> std::optional<std::pair<unsigned, std::string>> {
        kythira::https_peer::peer_client::headers h{{"Content-Type", "application/json"}};
        if (!secret.empty()) {
            h.emplace_back(
                std::string(forward::k_header),
                forward::sign(secret,
                              signed_text(boost::beast::http::to_string(method), path, body),
                              std::chrono::system_clock::now()));
        }
        auto r = client.request(voter, method, path, h, std::move(body));
        if (!r) {
            return std::nullopt;
        }
        return std::pair{r->_status, std::move(r->_body)};
    };
}

/// The group as a member without a replica reaches it: any voter lists the
/// members; a proposal goes to each voter in turn until one commits it. A
/// lost answer may still have committed, which every membership command
/// tolerates: announce and drain are idempotent, and an older load report
/// is refused.
class remote_group {
public:
    remote_group(std::vector<std::string> voters, transport t)
        : _voters(std::move(voters)), _transport(std::move(t)) {}

    [[nodiscard]] auto propose(std::vector<std::byte> command)
        -> std::optional<std::vector<std::byte>> {
        const std::string body(reinterpret_cast<const char*>(command.data()), command.size());
        for (const auto& v : order()) {
            auto r = _transport(v, boost::beast::http::verb::post, k_propose_path, body);
            if (r && r->first == 200 && r->second.size() == 1) {
                _preferred = v;
                return std::vector<std::byte>{static_cast<std::byte>(r->second.front())};
            }
        }
        return std::nullopt;
    }

    [[nodiscard]] auto list() -> std::optional<std::vector<layers::layer_member>> {
        for (const auto& v : order()) {
            auto r = _transport(v, boost::beast::http::verb::get, k_list_path, {});
            if (r && r->first == 200) {
                if (auto members = decode_members(r->second)) {
                    return members;
                }
            }
        }
        return std::nullopt;
    }

    [[nodiscard]] auto voters() const -> const std::vector<std::string>& { return _voters; }

private:
    /// The voter that last committed first (most likely still the leader),
    /// then the rest as configured.
    [[nodiscard]] auto order() const -> std::vector<std::string> {
        std::vector<std::string> out;
        if (!_preferred.empty()) {
            out.push_back(_preferred);
        }
        for (const auto& v : _voters) {
            if (v != _preferred) {
                out.push_back(v);
            }
        }
        return out;
    }

    std::vector<std::string> _voters;
    transport _transport;
    std::string _preferred;
};

// ---- the member round --------------------------------------------------------------

/// What one node's round needs, as functions, so the round is testable.
struct round_hooks {
    /// The group: this node's replica when it is a voter, else a voter's.
    std::function<std::optional<std::vector<std::byte>>(std::vector<std::byte>)> _propose;
    std::function<std::optional<std::vector<layers::layer_member>>()> _list;
    /// This node's running counters.
    std::function<layers::load_meter::counters()> _counters;
    /// The live front ends and data nodes, whenever the group lists any.
    std::function<void(std::vector<std::string>)> _front_ends;
    std::function<void(std::vector<std::string>)> _data_nodes;
    /// The group marked this node draining: stop taking new work.
    std::function<void()> _begin_drain;
    /// Whether this node still has calls in flight.
    std::function<bool()> _busy;
    std::function<void(const std::string&)> _log;
};

struct round_stats {
    std::uint64_t _rounds = 0;
    std::uint64_t _announces = 0;
    std::uint64_t _reports = 0;
    std::uint64_t _failures = 0;
};

/// A node's place in the group, kept up each round (see the file comment).
class member_round {
public:
    using clock = std::chrono::steady_clock;

    /// @param self    This node as it announces itself (id, roles, address,
    ///                placement group).
    /// @param stale   How long a member may go without reporting before it
    ///                is no longer routed to: three rounds and two seconds.
    member_round(layers::layer_member self, std::chrono::milliseconds interval,
                 std::chrono::milliseconds drain_timeout, round_hooks hooks)
        : _self(std::move(self)),
          _interval(interval),
          _drain_timeout(drain_timeout),
          _stale(3 * interval + std::chrono::milliseconds{2000}),
          _hooks(std::move(hooks)) {}

    /// One round at `now` (steady) and `wall_ms` (this node's clock, which
    /// stamps what it proposes and judges whom it routes to).
    void tick(clock::time_point now, std::int64_t wall_ms) {
        ++_stats._rounds;
        auto members = _hooks._list();
        if (!members) {
            ++_stats._failures;
            return;
        }
        _members = *members;
        publish_routes(*members, wall_ms);

        const auto it = std::find_if(members->begin(), members->end(),
                                     [&](const auto& m) { return m.id == _self.id; });
        layers::replicated_layer_membership group(
            [this](std::vector<std::byte> c) { return _hooks._propose(std::move(c)); },
            [this] { return _members; });
        if (it == members->end() || it->address != _self.address || it->roles != _self.roles ||
            it->placement_group != _self.placement_group) {
            // New, changed, or forgotten by a group that lost its state: the
            // group keeps a re-announcing member's drain state.
            auto self = _self;
            self.announced_at_ms = wall_ms;
            self.reported_at_ms = wall_ms;
            if (group.announce(self)) {
                ++_stats._announces;
            } else {
                ++_stats._failures;
            }
        }
        if (group.report_load(_self.id, _meter.sample(_hooks._counters(), now), wall_ms)) {
            ++_stats._reports;
        } else {
            ++_stats._failures;
        }
        if (it != members->end()) {
            follow_drain(group, it->drain, now);
        }
    }

    [[nodiscard]] auto stats() const -> const round_stats& { return _stats; }
    [[nodiscard]] auto drain() const -> layers::drain_state { return _drain; }
    [[nodiscard]] auto stale_after() const -> std::chrono::milliseconds { return _stale; }
    /// The list the last round read.
    [[nodiscard]] auto members() const -> const std::vector<layers::layer_member>& {
        return _members;
    }

private:
    void publish_routes(const std::vector<layers::layer_member>& members, std::int64_t wall_ms) {
        const auto live = [&](layers::role r) {
            std::vector<std::string> out;
            for (const auto& m : members) {
                if (m.id != _self.id && m.roles.has(r) && m.drain == layers::drain_state::serving &&
                    wall_ms - m.reported_at_ms <= _stale.count()) {
                    out.push_back(m.address);
                }
            }
            std::sort(out.begin(), out.end());
            out.erase(std::unique(out.begin(), out.end()), out.end());
            return out;
        };
        // An empty list is not published: configuration stays the
        // fallback while the group knows no member of that layer.
        if (_hooks._front_ends) {
            if (auto fe = live(layers::role::front_end); !fe.empty()) {
                _hooks._front_ends(std::move(fe));
            }
        }
        if (_hooks._data_nodes) {
            if (auto dn = live(layers::role::data); !dn.empty()) {
                _hooks._data_nodes(std::move(dn));
            }
        }
    }

    /// Draining (Requirement 10.5): the layers above stop choosing this node
    /// as soon as they see it, so it only finishes the calls it has. Idle
    /// across two rounds (so a gateway that read the list just before the
    /// drain began has sent what it was going to), or past the drain
    /// timeout, it marks itself drained and the quorum manager may remove
    /// it.
    void follow_drain(layers::replicated_layer_membership& group, layers::drain_state state,
                      clock::time_point now) {
        const auto previous = _drain;
        _drain = state;
        if (state == layers::drain_state::serving) {
            _idle_since.reset();
            if (previous != layers::drain_state::serving) {
                log("returned to serving after a drain; restart the node to take client "
                    "connections again");
            }
            return;
        }
        if (state == layers::drain_state::drained) {
            return;
        }
        if (previous != layers::drain_state::draining) {
            log("draining (layer membership group)");
            _drain_started = now;
            if (_hooks._begin_drain) {
                _hooks._begin_drain();
            }
        }
        const bool timed_out = now - _drain_started >= _drain_timeout;
        if (_hooks._busy && _hooks._busy() && !timed_out) {
            _idle_since.reset();
            return;
        }
        if (!_idle_since) {
            _idle_since = now;
        }
        if (!timed_out && now - *_idle_since < 2 * _interval) {
            return;
        }
        if (group.set_drain(_self.id, layers::drain_state::drained)) {
            _drain = layers::drain_state::drained;
            log("drained; the node may be stopped");
        } else {
            ++_stats._failures;
        }
    }

    void log(const std::string& m) const {
        if (_hooks._log) {
            _hooks._log("kinesis membership: " + m);
        }
    }

    layers::layer_member _self;
    std::chrono::milliseconds _interval;
    std::chrono::milliseconds _drain_timeout;
    std::chrono::milliseconds _stale;
    round_hooks _hooks;
    layers::load_meter _meter;
    std::vector<layers::layer_member> _members;
    layers::drain_state _drain = layers::drain_state::serving;
    clock::time_point _drain_started{};
    std::optional<clock::time_point> _idle_since;
    round_stats _stats;
};

}  // namespace kythira::kinesis::membership
