// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file s3_migration.hpp
/// @brief The live migration admin calls (.kiro/specs/s3-compatible-storage/
///        task 19, Requirements 16.1-16.3).
///
/// A metadata node serves these on its internal listener under
/// `/_kythira/s3/admin/v1/`. Only callers whose layer identity has the
/// metadata role may call them (`internal_route_rules()`), so an operator
/// calls with a metadata node's certificate. Bodies are JSON:
///
/// - `GET placement`: the catalog's map, `{"epoch":1,"rule":"pool",
///   "nodes":[{"id":"b1","group":"r1","weight":1}],"copies":3,
///   (a node on a metal host also shows `host_id`, `domain` and
///   `cordoned`, task 24, and keeps them across a `POST placement`)
///   "write_quorum":2,"moving":true,"previous":{...},"set_ms":...}`.
/// - `POST placement` `{"rule":"pool","pool":"b1@r1,b2@r2,b3@r3",
///   "copies":3,"write_quorum":2}` or `{"rule":"co_located"}`, with an
///   optional `"epoch"` to compare against (default: the epoch read just
///   before): switch the chunk layout (Requirement 16.3). The new map is
///   set in the catalog and the leader's placement mover
///   (`s3_placement_mover.hpp`) moves the chunks; no object is unreadable
///   meanwhile, since reads try the new map, then the old one. Answers the
///   new state, 409 while another move is under way or the epoch moved,
///   400 a map that cannot be used, or one naming a blob node this node
///   cannot reach.
/// - `POST evacuate` `{"node":"3","targets":[{"id":"4","raft":"host:port",
///   "internal":"https://host:port"}],"replicas":3,"fan_out":true}`: move
///   the index group's replica off `node` onto the targets, through
///   learner, promote, leadership transfer and remove (Requirement 16.2,
///   `raft/replica_evacuation.hpp`). The leader does the steps; with
///   `fan_out` the node that takes the call passes it on to the group's
///   other members, so it may be sent to any of them. A target's Raft
///   address and internal listener are how the members reach a node their
///   settings do not list.
/// - `GET evacuate`: this node's view of the job, `{"job":{...}|null,
///   "leads":bool,"done":bool,"action":"add_replica","voters":[...],
///   "learners":[...]}`.
/// - `POST evacuate/cancel`.
///
/// Evacuation needs the index on Raft; a node without it answers 404 for
/// those calls. The stateless roles (gateway, front end) move with a drain
/// and a restart (16.1), which needs no call.

#include <kythira/s3/s3_index_state_machine.hpp>
#include <kythira/s3/s3_metadata.hpp>
#include <kythira/s3/s3_placement.hpp>
#include <kythira/s3/s3_roles.hpp>

#include <boost/json.hpp>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

namespace kythira::s3 {

/// A node an evacuation may move the index group's replica to.
struct migration_target {
    std::string id;
    /// Its Raft listener `host:port`; empty when the members know it.
    std::string raft;
    /// Its internal listener URL; empty likewise.
    std::string internal;

    friend auto operator==(const migration_target&, const migration_target&) -> bool = default;
};

struct evacuation_request {
    std::string node;
    std::vector<migration_target> targets;
    /// Voters the group keeps; 0 means as many as it has now.
    std::size_t replicas = 0;
    bool fan_out = true;

    friend auto operator==(const evacuation_request&, const evacuation_request&) -> bool = default;
};

/// What `POST placement` asks for.
struct placement_request {
    placement_map map;
    /// The epoch the caller saw; none compares against the current one.
    std::optional<std::uint64_t> epoch;
};

namespace migration_detail {

[[nodiscard]] inline auto parse_object(std::string_view body, std::string& why)
    -> std::optional<boost::json::object> {
    std::error_code ec;
    auto v = boost::json::parse(body, ec);
    if (ec || !v.is_object()) {
        why = "the body is not a JSON object";
        return std::nullopt;
    }
    return std::move(v.as_object());
}

/// A string member; "" when absent, nullopt when not a string.
[[nodiscard]] inline auto string_at(const boost::json::object& o, std::string_view key)
    -> std::optional<std::string> {
    const auto* v = o.if_contains(key);
    if (v == nullptr) {
        return std::string();
    }
    if (const auto* s = v->if_string()) {
        return std::string(s->c_str(), s->size());
    }
    return std::nullopt;
}

/// A node id: a string or a non-negative number.
[[nodiscard]] inline auto id_at(const boost::json::object& o, std::string_view key)
    -> std::optional<std::string> {
    const auto* v = o.if_contains(key);
    if (v == nullptr) {
        return std::nullopt;
    }
    if (const auto* s = v->if_string(); s != nullptr && !s->empty()) {
        return std::string(s->c_str(), s->size());
    }
    if (const auto* u = v->if_uint64()) {
        return std::to_string(*u);
    }
    if (const auto* i = v->if_int64(); i != nullptr && *i >= 0) {
        return std::to_string(*i);
    }
    return std::nullopt;
}

/// A count member in [1, max]; `fallback` when absent.
[[nodiscard]] inline auto count_at(const boost::json::object& o, std::string_view key,
                                   std::uint64_t fallback, std::uint64_t max)
    -> std::optional<std::uint64_t> {
    const auto* v = o.if_contains(key);
    if (v == nullptr) {
        return fallback;
    }
    std::uint64_t n = 0;
    if (const auto* u = v->if_uint64()) {
        n = *u;
    } else if (const auto* i = v->if_int64(); i != nullptr && *i >= 0) {
        n = static_cast<std::uint64_t>(*i);
    } else {
        return std::nullopt;
    }
    if (n > max) {
        return std::nullopt;
    }
    return n;
}

[[nodiscard]] inline auto map_json(const placement_map& m) -> boost::json::object {
    boost::json::object o;
    o["epoch"] = m.epoch;
    o["rule"] = m.rule == placement_rule::rendezvous ? "pool" : "co_located";
    if (m.rule == placement_rule::rendezvous) {
        boost::json::array nodes;
        for (const auto& n : m.nodes) {
            boost::json::object node{{"id", n.id}, {"group", n.group}, {"weight", n.weight}};
            // Metal's facts (task 24), shown only where a node has them.
            if (n.host_id != 0) {
                node["host_id"] = n.host_id;
            }
            if (!n.domain.empty()) {
                node["domain"] = n.domain;
            }
            if (n.cordoned) {
                node["cordoned"] = true;
            }
            nodes.push_back(std::move(node));
        }
        o["nodes"] = std::move(nodes);
        o["copies"] = m.copies;
        o["write_quorum"] = m.write_quorum;
    }
    return o;
}

}  // namespace migration_detail

/// The evacuation request in `body`, or nullopt with `why`.
[[nodiscard]] inline auto parse_evacuation(std::string_view body, std::string& why)
    -> std::optional<evacuation_request> {
    namespace md = migration_detail;
    auto o = md::parse_object(body, why);
    if (!o) {
        return std::nullopt;
    }
    evacuation_request r;
    auto node = md::id_at(*o, "node");
    if (!node) {
        why = "\"node\" must name the node to evacuate";
        return std::nullopt;
    }
    r.node = std::move(*node);
    const auto* targets = o->if_contains("targets");
    if (targets == nullptr || !targets->is_array() || targets->as_array().empty()) {
        why = "\"targets\" must list at least one node to move to";
        return std::nullopt;
    }
    for (const auto& t : targets->as_array()) {
        if (!t.is_object()) {
            why = "each target is an object";
            return std::nullopt;
        }
        migration_target m;
        auto id = md::id_at(t.as_object(), "id");
        auto raft = md::string_at(t.as_object(), "raft");
        auto internal = md::string_at(t.as_object(), "internal");
        if (!id || !raft || !internal) {
            why = "a target needs an \"id\", and \"raft\" and \"internal\" are strings";
            return std::nullopt;
        }
        if (*id == r.node) {
            why = "the node being evacuated cannot be its own target";
            return std::nullopt;
        }
        if (!internal->empty() && !internal->starts_with("https://")) {
            why = "a target's \"internal\" is its internal listener's https:// URL";
            return std::nullopt;
        }
        m.id = std::move(*id);
        m.raft = std::move(*raft);
        m.internal = std::move(*internal);
        r.targets.push_back(std::move(m));
    }
    const auto replicas = md::count_at(*o, "replicas", 0, 9);
    if (!replicas) {
        why = "\"replicas\" must be 0 to 9";
        return std::nullopt;
    }
    r.replicas = static_cast<std::size_t>(*replicas);
    if (const auto* f = o->if_contains("fan_out")) {
        if (!f->is_bool()) {
            why = "\"fan_out\" must be true or false";
            return std::nullopt;
        }
        r.fan_out = f->as_bool();
    }
    return r;
}

[[nodiscard]] inline auto encode_evacuation(const evacuation_request& r) -> std::string {
    boost::json::array targets;
    for (const auto& t : r.targets) {
        targets.push_back(
            boost::json::object{{"id", t.id}, {"raft", t.raft}, {"internal", t.internal}});
    }
    return boost::json::serialize(boost::json::object{{"node", r.node},
                                                      {"targets", std::move(targets)},
                                                      {"replicas", r.replicas},
                                                      {"fan_out", r.fan_out}});
}

/// The placement request in `body`, or nullopt with `why`. The map is
/// checked (`validate`).
[[nodiscard]] inline auto parse_placement_request(std::string_view body, std::string& why)
    -> std::optional<placement_request> {
    namespace md = migration_detail;
    auto o = md::parse_object(body, why);
    if (!o) {
        return std::nullopt;
    }
    placement_request r;
    const auto rule = md::string_at(*o, "rule");
    const auto pool = md::string_at(*o, "pool");
    if (!rule || !pool) {
        why = "\"rule\" and \"pool\" are strings";
        return std::nullopt;
    }
    if (const auto* e = o->if_contains("epoch")) {
        auto n = md::count_at(*o, "epoch", 0, UINT64_MAX);
        if (!n || e->is_null()) {
            why = "\"epoch\" must be a non-negative number";
            return std::nullopt;
        }
        r.epoch = std::move(n);
    }
    if (*rule == "co_located") {
        if (!pool->empty() || o->contains("copies") || o->contains("write_quorum")) {
            why = "co-located placement takes no pool, copies or write quorum";
            return std::nullopt;
        }
        return r;
    }
    if (*rule != "pool") {
        why = "\"rule\" must be \"pool\" or \"co_located\"";
        return std::nullopt;
    }
    r.map.rule = placement_rule::rendezvous;
    auto nodes = parse_blob_pool(*pool, why);
    if (!nodes) {
        why = "\"pool\": " + why;
        return std::nullopt;
    }
    r.map.nodes = std::move(*nodes);
    const auto copies = md::count_at(*o, "copies", 3, 16);
    const auto quorum = md::count_at(*o, "write_quorum", 2, 16);
    if (!copies || !quorum || *copies == 0 || *quorum == 0) {
        why = "\"copies\" and \"write_quorum\" must be 1 to 16";
        return std::nullopt;
    }
    r.map.copies = static_cast<std::uint32_t>(*copies);
    r.map.write_quorum = static_cast<std::uint32_t>(*quorum);
    try {
        validate(r.map);
    } catch (const std::invalid_argument& e) {
        why = e.what();
        return std::nullopt;
    }
    return r;
}

/// `GET placement`'s answer.
[[nodiscard]] inline auto placement_json(const placement_state& st) -> std::string {
    auto o = migration_detail::map_json(st.current);
    o["moving"] = st.moving();
    if (st.previous) {
        o["previous"] = migration_detail::map_json(*st.previous);
    }
    o["set_ms"] = st.set_ms;
    return boost::json::serialize(o);
}

/// The evacuation half of the admin routes, which the node running the
/// index group on Raft provides.
struct evacuation_hooks {
    std::function<std::pair<unsigned, std::string>(const evacuation_request&)> start;
    std::function<std::pair<unsigned, std::string>()> status;
    std::function<std::pair<unsigned, std::string>()> cancel;
};

/// Serves the admin routes over `M`.
template<typename M>
requires metadata_access<M> && placement_access<M>
class admin_server {
public:
    /// `check`: why this node could not use a map (a blob node it has no
    /// way to reach), or nullopt. `clock` (ms) is for tests.
    admin_server(M& meta, evacuation_hooks evacuation = {},
                 std::function<std::optional<std::string>(const placement_map&)> check = {},
                 std::function<std::uint64_t()> clock = {})
        : _meta(meta),
          _evacuation(std::move(evacuation)),
          _check(std::move(check)),
          _clock(std::move(clock)) {}

    [[nodiscard]] auto handle(std::string_view method, std::string_view target,
                              std::string_view body) -> std::pair<unsigned, std::string> {
        if (!target.starts_with(admin_route_prefix)) {
            return {404, "not an admin route\n"};
        }
        const auto call = target.substr(admin_route_prefix.size());
        try {
            if (call == "placement") {
                if (method == "GET") {
                    return {200, placement_json(_meta.placement())};
                }
                if (method == "POST") {
                    return set_placement(body);
                }
                return {405, "GET or POST\n"};
            }
            if (call == "evacuate" || call == "evacuate/cancel") {
                if (!_evacuation.start) {
                    return {404, "evacuation needs the index on Raft (KYTHIRA_S3_RAFT_PEERS)\n"};
                }
                if (call == "evacuate/cancel") {
                    return method == "POST" ? _evacuation.cancel()
                                            : std::pair<unsigned, std::string>{405, "POST\n"};
                }
                if (method == "GET") {
                    return _evacuation.status();
                }
                if (method != "POST") {
                    return {405, "GET or POST\n"};
                }
                std::string why;
                auto r = parse_evacuation(body, why);
                if (!r) {
                    return {400, why + "\n"};
                }
                return _evacuation.start(*r);
            }
        } catch (const metadata_unavailable& e) {
            return {503, std::string(e.what()) + "\n"};
        }
        return {404, "no such admin call\n"};
    }

private:
    auto set_placement(std::string_view body) -> std::pair<unsigned, std::string> {
        std::string why;
        auto r = parse_placement_request(body, why);
        if (!r) {
            return {400, why + "\n"};
        }
        if (_check) {
            if (auto bad = _check(r->map)) {
                return {400, *bad + "\n"};
            }
        }
        const auto st = _meta.placement();
        // A pool node the current map already has keeps what metal told
        // the host link of it (host, power domain, cordon; task 24): the
        // pool syntax names only ids, groups and weights. Its group is the
        // operator's.
        for (auto& n : r->map.nodes) {
            const auto it = std::ranges::find(st.current.nodes, n.id, &blob_node::id);
            if (it != st.current.nodes.end()) {
                n.host_id = it->host_id;
                n.domain = it->domain;
                n.cordoned = it->cordoned;
            }
        }
        index_command c;
        c.op = index_command::kind::set_placement;
        c.document = codec::encode_placement_map(r->map);
        c.change_seq = r->epoch.value_or(st.current.epoch);
        c.now_ms = now();
        const auto res = _meta.propose(c);
        if (!res.ok()) {
            return {res.status, res.message + "\n"};
        }
        return {200, placement_json(_meta.placement())};
    }

    [[nodiscard]] auto now() const -> std::uint64_t {
        if (_clock) {
            return _clock();
        }
        return static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
                                              std::chrono::system_clock::now().time_since_epoch())
                                              .count());
    }

    M& _meta;
    evacuation_hooks _evacuation;
    std::function<std::optional<std::string>(const placement_map&)> _check;
    std::function<std::uint64_t()> _clock;
};

}  // namespace kythira::s3
