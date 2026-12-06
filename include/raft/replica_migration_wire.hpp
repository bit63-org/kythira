// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0
#pragma once

/// @file replica_migration_wire.hpp
/// @brief The service-independent half of the live migration admin calls
///        (Kinesis independent-layers task 13, DynamoDB independent-layers
///        task 7): what an `evacuate` call asks for, a group descriptor as
///        a joining node's lazy replica creation reads it, and each data
///        node's view of an evacuation merged into the cluster's.
///
/// Both services move a data node's replicas with `replica_evacuator`
/// (replica_evacuation.hpp) and serve the same calls: `evacuate` (fanned
/// out to every data node, each of which runs the job on the groups it
/// leads), its status, `cancel`, `release` (the evacuee's own call once no
/// group counts on it) and `descriptor`. What differs is the route prefix
/// and how a call is signed, which stay with each service. Bodies are
/// JSON:
///
/// - evacuate: `{"node":"1","targets":[{"id":"4","raft":"http://...",
///   "gateway":"host:port"}],"replicas":3,"fan_out":true}`. A target's
///   Raft URL and gateway are how the cluster reaches a node its settings
///   do not list; a bare id names one they do.
/// - a node's view (`node_status_json`): `{"node":..,"running":bool,
///   "evacuee":..,"groups":[..],"led":[{"group":..,"action":..}],
///   "done":bool}`; the cluster's (`merge_evacuation_views`):
///   `{"done":bool,"nodes":[view, or {"gateway":..,"unreachable":true}]}`.
/// - descriptor: `descriptor_json`, plus `"leader":bool` from the node
///   that answers.

#include <raft/host_node_id.hpp>
#include <raft/replica_evacuation.hpp>

#include <boost/json.hpp>

#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

namespace kythira::replica_migration {

/// A node an evacuation may move replicas to.
struct migration_target {
    kythira::host_node_id _id{};
    /// Its Raft base URL; empty when every node already knows it.
    std::string _raft;
    /// Its gateway (internal listener) `host:port`; empty likewise.
    std::string _gateway;
    friend auto operator==(const migration_target&, const migration_target&) -> bool = default;
};

struct evacuation_request {
    kythira::host_node_id _node{};
    std::vector<migration_target> _targets;
    /// Voters each group keeps; 0 means the node's own replication factor.
    std::size_t _replicas = 0;
    bool _fan_out = true;
    friend auto operator==(const evacuation_request&, const evacuation_request&) -> bool = default;
};

namespace detail {

[[nodiscard]] inline auto id_from(const boost::json::value& v, std::string& why)
    -> std::optional<kythira::host_node_id> {
    std::string text;
    if (const auto* s = v.if_string()) {
        text = std::string(s->c_str(), s->size());
    } else if (const auto* u = v.if_uint64()) {
        text = std::to_string(*u);
    } else if (const auto* i = v.if_int64(); i != nullptr && *i >= 0) {
        text = std::to_string(*i);
    } else {
        why = "a node id must be a string or a non-negative number";
        return std::nullopt;
    }
    auto id = kythira::parse_host_peer_node_id(text);
    if (!id) {
        why = "bad node id '" + text + "': " + id.error();
        return std::nullopt;
    }
    return std::move(id).value();
}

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

}  // namespace detail

/// Parses an evacuate body; nullopt with `why` set when it is malformed.
[[nodiscard]] inline auto parse_evacuation_request(std::string_view body, std::string& why)
    -> std::optional<evacuation_request> {
    namespace d = detail;
    auto o = d::parse_object(body, why);
    if (!o) {
        return std::nullopt;
    }
    evacuation_request r;
    const auto* node = o->if_contains("node");
    if (node == nullptr) {
        why = "\"node\" is required";
        return std::nullopt;
    }
    auto id = d::id_from(*node, why);
    if (!id) {
        return std::nullopt;
    }
    r._node = *id;
    if (const auto* t = o->if_contains("targets")) {
        const auto* arr = t->if_array();
        if (arr == nullptr || arr->size() > 1024) {
            why = "\"targets\" must be an array of at most 1024 nodes";
            return std::nullopt;
        }
        for (const auto& e : *arr) {
            migration_target mt;
            if (const auto* to = e.if_object()) {
                const auto* tid = to->if_contains("id");
                if (tid == nullptr) {
                    why = "each target needs an \"id\"";
                    return std::nullopt;
                }
                auto parsed = d::id_from(*tid, why);
                if (!parsed) {
                    return std::nullopt;
                }
                mt._id = *parsed;
                auto raft = d::string_at(*to, "raft");
                auto gw = d::string_at(*to, "gateway");
                if (!raft || !gw) {
                    why = "a target's \"raft\" and \"gateway\" must be strings";
                    return std::nullopt;
                }
                mt._raft = std::move(*raft);
                mt._gateway = std::move(*gw);
            } else {
                auto parsed = d::id_from(e, why);
                if (!parsed) {
                    return std::nullopt;
                }
                mt._id = *parsed;
            }
            if (mt._id == r._node) {
                why = "the node being evacuated cannot be its own target";
                return std::nullopt;
            }
            r._targets.push_back(std::move(mt));
        }
    }
    if (r._targets.empty()) {
        why = "at least one target is required";
        return std::nullopt;
    }
    if (const auto* rep = o->if_contains("replicas")) {
        const auto* n = rep->if_int64();
        const auto* u = rep->if_uint64();
        const auto value = n != nullptr ? *n : (u != nullptr ? static_cast<std::int64_t>(*u) : -1);
        if (value < 1 || value > 15) {
            why = "\"replicas\" must be 1 to 15";
            return std::nullopt;
        }
        r._replicas = static_cast<std::size_t>(value);
    }
    if (const auto* f = o->if_contains("fan_out")) {
        if (!f->is_bool()) {
            why = "\"fan_out\" must be true or false";
            return std::nullopt;
        }
        r._fan_out = f->as_bool();
    }
    return r;
}

[[nodiscard]] inline auto serialize(const evacuation_request& r) -> std::string {
    boost::json::object o;
    o["node"] = kythira::host_node_id_text(r._node);
    boost::json::array targets;
    for (const auto& t : r._targets) {
        boost::json::object to;
        to["id"] = kythira::host_node_id_text(t._id);
        if (!t._raft.empty()) {
            to["raft"] = t._raft;
        }
        if (!t._gateway.empty()) {
            to["gateway"] = t._gateway;
        }
        targets.push_back(std::move(to));
    }
    o["targets"] = std::move(targets);
    if (r._replicas != 0) {
        o["replicas"] = r._replicas;
    }
    o["fan_out"] = r._fan_out;
    return boost::json::serialize(o);
}

/// A descriptor as JSON, for `GET descriptor`.
template<typename Descriptor>
[[nodiscard]] auto descriptor_json(const Descriptor& d) -> std::string {
    boost::json::object o;
    o["group"] = d._group_id;
    if (d._range._start) {
        o["start"] = *d._range._start;
    }
    if (d._range._end) {
        o["end"] = *d._range._end;
    }
    o["version"] = d._epoch._version;
    o["conf_version"] = d._epoch._conf_version;
    const auto ids = [](const auto& v) {
        boost::json::array a;
        for (const auto& id : v) {
            a.emplace_back(kythira::host_node_id_text(id));
        }
        return a;
    };
    o["voters"] = ids(d._voters);
    o["learners"] = ids(d._learners);
    return boost::json::serialize(o);
}

/// Reads `descriptor_json` back; nullopt when malformed.
template<typename Descriptor>
[[nodiscard]] auto parse_descriptor_json(std::string_view body, std::string& why)
    -> std::optional<Descriptor> {
    namespace d = detail;
    auto o = d::parse_object(body, why);
    if (!o) {
        return std::nullopt;
    }
    Descriptor out;
    const auto* g = o->if_contains("group");
    if (g == nullptr || !g->is_number()) {
        why = "\"group\" must be a number";
        return std::nullopt;
    }
    std::error_code ec;
    out._group_id = g->template to_number<decltype(out._group_id)>(ec);
    if (ec) {
        why = "\"group\" is out of range";
        return std::nullopt;
    }
    const auto start = d::string_at(*o, "start");
    const auto end = d::string_at(*o, "end");
    if (!start || !end) {
        why = "\"start\" and \"end\" must be strings";
        return std::nullopt;
    }
    if (o->contains("start")) {
        out._range._start = *start;
    }
    if (o->contains("end")) {
        out._range._end = *end;
    }
    for (const auto* key : {"version", "conf_version"}) {
        const auto* v = o->if_contains(key);
        std::uint64_t n = 0;
        if (v != nullptr) {
            n = v->template to_number<std::uint64_t>(ec);
            if (ec) {
                why = std::string("\"") + key + "\" must be a non-negative number";
                return std::nullopt;
            }
        }
        (std::string_view(key) == "version" ? out._epoch._version : out._epoch._conf_version) = n;
    }
    for (const auto* key : {"voters", "learners"}) {
        const auto* v = o->if_contains(key);
        if (v == nullptr) {
            continue;
        }
        const auto* arr = v->if_array();
        if (arr == nullptr || arr->size() > 64) {
            why = std::string("\"") + key + "\" must be an array of at most 64 ids";
            return std::nullopt;
        }
        auto& dst = std::string_view(key) == "voters" ? out._voters : out._learners;
        for (const auto& e : *arr) {
            auto id = d::id_from(e, why);
            if (!id) {
                return std::nullopt;
            }
            dst.push_back(*id);
        }
    }
    if (out._voters.empty()) {
        why = "a descriptor names at least one voter";
        return std::nullopt;
    }
    return out;
}

/// A data node's view of the evacuation it runs: the groups it holds, and
/// for each group it led on the last pass, the step taken. `last` is the
/// evacuator's last `evacuation_pass`.
template<typename Pass>
[[nodiscard]] auto node_status_json(const kythira::host_node_id& self,
                                    const std::optional<kythira::host_node_id>& evacuee,
                                    const std::vector<std::uint64_t>& held, const Pass& last)
    -> std::string {
    boost::json::object o;
    o["node"] = kythira::host_node_id_text(self);
    o["running"] = evacuee.has_value();
    if (evacuee) {
        o["evacuee"] = kythira::host_node_id_text(*evacuee);
    }
    boost::json::array groups;
    for (const auto g : held) {
        groups.emplace_back(g);
    }
    o["groups"] = std::move(groups);
    boost::json::array led;
    bool done = true;
    for (const auto& g : last._led) {
        boost::json::object e;
        e["group"] = g._group;
        e["action"] = kythira::to_string(g._action);
        if (g._node) {
            e["node"] = kythira::host_node_id_text(*g._node);
        }
        if (!g._error.empty()) {
            e["error"] = g._error;
        }
        done = done && g._action == kythira::evacuation_action::done;
        led.push_back(std::move(e));
    }
    o["led"] = std::move(led);
    o["done"] = done;
    return boost::json::serialize(o);
}

/// One peer's answer to a node-scope status call: its body, or none when it
/// could not be reached (or answered anything but 200).
struct peer_view {
    std::string _gateway;
    std::optional<std::string> _body;
};

/// Every data node's view merged: done once every peer answered and every
/// group any node holds is led by a node that runs the same job and reports
/// it done. A group nobody leads (an election), or whose leader runs no job
/// or another one, is not done.
[[nodiscard]] inline auto merge_evacuation_views(const std::string& own,
                                                 const std::vector<peer_view>& peers)
    -> std::string {
    std::vector<boost::json::value> views;
    std::error_code ec;
    auto mine = boost::json::parse(own, ec);
    if (!ec && mine.is_object()) {
        views.push_back(std::move(mine));
    }
    bool reachable = true;
    for (const auto& p : peers) {
        std::error_code pec;
        auto v = p._body ? boost::json::parse(*p._body, pec) : boost::json::value{};
        if (!p._body || pec || !v.is_object()) {
            reachable = false;
            boost::json::object miss;
            miss["gateway"] = p._gateway;
            miss["unreachable"] = true;
            views.emplace_back(std::move(miss));
            continue;
        }
        views.push_back(std::move(v));
    }
    // The job being judged: the asked node's, else the first one any node
    // runs. A leader still running an earlier job (it missed the new one)
    // reports that job's steps, which say nothing of this one, so the
    // groups it leads count as not done.
    std::optional<std::string> job;
    for (const auto& v : views) {
        const auto* e = v.as_object().if_contains("evacuee");
        if (e != nullptr && e->is_string()) {
            job = std::string(e->as_string());
            break;
        }
    }
    std::set<std::uint64_t> groups;
    std::map<std::uint64_t, bool> led_done;
    for (const auto& v : views) {
        const auto& o = v.as_object();
        if (o.contains("unreachable")) {
            continue;
        }
        const auto* evacuee = o.if_contains("evacuee");
        const bool runs_job =
            job && evacuee != nullptr && evacuee->is_string() && evacuee->as_string() == *job;
        if (const auto* gs = o.if_contains("groups"); gs != nullptr && gs->is_array()) {
            for (const auto& g : gs->as_array()) {
                std::error_code gec;
                const auto id = g.to_number<std::uint64_t>(gec);
                if (!gec) {
                    groups.insert(id);
                }
            }
        }
        if (const auto* led = o.if_contains("led"); runs_job && led != nullptr && led->is_array()) {
            for (const auto& e : led->as_array()) {
                const auto* eo = e.if_object();
                if (eo == nullptr) {
                    continue;
                }
                const auto* g = eo->if_contains("group");
                const auto* a = eo->if_contains("action");
                std::error_code gec;
                const auto id = g != nullptr ? g->to_number<std::uint64_t>(gec) : 0;
                if (g != nullptr && !gec && a != nullptr && a->is_string()) {
                    led_done[id] = a->as_string() == "done";
                }
            }
        }
    }
    bool done = reachable && !groups.empty();
    for (const auto g : groups) {
        const auto it = led_done.find(g);
        done = done && it != led_done.end() && it->second;
    }
    boost::json::object out;
    out["done"] = done;
    boost::json::array nodes;
    for (auto& v : views) {
        nodes.push_back(std::move(v));
    }
    out["nodes"] = std::move(nodes);
    return boost::json::serialize(out);
}

/// Whether `merged` (from `merge_evacuation_views`) says `self` may leave:
/// the evacuation is done and every data node that answered runs a job
/// evacuating `self`, so no group still counts on it as a voter as far as
/// any leader knows.
[[nodiscard]] inline auto released_by(const std::string& merged, std::string_view self) -> bool {
    std::error_code ec;
    const auto v = boost::json::parse(merged, ec);
    if (ec || !v.is_object()) {
        return false;
    }
    const auto& o = v.as_object();
    const auto* done = o.if_contains("done");
    const auto* nodes = o.if_contains("nodes");
    if (done == nullptr || !done->is_bool() || !done->as_bool() || nodes == nullptr ||
        !nodes->is_array()) {
        return false;
    }
    for (const auto& n : nodes->as_array()) {
        const auto* no = n.if_object();
        const auto* evacuee = no != nullptr ? no->if_contains("evacuee") : nullptr;
        if (evacuee == nullptr || !evacuee->is_string() || evacuee->as_string() != self) {
            return false;
        }
    }
    return true;
}

/// Where an in-place store move goes (Kinesis
/// `POST .../admin/store-move`, DynamoDB `store-move`): `{"to":"local"}`
/// or `{"to":"volume","segment_node":"<id>"}`, with an optional
/// `"max_fence_bytes"`.
struct store_move_request {
    enum class destination : std::uint8_t {
        local,
        volume
    };
    destination _to = destination::local;
    /// For `volume`: the segment node (its id in the service's segment
    /// node list); empty lets placement choose.
    std::string _segment_node;
    /// The fence bound in bytes; 0 keeps the default.
    std::uint64_t _max_fence_bytes = 0;
};

[[nodiscard]] inline auto parse_store_move_request(std::string_view body, std::string& why)
    -> std::optional<store_move_request> {
    namespace d = detail;
    auto o = d::parse_object(body, why);
    if (!o) {
        return std::nullopt;
    }
    store_move_request r;
    const auto to = d::string_at(*o, "to");
    if (!to || (*to != "local" && *to != "volume")) {
        why = "\"to\" must be \"local\" or \"volume\"";
        return std::nullopt;
    }
    r._to = *to == "local" ? store_move_request::destination::local
                           : store_move_request::destination::volume;
    const auto node = d::string_at(*o, "segment_node");
    if (!node) {
        why = "\"segment_node\" must be a string";
        return std::nullopt;
    }
    r._segment_node = *node;
    if (!r._segment_node.empty() && r._to == store_move_request::destination::local) {
        why = "\"segment_node\" goes with \"to\":\"volume\"";
        return std::nullopt;
    }
    if (const auto* b = o->if_contains("max_fence_bytes")) {
        const auto* u = b->if_uint64();
        const auto* i = b->if_int64();
        if (u == nullptr && (i == nullptr || *i <= 0)) {
            why = "\"max_fence_bytes\" must be a positive number";
            return std::nullopt;
        }
        r._max_fence_bytes = u != nullptr ? *u : static_cast<std::uint64_t>(*i);
    }
    return r;
}

}  // namespace kythira::replica_migration
