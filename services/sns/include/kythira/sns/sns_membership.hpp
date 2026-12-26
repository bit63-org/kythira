// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file sns_membership.hpp
/// @brief Moving the data role between nodes: the topic group's
///        membership calls (.kiro/specs/sns-compatible-notifications/
///        task 10, Requirement 11.1).
///
/// The data role is the topic group's Raft replica. Moving it off a node
/// is the change a multi-Raft host already makes for a failed member, in
/// Raft's safe order (`include/raft/replica_evacuation.hpp`): add a target
/// as a learner, let it catch up and promote it; hand leadership off when
/// the evacuee leads; remove the evacuee. Every data node runs the same job
/// while one is set and only the group's leader acts, so a leader that
/// changes mid-move picks up where the last stopped. The topics, the
/// publish log's cursors and leases are replicated state, which the new
/// replica receives whole; its publish log segments come with the snapshot
/// as any restore's do.
///
/// A data node serves these internal routes (signed with the forwarding
/// secret over the path and the body, open to the data role):
///
/// - `.../evacuate` `{"node":"1","targets":["4"],"replicas":3,
///   "fan_out":true}`: move the replica `node` holds onto one of
///   `targets`. With `fan_out` the node that takes the call passes it on,
///   without fan-out, to every other data node it knows, so whichever leads
///   runs it.
/// - `.../status` `{}`: this node's view (`status`).
/// - `.../cancel` `{"fan_out":true}`: drop the job here (and fanned out).
/// - `.../release` `{}`: the evacuee's own call once the job is done. It
///   marks the replica released (`left_marker`); at its next start the node
///   discards the old replica and keeps the marker saying it has left, so
///   that if it runs the data role again, even as one of the founding
///   voters (SNS_DATA_VOTERS), it joins as a learner instead of re-forming
///   the group from its stale membership.
///
/// - `.../store` `{"to":"volume","segment_node":"s1"}` or
///   `{"to":"local"}`: the in-place store move. This node's publish log
///   goes from its disk to a volume on a segment node, or back, without
///   replacing the replica (`include/raft/segment_store_move.hpp`); 202
///   once started. `.../store-status` `{}` answers how it went.
///
/// Bodies come from an authenticated peer; the parsers still answer an
/// error rather than throw on any input.

#include <kythira/sns/sns_forward.hpp>

#include <raft/host_node_id.hpp>
#include <raft/replica_migration_wire.hpp>

#include <boost/json.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

namespace kythira::sns::membership {

inline constexpr std::string_view k_prefix = forward::k_membership_prefix;
inline constexpr std::string_view k_evacuate_path = "/_kythira/sns/v1/membership/evacuate";
inline constexpr std::string_view k_status_path = "/_kythira/sns/v1/membership/status";
inline constexpr std::string_view k_cancel_path = "/_kythira/sns/v1/membership/cancel";
inline constexpr std::string_view k_release_path = "/_kythira/sns/v1/membership/release";
inline constexpr std::string_view k_store_path = "/_kythira/sns/v1/membership/store";
inline constexpr std::string_view k_store_status_path = "/_kythira/sns/v1/membership/store-status";

/// The most targets one call may name, the replica count's range, and the
/// largest body read.
inline constexpr std::size_t k_max_targets = 64;
inline constexpr std::size_t k_max_replicas = 15;
inline constexpr std::size_t k_max_body = 64 * 1024;

[[nodiscard]] inline auto is_membership_path(std::string_view target) -> bool {
    return target.starts_with(k_prefix);
}

/// A value or the reason there is none. (Not std::expected, which clang
/// 18 does not provide over libstdc++ 13; see sns_query.hpp.)
template<class T> struct parsed {
    std::optional<T> value;
    std::string error;
    [[nodiscard]] explicit operator bool() const noexcept { return value.has_value(); }
    /// Throws `std::bad_optional_access` without a value.
    [[nodiscard]] auto operator*() const -> const T& { return value.value(); }
    [[nodiscard]] auto operator->() const -> const T* { return &value.value(); }
};

template<class T> [[nodiscard]] auto refused(std::string why) -> parsed<T> {
    return parsed<T>{.value = std::nullopt, .error = std::move(why)};
}

// ---- the left marker ------------------------------------------------------

/// The file that says this node's replica left the group (see the file
/// comment). It reads `released` from the release call until the next
/// start discards the replica, and `left` from then on.
[[nodiscard]] inline auto left_marker(const std::filesystem::path& data_dir)
    -> std::filesystem::path {
    return data_dir / "data-left";
}

inline constexpr std::string_view k_marker_released = "released";
inline constexpr std::string_view k_marker_left = "left";

/// The marker's state: nullopt without one.
[[nodiscard]] inline auto read_marker(const std::filesystem::path& data_dir)
    -> std::optional<std::string> {
    std::ifstream in(left_marker(data_dir));
    if (!in) {
        return std::nullopt;
    }
    std::string word;
    in >> word;
    return word;
}

inline void write_marker(const std::filesystem::path& data_dir, std::string_view state) {
    std::filesystem::create_directories(data_dir);
    std::ofstream(left_marker(data_dir), std::ios::trunc) << state << '\n';
}

/// Whether `data_dir` holds a replica: a Raft log left by an earlier start
/// with the data role.
[[nodiscard]] inline auto holds_replica(const std::filesystem::path& data_dir) -> bool {
    std::error_code ec;
    const auto dir = data_dir / "raft";
    return std::filesystem::is_directory(dir, ec) && !std::filesystem::is_empty(dir, ec);
}

/// Where the last in-place store move put this node's publish log.
[[nodiscard]] inline auto store_record(const std::filesystem::path& data_dir)
    -> std::filesystem::path {
    return data_dir / "store-assignment.json";
}

/// Removes the replica's files (its log, snapshots, local publish log
/// segments and store record) and marks the node as having left; what a
/// released node does at start.
inline void discard_replica(const std::filesystem::path& data_dir) {
    std::error_code ec;
    for (const auto* sub : {"raft", "snapshots", "segments"}) {
        std::filesystem::remove_all(data_dir / sub, ec);
    }
    std::filesystem::remove(store_record(data_dir), ec);
    write_marker(data_dir, k_marker_left);
}

// ---- bodies ---------------------------------------------------------------

struct evacuation_request {
    kythira::host_node_id node{};
    std::vector<kythira::host_node_id> targets;
    /// Voters the group keeps.
    std::size_t replicas = 3;
    bool fan_out = true;
    friend auto operator==(const evacuation_request&, const evacuation_request&) -> bool = default;
};

namespace detail {

[[nodiscard]] inline auto id_from(const boost::json::value& v) -> parsed<kythira::host_node_id> {
    std::string text;
    if (const auto* s = v.if_string()) {
        text = std::string(s->c_str(), s->size());
    } else if (const auto* u = v.if_uint64()) {
        text = std::to_string(*u);
    } else if (const auto* i = v.if_int64(); i != nullptr && *i >= 0) {
        text = std::to_string(*i);
    } else {
        return refused<kythira::host_node_id>(
            "a node id must be a string or a non-negative number");
    }
    auto id = kythira::parse_host_peer_node_id(text);
    if (!id) {
        return refused<kythira::host_node_id>("bad node id '" + text + "': " + id.error());
    }
    return {.value = std::move(id).value(), .error = {}};
}

[[nodiscard]] inline auto object_of(std::string_view body) -> parsed<boost::json::object> {
    if (body.size() > k_max_body) {
        return refused<boost::json::object>("the body is too large");
    }
    std::error_code ec;
    auto v = boost::json::parse(body, ec);
    if (ec || !v.is_object()) {
        return refused<boost::json::object>("the body is not a JSON object");
    }
    return {.value = std::move(v.as_object()), .error = {}};
}

/// `key` as a flag: `fallback` when absent, nullopt when not a bool.
[[nodiscard]] inline auto flag(const boost::json::object& o, std::string_view key, bool fallback)
    -> std::optional<bool> {
    const auto* v = o.if_contains(key);
    if (v == nullptr) {
        return fallback;
    }
    if (!v->is_bool()) {
        return std::nullopt;
    }
    return v->as_bool();
}

}  // namespace detail

/// Parses an evacuate body.
[[nodiscard]] inline auto parse_evacuation(std::string_view body) -> parsed<evacuation_request> {
    using out = evacuation_request;
    const auto o = detail::object_of(body);
    if (!o) {
        return refused<out>(o.error);
    }
    evacuation_request r;
    const auto* node = o->if_contains("node");
    if (node == nullptr) {
        return refused<out>("\"node\" is required");
    }
    const auto id = detail::id_from(*node);
    if (!id) {
        return refused<out>(id.error);
    }
    r.node = *id;
    const auto* t = o->if_contains("targets");
    const auto* arr = t != nullptr ? t->if_array() : nullptr;
    if (arr == nullptr || arr->empty() || arr->size() > k_max_targets) {
        return refused<out>("\"targets\" must be an array of 1 to " +
                            std::to_string(k_max_targets) + " node ids");
    }
    for (const auto& e : *arr) {
        const auto tid = detail::id_from(e);
        if (!tid) {
            return refused<out>(tid.error);
        }
        if (*tid == r.node) {
            return refused<out>("the node being evacuated cannot be its own target");
        }
        if (std::find(r.targets.begin(), r.targets.end(), *tid) == r.targets.end()) {
            r.targets.push_back(*tid);
        }
    }
    if (const auto* rep = o->if_contains("replicas")) {
        std::int64_t value = -1;
        if (const auto* n = rep->if_int64()) {
            value = *n;
        } else if (const auto* u = rep->if_uint64(); u != nullptr && *u <= k_max_replicas) {
            value = static_cast<std::int64_t>(*u);
        }
        if (value < 1 || value > static_cast<std::int64_t>(k_max_replicas)) {
            return refused<out>("\"replicas\" must be 1 to " + std::to_string(k_max_replicas));
        }
        r.replicas = static_cast<std::size_t>(value);
    }
    const auto fan = detail::flag(*o, "fan_out", true);
    if (!fan) {
        return refused<out>("\"fan_out\" must be true or false");
    }
    r.fan_out = *fan;
    return {.value = std::move(r), .error = {}};
}

[[nodiscard]] inline auto to_json(const evacuation_request& r) -> std::string {
    boost::json::array targets;
    for (const auto& t : r.targets) {
        targets.emplace_back(kythira::host_node_id_text(t));
    }
    return boost::json::serialize(boost::json::object{
        {"node", kythira::host_node_id_text(r.node)},
        {"targets", std::move(targets)},
        {"replicas", static_cast<std::uint64_t>(r.replicas)},
        {"fan_out", r.fan_out},
    });
}

/// What a data node sees of the group's membership and the job.
struct status {
    kythira::host_node_id self{};
    /// The group's configuration as this node's replica holds it; empty
    /// without a replica.
    std::vector<kythira::host_node_id> voters;
    std::vector<kythira::host_node_id> learners;
    bool leader = false;
    /// The job running here; nullopt without one.
    std::optional<evacuation_request> job;
    /// The last step this node took or waited on as leader ("done",
    /// "add_replica", ...), and its last error.
    std::string action;
    std::string error;
    /// The job's evacuee holds no voter or learner seat in `voters` and
    /// `learners` (only meaningful on the leader, whose view is current).
    bool done = false;
    /// The topic groups are placed on subsets of the data nodes
    /// (SNS_GROUP_REPLICAS), so no one node sees every group: `done` is
    /// then this node's view of the groups it holds (true on the evacuee,
    /// whose removed replicas may never hear of their removal), and the
    /// move is done once every data node says so.
    bool groups_apart = false;
    /// With `groups_apart`: the topic groups this node holds a replica
    /// of, and how many groups there are. A group held by no node but the
    /// evacuee has not moved yet, whatever the others' `done` says.
    std::vector<std::uint32_t> groups_held;
    std::uint32_t topic_groups = 0;
};

[[nodiscard]] inline auto to_json(const status& s) -> std::string {
    const auto ids = [](const std::vector<kythira::host_node_id>& v) {
        boost::json::array a;
        for (const auto& id : v) {
            a.emplace_back(kythira::host_node_id_text(id));
        }
        return a;
    };
    boost::json::object o{
        {"node", kythira::host_node_id_text(s.self)},
        {"voters", ids(s.voters)},
        {"learners", ids(s.learners)},
        {"leader", s.leader},
        {"action", s.action},
        {"done", s.done},
    };
    if (s.groups_apart) {
        o["groups_apart"] = true;
        boost::json::array held;
        for (const auto g : s.groups_held) {
            held.emplace_back(g);
        }
        o["groups_held"] = std::move(held);
        o["topic_groups"] = s.topic_groups;
    }
    if (!s.error.empty()) {
        o["error"] = s.error;
    }
    if (s.job) {
        std::error_code ec;
        o["job"] = boost::json::parse(to_json(*s.job), ec);
    }
    return boost::json::serialize(o);
}

/// Parses a status body (what an operator's tool or a test reads).
[[nodiscard]] inline auto parse_status(std::string_view body) -> parsed<status> {
    const auto o = detail::object_of(body);
    if (!o) {
        return refused<status>(o.error);
    }
    status s;
    const auto ids = [&](std::string_view key,
                         std::vector<kythira::host_node_id>& out) -> std::string {
        const auto* v = o->if_contains(key);
        const auto* a = v != nullptr ? v->if_array() : nullptr;
        if (a == nullptr) {
            return "\"" + std::string(key) + "\" must be an array";
        }
        for (const auto& e : *a) {
            const auto id = detail::id_from(e);
            if (!id) {
                return id.error;
            }
            out.push_back(*id);
        }
        return {};
    };
    const auto* node = o->if_contains("node");
    if (node == nullptr) {
        return refused<status>("\"node\" is required");
    }
    const auto self = detail::id_from(*node);
    if (!self) {
        return refused<status>(self.error);
    }
    s.self = *self;
    for (const auto& [key, list] : {std::pair{std::string_view("voters"), &s.voters},
                                    std::pair{std::string_view("learners"), &s.learners}}) {
        if (auto why = ids(key, *list); !why.empty()) {
            return refused<status>(std::move(why));
        }
    }
    s.leader = detail::flag(*o, "leader", false).value_or(false);
    s.done = detail::flag(*o, "done", false).value_or(false);
    s.groups_apart = detail::flag(*o, "groups_apart", false).value_or(false);
    if (const auto* h = o->if_contains("groups_held"); h != nullptr && h->is_array()) {
        for (const auto& g : h->as_array()) {
            if (g.is_int64() && g.as_int64() >= 0) {
                s.groups_held.push_back(static_cast<std::uint32_t>(g.as_int64()));
            }
        }
    }
    if (const auto* n = o->if_contains("topic_groups"); n != nullptr && n->is_int64()) {
        s.topic_groups = static_cast<std::uint32_t>(n->as_int64());
    }
    if (const auto* a = o->if_contains("action"); a != nullptr && a->is_string()) {
        s.action = std::string(a->as_string());
    }
    if (const auto* e = o->if_contains("error"); e != nullptr && e->is_string()) {
        s.error = std::string(e->as_string());
    }
    if (const auto* j = o->if_contains("job"); j != nullptr && j->is_object()) {
        const auto job = parse_evacuation(boost::json::serialize(*j));
        if (!job) {
            return refused<status>("\"job\": " + job.error);
        }
        s.job = *job;
    }
    return {.value = std::move(s), .error = {}};
}

// ---- the routes -----------------------------------------------------------

/// A membership route's answer.
struct answer {
    unsigned status = 200;
    std::string body;
};

/// What a data node does for the routes; the module supplies it.
struct handlers {
    std::function<answer(const evacuation_request&)> evacuate;
    std::function<answer()> status;
    std::function<answer(bool fan_out)> cancel;
    std::function<answer()> release;
    std::function<answer(const kythira::replica_migration::store_move_request&)> store_move;
    std::function<answer()> store_status;
};

/// Answers one membership request (the listener has checked the caller).
[[nodiscard]] inline auto serve(const handlers& h, std::string_view path, std::string_view body)
    -> answer {
    const auto error = [](unsigned code, std::string why) {
        return answer{code, boost::json::serialize(boost::json::object{{"error", std::move(why)}})};
    };
    if (path == k_evacuate_path) {
        const auto r = parse_evacuation(body);
        if (!r) {
            return error(400, r.error);
        }
        return h.evacuate(*r);
    }
    if (path == k_status_path) {
        return h.status();
    }
    if (path == k_cancel_path) {
        const auto o = detail::object_of(body.empty() ? std::string_view("{}") : body);
        if (!o) {
            return error(400, o.error);
        }
        const auto fan = detail::flag(*o, "fan_out", true);
        if (!fan) {
            return error(400, "\"fan_out\" must be true or false");
        }
        return h.cancel(*fan);
    }
    if (path == k_release_path) {
        return h.release();
    }
    if (path == k_store_path) {
        std::string why;
        const auto r = kythira::replica_migration::parse_store_move_request(body, why);
        if (!r) {
            return error(400, why);
        }
        return h.store_move(*r);
    }
    if (path == k_store_status_path) {
        return h.store_status();
    }
    return error(404, "no such membership route");
}

}  // namespace kythira::sns::membership
