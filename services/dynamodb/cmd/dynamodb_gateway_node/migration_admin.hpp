// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0
#pragma once

// A DynamoDB data node's live migration calls
// (.kiro/specs/dynamodb-independent-layers/ task 7, Requirements 11.1 and
// 11.2): the `evacuate` job over core's `replica_evacuator`, its status
// merged across the data nodes, the evacuee's release, and the descriptor
// lookup a joining node's lazy replica creation asks its peers. The
// change log's in-place store move (`store-move`, `store-move/status`) is
// this node's own, so the route hands it to the node.
//
// The contract is Kinesis's (independent-layers task 13), and the bodies
// are core's (raft/replica_migration_wire.hpp); what is DynamoDB's is the
// route (`POST /_kythira/dynamodb/v1/admin/<op>`, migration.hpp) and the
// transport: every call is signed with the forward secret over its path
// and body and travels over `forward_client::post`, the same channel the
// node's other internal routes use.
//
// Only the cluster's own host is evacuated. The strong host's voters span
// three regions and are placed by their own configuration.

#include <kythira/dynamodb/forward_link.hpp>
#include <kythira/dynamodb/gateway.hpp>
#include <kythira/dynamodb/migration.hpp>

#include <raft/beast_https_server.hpp>
#include <raft/host_node_id.hpp>
#include <raft/replica_evacuation.hpp>
#include <raft/replica_migration_wire.hpp>

#include <boost/json.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

namespace dynamodb_gateway {

namespace migration_wire = kythira::replica_migration;

/// One peer gateway's answer to admin call `op`, or none when it was not
/// reached or answered anything but `want`.
[[nodiscard]] inline auto admin_call(const kythira::dynamodb::forward_client& client,
                                     const kythira::dynamodb::forward_peer& peer,
                                     std::string_view op, const std::string& body,
                                     unsigned want = 200) -> std::optional<std::string> {
    const auto path = std::string(kythira::dynamodb::migration::k_admin_prefix) + std::string(op);
    const auto reply = client.post(peer, path, body);
    if (!reply.answered || reply.status != want) {
        return std::nullopt;
    }
    return reply.body;
}

/// The descriptor of `group` a peer in `peers` answers (`descriptor`): the
/// first that leads it, else the first that holds it. For
/// `multi_raft_config::lookup_descriptor` on a joining node.
template<typename Descriptor>
[[nodiscard]] auto lookup_descriptor_from_peers(
    const kythira::dynamodb::forward_client& client,
    const std::vector<kythira::dynamodb::forward_peer>& peers, std::uint64_t group)
    -> std::optional<Descriptor> {
    std::optional<Descriptor> held;
    const auto body = boost::json::serialize(boost::json::object{{"group", group}});
    for (const auto& peer : peers) {
        const auto answer = admin_call(client, peer, "descriptor", body);
        if (!answer) {
            continue;
        }
        std::string why;
        auto d = migration_wire::parse_descriptor_json<Descriptor>(*answer, why);
        if (!d) {
            continue;
        }
        if (answer->find("\"leader\":true") != std::string::npos) {
            return d;
        }
        if (!held) {
            held = std::move(d);
        }
    }
    return held;
}

template<typename RaftHost> class migration_admin {
public:
    using evacuator_type = kythira::replica_evacuator<RaftHost>;
    using request = kythira::https::request;
    using response = kythira::https::response;

    struct hooks {
        /// Makes a target reachable: its Raft URL and gateway.
        std::function<void(const migration_wire::migration_target&)> _learn_target;
        /// Every other data node's gateway.
        std::function<std::vector<kythira::dynamodb::forward_peer>()> _peer_gateways;
        /// The node was released: write the marker.
        std::function<void()> _release;
        /// The node is an evacuation's target again: withdraw a release, so
        /// a restart without the data role refuses rather than deleting
        /// replicas it now holds.
        std::function<void()> _unrelease;
        /// `store-move` (start one) and `store-move/status`: the change
        /// log's in-place store move. 404 when unset.
        std::function<response(const request&, bool status)> _store_move;
        std::function<void(const std::string&)> _log;
    };

    migration_admin(RaftHost& raft, kythira::host_node_id self, std::size_t replicas,
                    const kythira::dynamodb::forward_client& client, hooks h)
        : _raft(raft),
          _self(std::move(self)),
          _replicas(replicas),
          _client(client),
          _hooks(std::move(h)),
          _evacuator(raft) {}

    migration_admin(const migration_admin&) = delete;
    auto operator=(const migration_admin&) -> migration_admin& = delete;
    migration_admin(migration_admin&&) = delete;
    auto operator=(migration_admin&&) -> migration_admin& = delete;
    ~migration_admin() { stop(); }

    void stop() {
        _running.store(false, std::memory_order_release);
        if (_thread.joinable()) {
            _thread.join();
        }
    }

    /// One call: `op` is the path after the admin prefix.
    auto handle(const request& req, std::string_view op) -> response {
        if (op == "evacuate") {
            return start_evacuation(req);
        }
        if (op == "evacuate/status") {
            return json(req, 200, scope_is_node(req.body()) ? node_status() : cluster_status());
        }
        if (op == "evacuate/cancel") {
            _evacuator.cancel();
            {
                const std::scoped_lock lock(_mu);
                _last = {};
            }
            if (!scope_is_node(req.body())) {
                const auto body = boost::json::serialize(boost::json::object{{"scope", "node"}});
                for (const auto& gw : _hooks._peer_gateways()) {
                    (void)admin_call(_client, gw, "evacuate/cancel", body);
                }
            }
            return json(req, 200, R"({"cancelled":true})");
        }
        if (op == "release") {
            if (leads_any()) {
                return json(req, 409, R"({"message":"this node still leads a group"})");
            }
            if (!migration_wire::released_by(cluster_status(), kythira::host_node_id_text(_self))) {
                return json(
                    req, 409,
                    R"({"message":"no finished evacuation of this node on every data node"})");
            }
            _hooks._release();
            return json(req, 200, R"({"released":true})");
        }
        if (op == "descriptor") {
            return descriptor(req);
        }
        if ((op == "store-move" || op == "store-move/status") && _hooks._store_move) {
            return _hooks._store_move(req, op == "store-move/status");
        }
        return kythira::dynamodb::gateway_detail::text_reply(boost::beast::http::status::not_found,
                                                             req.version(), "not found\n");
    }

    /// This node's view of the job.
    [[nodiscard]] auto node_status() -> std::string {
        const auto job = _evacuator.current();
        std::vector<std::uint64_t> held;
        for (const auto& g : _raft.group_ids()) {
            held.push_back(static_cast<std::uint64_t>(g));
        }
        const std::scoped_lock lock(_mu);
        return migration_wire::node_status_json(
            _self, job ? std::optional<kythira::host_node_id>(job->_evacuee) : std::nullopt, held,
            _last);
    }

    /// Every data node's view merged.
    [[nodiscard]] auto cluster_status() -> std::string {
        std::vector<migration_wire::peer_view> views;
        const auto body = boost::json::serialize(boost::json::object{{"scope", "node"}});
        for (const auto& gw : _hooks._peer_gateways()) {
            views.push_back(
                migration_wire::peer_view{gw.host + ":" + std::to_string(gw.port),
                                          admin_call(_client, gw, "evacuate/status", body)});
        }
        return migration_wire::merge_evacuation_views(node_status(), views);
    }

private:
    static auto json(const request& req, unsigned status, std::string body) -> response {
        response res{static_cast<boost::beast::http::status>(status), req.version()};
        res.set(boost::beast::http::field::content_type, "application/json");
        res.body() = std::move(body);
        res.prepare_payload();
        return res;
    }

    static auto message(std::string_view why) -> std::string {
        return boost::json::serialize(boost::json::object{{"message", why}});
    }

    /// Whether a body asks for this node's view alone: `{"scope":"node"}`.
    [[nodiscard]] static auto scope_is_node(std::string_view body) -> bool {
        std::error_code ec;
        const auto v = boost::json::parse(body, ec);
        if (ec || !v.is_object()) {
            return false;
        }
        const auto* s = v.as_object().if_contains("scope");
        return s != nullptr && s->is_string() && s->as_string() == "node";
    }

    /// Whether this node leads a group it is still a voter of.
    [[nodiscard]] auto leads_any() -> bool {
        for (const auto& g : _raft.group_ids()) {
            auto* n = _raft.group_node(g);
            if (n != nullptr && n->is_leader()) {
                const auto m = n->current_membership();
                if (std::find(m.voters.begin(), m.voters.end(), _self) != m.voters.end()) {
                    return true;
                }
            }
        }
        return false;
    }

    auto start_evacuation(const request& req) -> response {
        std::string why;
        auto r = migration_wire::parse_evacuation_request(req.body(), why);
        if (!r) {
            return json(req, 400, message(why));
        }
        for (const auto& t : r->_targets) {
            if (!t._raft.empty() || !t._gateway.empty()) {
                _hooks._learn_target(t);
            }
            if (t._id == _self && _hooks._unrelease) {
                _hooks._unrelease();
            }
        }
        typename evacuator_type::job job;
        job._evacuee = r->_node;
        for (const auto& t : r->_targets) {
            job._targets.push_back(t._id);
        }
        job._replicas = r->_replicas != 0 ? r->_replicas : _replicas;
        _evacuator.start(job);
        {
            const std::scoped_lock lock(_mu);
            _last = {};
        }
        _hooks._log("migration: evacuating node " + kythira::host_node_id_text(r->_node) + " to " +
                    std::to_string(r->_targets.size()) + " target(s), " +
                    std::to_string(job._replicas) + " voters per group");
        ensure_thread();
        if (r->_fan_out) {
            auto relay = *r;
            relay._fan_out = false;
            const auto body = migration_wire::serialize(relay);
            for (const auto& gw : _hooks._peer_gateways()) {
                if (!admin_call(_client, gw, "evacuate", body, 202)) {
                    _hooks._log("migration: peer " + gw.host + ":" + std::to_string(gw.port) +
                                " did not take the evacuation; the groups it leads wait for it");
                }
            }
        }
        return json(req, 202, R"({"started":true})");
    }

    void ensure_thread() {
        if (_running.exchange(true, std::memory_order_acq_rel)) {
            return;
        }
        _thread = std::thread([this] {
            while (_running.load(std::memory_order_acquire)) {
                try {
                    auto p = _evacuator.pass();
                    const std::scoped_lock lock(_mu);
                    _last = std::move(p);
                } catch (const std::exception& e) {
                    _hooks._log(std::string("migration: pass failed: ") + e.what());
                }
                std::this_thread::sleep_for(std::chrono::milliseconds{200});
            }
        });
    }

    auto descriptor(const request& req) -> response {
        std::error_code ec;
        const auto v = boost::json::parse(req.body(), ec);
        const auto* g = (!ec && v.is_object()) ? v.as_object().if_contains("group") : nullptr;
        std::uint64_t group = 0;
        if (g != nullptr) {
            group = g->to_number<std::uint64_t>(ec);
        }
        if (g == nullptr || ec) {
            return json(req, 400, message("\"group\" must be a non-negative number"));
        }
        const auto id = static_cast<typename evacuator_type::group_id_type>(group);
        auto d = kythira::live_descriptor(_raft, id);
        if (!d) {
            return json(req, 404, message("no replica of that group here"));
        }
        auto* n = _raft.group_node(id);
        auto body = migration_wire::descriptor_json(*d);
        // A leader's answer is the freshest; say so for the asker.
        body.pop_back();
        body +=
            std::string(",\"leader\":") + (n != nullptr && n->is_leader() ? "true" : "false") + "}";
        return json(req, 200, std::move(body));
    }

    RaftHost& _raft;
    kythira::host_node_id _self;
    std::size_t _replicas;
    const kythira::dynamodb::forward_client& _client;
    hooks _hooks;
    evacuator_type _evacuator;
    std::mutex _mu;
    typename evacuator_type::pass_type _last;
    std::atomic<bool> _running{false};
    std::thread _thread;
};

}  // namespace dynamodb_gateway
