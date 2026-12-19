// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file redis_front_end_cluster_member_impl.hpp
/// @brief The front end's Redis Cluster members: `KYTHIRA.CLUSTER
///        JOIN|LEAVE|MEMBERS` and the member job that runs the bus
///        (.kiro/specs/redis-migration-tooling/ task 13; Requirements
///        15.1, 15.3, 15.6-15.8; design Component 8 "Members").
///
/// Included at the end of redis_front_end_impl.hpp, whose helpers it uses.
///
/// `JOIN` reads the cluster from the seed (`CLUSTER NODES`), every node's
/// `INFO server` (each must run the same pinned version: the member has
/// one dialect) and `cluster-node-timeout`, then writes one member job per
/// member and starts the ones this gateway has bus ports for. Any gateway
/// with `KYTHIRA_REDIS_CLUSTER_BUS_PORT` set runs members: the job scan
/// claims a member whose lease ran out, restores it from its record and
/// pings its peers from this gateway's address, which the nodes adopt
/// (`redis_cluster_member::restore`). The lease is a third of the node
/// timeout, renewed every second with the member's state.
///
/// A member needs no credentials for the bus (it has none); the job keeps
/// the seed's for `LEAVE` and the slot moves of task 14, by reference, or
/// in this front end's memory for an inline password.

#include <kythira/redis/redis_cluster_member_record.hpp>
#include <kythira/redis/redis_cluster_member_service.hpp>
#include <kythira/redis/redis_cluster_member_view.hpp>

#include <netdb.h>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <future>
#include <memory>
#include <mutex>
#include <optional>
#include <random>
#include <set>
#include <string>
#include <thread>
#include <vector>

namespace kythira {

namespace redis_gateway_detail {

/// One authenticated RESP connection to a node of a Redis Cluster.
class cluster_node_client {
public:
    cluster_node_client(const std::shared_ptr<boost::asio::ssl::context>& tls,
                        const redis_replicaof_options& e, const std::string& host,
                        std::uint16_t port, const std::string& version)
        : _link(std::make_unique<redis_forward_link>(tls)) {
        _link->set_deadline(std::chrono::steady_clock::now() + std::chrono::seconds{10});
        _link->connect(host, port);
        _io = std::make_unique<forward_psync_link>(*_link);
        _client = std::make_unique<redis_remote_client>(*_io);
        if (e._password) {
            auto reply = e._user ? _client->call({"AUTH", *e._user, *e._password})
                                 : _client->call({"AUTH", *e._password});
            if (reply.is_error()) {
                throw std::runtime_error(host + ":" + std::to_string(port) +
                                         " refused AUTH: " + reply._text);
            }
        }
        (void)_client->pipeline(redis_peer_introduction(version));
    }

    auto call(const std::vector<std::string>& argv) -> redis_reply { return _client->call(argv); }

private:
    std::unique_ptr<redis_forward_link> _link;
    std::unique_ptr<forward_psync_link> _io;
    std::unique_ptr<redis_remote_client> _client;
};

/// `host` as an IP literal, resolving a name; empty when it has none.
inline auto cluster_ip_of(const std::string& host) -> std::string {
    boost::system::error_code ec;
    (void)boost::asio::ip::make_address(host, ec);
    if (!ec) {
        return host;
    }
    addrinfo hints{};
    hints.ai_socktype = SOCK_STREAM;
    addrinfo* res = nullptr;
    if (getaddrinfo(host.c_str(), nullptr, &hints, &res) != 0 || res == nullptr) {
        return {};
    }
    std::array<char, NI_MAXHOST> text{};
    const auto rc = getnameinfo(res->ai_addr, res->ai_addrlen, text.data(),
                                static_cast<socklen_t>(text.size()), nullptr, 0, NI_NUMERICHOST);
    freeaddrinfo(res);
    return rc == 0 ? std::string(text.data()) : std::string{};
}

}  // namespace redis_gateway_detail

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::member_lease_ms(const redis_migration_job& j) const
    -> std::uint64_t {
    std::uint64_t timeout = 15000;
    if (auto it = j._options.find(std::string(redis_member_option::node_timeout));
        it != j._options.end()) {
        (void)std::from_chars(it->second.data(), it->second.data() + it->second.size(), timeout);
    }
    return redis_member_lease_ms(timeout);
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::take_member_bus_port() -> std::uint16_t {
    if (_config._cluster_bus_port == 0) {
        return 0;
    }
    std::lock_guard lock(_member_ports_mutex);
    for (std::uint32_t i = 0; i < _config._cluster_bus_ports; ++i) {
        const auto p = static_cast<std::uint16_t>(_config._cluster_bus_port + i);
        if (p != 0 && _member_bus_ports.insert(p).second) {
            return p;
        }
    }
    return 0;
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::give_member_bus_port(std::uint16_t port) -> void {
    std::lock_guard lock(_member_ports_mutex);
    _member_bus_ports.erase(port);
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::member_bus_port_free() -> bool {
    if (_config._cluster_bus_port == 0) {
        return false;
    }
    std::lock_guard lock(_member_ports_mutex);
    return _member_bus_ports.size() < _config._cluster_bus_ports;
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::handle_kythira_cluster(session& s,
                                                                    const resp_command& cmd)
    -> std::string {
    const auto& a = cmd._argv;
    if (a.size() < 2) {
        return s._writer.error("ERR wrong number of arguments for 'kythira.cluster' command");
    }
    if (auto e = authorize(s, "KYTHIRA.CLUSTER", {})) {
        return *e;
    }
    const auto sub = resp_to_upper(a[1]);
    if (sub == "JOIN") {
        return cluster_join(s, cmd);
    }
    if (sub == "LEAVE" && a.size() == 2) {
        return cluster_leave(s);
    }
    if (sub == "MEMBERS" && a.size() == 2) {
        try {
            std::vector<std::string> out;
            for (const auto& r : migration_store()->list()) {
                if (r._job._kind == redis_migration_kind::cluster_member &&
                    !redis_migration_finished(r._job._state)) {
                    out.push_back(migration_job_reply(s, r._job));
                }
            }
            return s._writer.array(out);
        } catch (const std::exception& e) {
            return s._writer.error(std::string("ERR migration job store: ") + e.what());
        }
    }
    return s._writer.error("ERR unknown subcommand or wrong number of arguments for '" + a[1] +
                           "'. Try KYTHIRA.CLUSTER JOIN|LEAVE|MEMBERS.");
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::cluster_join(session& s, const resp_command& cmd)
    -> std::string {
    const auto& a = cmd._argv;
    // JOIN <host:port> | JOIN <host> <port>, then MEMBERS n and the
    // endpoint options of the other migration commands.
    std::string host;
    std::uint16_t port = 0;
    std::size_t i = 2;
    if (a.size() > 2) {
        if (auto hp = redis_parse_endpoint(a[2])) {
            std::tie(host, port) = *hp;
            i = 3;
        } else if (a.size() > 3) {
            unsigned p = 0;
            const auto& t = a[3];
            if (std::from_chars(t.data(), t.data() + t.size(), p).ptr == t.data() + t.size() &&
                p > 0 && p < 65536) {
                host = a[2];
                port = static_cast<std::uint16_t>(p);
                i = 4;
            }
        }
    }
    if (host.empty()) {
        return s._writer.error(
            "ERR syntax: KYTHIRA.CLUSTER JOIN <host:port> [MEMBERS n] "
            "[USER u] [PASSWORD p|PASSWORD-FILE f|PASSWORD-ENV v] [TLS ...]");
    }
    std::uint32_t members = 1;
    redis_replicaof_options e;
    e._host = host;
    e._port = port;
    for (; i < a.size(); ++i) {
        const auto opt = resp_to_upper(a[i]);
        if (opt == "MEMBERS" && i + 1 < a.size()) {
            const auto& t = a[++i];
            if (std::from_chars(t.data(), t.data() + t.size(), members).ptr !=
                    t.data() + t.size() ||
                members == 0 || members > 16) {
                return s._writer.error("ERR MEMBERS must be 1-16");
            }
        } else if (!redis_take_endpoint_option(opt, a, i, e)) {
            return s._writer.error("ERR syntax error near '" + a[i] + "'");
        }
    }
    if (_config._cluster_bus_port == 0) {
        return s._writer.error(
            "ERR this gateway serves no cluster members: set KYTHIRA_REDIS_CLUSTER_BUS_PORT");
    }
    if (auto err = redis_check_endpoint_options(e)) {
        return s._writer.error(*err);
    }
    if (auto err = prepare_migration_endpoint(e)) {
        return s._writer.error(*err);
    }
    if (auto err = redis_resolve_password(e, redis_gateway_detail::process_env)) {
        return s._writer.error("ERR " + *err);
    }
    auto store = migration_store();
    try {
        for (const auto& r : store->list()) {
            if (r._job._kind == redis_migration_kind::cluster_member &&
                !redis_migration_finished(r._job._state)) {
                return s._writer.error("ERR this cluster is already a member of " + r._job._source +
                                       "; KYTHIRA.CLUSTER LEAVE first");
            }
        }
    } catch (const std::exception& ex) {
        return s._writer.error(std::string("ERR migration job store: ") + ex.what());
    }

    // The cluster as the seed sees it, and every node's version.
    std::shared_ptr<boost::asio::ssl::context> tls;
    std::optional<redis_bus_dialect> dialect;
    std::uint64_t node_timeout = 15000;
    redis_cluster_nodes_line seed;
    try {
        if (e._tls) {
            tls = redis_gateway_detail::replica_tls_context(e);
        }
        redis_gateway_detail::cluster_node_client c(tls, e, host, port, _config._kythira_version);
        auto nodes_reply = c.call({"CLUSTER", "NODES"});
        if (nodes_reply.is_error()) {
            return s._writer.error("ERR the seed is not a Redis Cluster node: " +
                                   nodes_reply._text);
        }
        auto nodes = redis_parse_cluster_nodes(nodes_reply._text);
        if (!nodes) {
            return s._writer.error("ERR " + nodes.error());
        }
        bool found_self = false;
        for (const auto& n : *nodes) {
            if (n.has("myself")) {
                seed = n;
                found_self = true;
            }
        }
        if (!found_self) {
            return s._writer.error("ERR the seed's CLUSTER NODES has no myself line");
        }
        if (seed._ip.empty()) {
            seed._ip = redis_gateway_detail::cluster_ip_of(host);
        }
        for (const auto& n : *nodes) {
            if (n.has("fail") || n.has("noaddr") || n.has("handshake") ||
                n._hostname.starts_with("kythira-")) {
                continue;
            }
            const auto node_host = n.has("myself") ? host : n._ip;
            const auto where = node_host + ":" + std::to_string(n._port);
            redis_gateway_detail::cluster_node_client nc(tls, e, node_host, n._port,
                                                         _config._kythira_version);
            auto info = nc.call({"INFO", "server"});
            auto timeout = nc.call({"CONFIG", "GET", "cluster-node-timeout"});
            const bool config_refused =
                timeout.is_error() && timeout._text.find("unknown") != std::string::npos;
            const auto peer = redis_detect_peer(info._text, node_host, config_refused);
            auto d = redis_bus_dialect_for(peer);
            if (!d) {
                return s._writer.error("ERR " + where + ": " + d.error());
            }
            if (dialect && !(*dialect == *d)) {
                return s._writer.error("ERR the nodes run different versions (" +
                                       redis_member_dialect_text(*dialect) + " and " +
                                       redis_member_dialect_text(*d) + " at " + where +
                                       "); finish the upgrade first");
            }
            dialect = *d;
            if (n.has("myself") && !timeout.is_error() && timeout._elements.size() == 2) {
                const auto& t = timeout._elements[1]._text;
                (void)std::from_chars(t.data(), t.data() + t.size(), node_timeout);
            }
        }
    } catch (const std::exception& ex) {
        return s._writer.error(std::string("ERR ") + ex.what());
    }
    if (!dialect) {
        return s._writer.error("ERR the cluster has no reachable node");
    }

    // One job per member.
    static std::mt19937_64 rng(std::random_device{}());
    static std::mutex rng_mutex;
    const auto now = now_ms();
    std::vector<redis_migration_job> jobs;
    {
        std::lock_guard lock(rng_mutex);
        for (std::uint32_t n = 1; n <= members; ++n) {
            redis_migration_job job;
            const auto node_id = redis_bus_id_text(redis_member_random_id(rng));
            job._id = "cluster-member-" + std::to_string(n) + "-" + node_id.substr(0, 12);
            job._kind = redis_migration_kind::cluster_member;
            job._source = host + ":" + std::to_string(port);
            job._destination = "this cluster";
            job._operator = s._identity ? s._identity->_user : std::string{};
            auto& o = job._options;
            o[std::string(redis_member_option::node_id)] = node_id;
            o[std::string(redis_member_option::shard_id)] =
                redis_bus_id_text(redis_member_random_id(rng));
            o[std::string(redis_member_option::number)] = std::to_string(n);
            o[std::string(redis_member_option::name)] = "kythira-" + std::to_string(n);
            o[std::string(redis_member_option::node_timeout)] = std::to_string(node_timeout);
            o[std::string(redis_member_option::dialect)] = redis_member_dialect_text(*dialect);
            o[std::string(redis_member_option::seed)] =
                seed._ip + ":" + std::to_string(seed._port) + "@" + std::to_string(seed._bus_port);
            if (e._user) {
                o["user"] = *e._user;
            }
            if (e._tls) {
                o["tls"] = "1";
            }
            if (redis_endpoint_portable(e)) {
                job._credentials_ref = redis_endpoint_ref_encode(e);
            }
            jobs.push_back(std::move(job));
        }
    }
    std::vector<std::string> ids;
    try {
        for (auto& job : jobs) {
            if (!redis_endpoint_portable(e)) {
                std::lock_guard lock(_replica_mutex);
                _migration_credentials[job._id] = e;
            }
            if (!redis_migration_create(*store, job, now)) {
                return s._writer.error("ERR migration job id taken, retry");
            }
            ids.push_back(s._writer.bulk(job._options[std::string(redis_member_option::node_id)]));
            audit(s, "KYTHIRA.CLUSTER",
                  "JOIN " + job._source + " as " + job._options["name"] + " (job " + job._id + ")");
            _logger.log(log_level::info, "redis cluster member: created",
                        {{"job", job._id},
                         {"node", job._options[std::string(redis_member_option::node_id)]},
                         {"seed", job._source},
                         {"dialect", job._options[std::string(redis_member_option::dialect)]}});
            // Run the members this gateway has bus ports for; the job scan
            // places the rest on other gateways.
            if (!member_bus_port_free()) {
                continue;
            }
            if (auto claimed = redis_migration_claim(*store, job._id, migration_owner(), now,
                                                     member_lease_ms(job))) {
                start_migration_worker(std::move(*claimed));
            }
        }
    } catch (const std::exception& ex) {
        return s._writer.error(std::string("ERR migration job store: ") + ex.what());
    }
    return s._writer.array(ids);
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::cluster_leave(session& s) -> std::string {
    auto store = migration_store();
    std::vector<redis_migration_job> members;
    try {
        for (const auto& r : store->list()) {
            if (r._job._kind == redis_migration_kind::cluster_member &&
                !redis_migration_finished(r._job._state)) {
                members.push_back(r._job);
            }
        }
    } catch (const std::exception& ex) {
        return s._writer.error(std::string("ERR migration job store: ") + ex.what());
    }
    if (members.empty()) {
        return s._writer.error("ERR this cluster is not a member of a Redis Cluster");
    }
    // Requirement 15.6: a member that owns slots cannot leave.
    for (const auto& m : members) {
        auto it = m._options.find(std::string(redis_member_option::slots));
        if (it != m._options.end() && !it->second.empty()) {
            return s._writer.error("ERR " + m._options.at(std::string(redis_member_option::name)) +
                                   " owns slots " + it->second +
                                   "; KYTHIRA.CLUSTER EXPORT them first");
        }
    }
    // Stop every member (its worker sees the cancel within a second),
    // then make every node forget it.
    std::set<std::string> ids;
    for (const auto& m : members) {
        ids.insert(m._options.at(std::string(redis_member_option::node_id)));
        auto r =
            redis_migration_apply_control(*store, m._id, redis_migration_control::cancel, now_ms());
        if (!r._error.empty()) {
            return s._writer.error(r._error);
        }
    }
    std::string error;
    auto e = migration_endpoint(members.front(), error);
    if (!e) {
        return s._writer.error(
            "ERR the members stopped, but the seed's credentials are gone (" +
            (error.empty() ? std::string("inline password on another gateway") : error) +
            "): run CLUSTER FORGET for them on every node");
    }
    std::int64_t forgotten = 0;
    try {
        std::shared_ptr<boost::asio::ssl::context> tls;
        if (e->_tls) {
            tls = redis_gateway_detail::replica_tls_context(*e);
        }
        redis_gateway_detail::cluster_node_client seed(tls, *e, e->_host, e->_port,
                                                       _config._kythira_version);
        auto nodes = redis_parse_cluster_nodes(seed.call({"CLUSTER", "NODES"})._text);
        if (!nodes) {
            return s._writer.error("ERR " + nodes.error());
        }
        for (const auto& n : *nodes) {
            if (ids.contains(redis_bus_id_text(n._id)) || n.has("fail") || n.has("noaddr")) {
                continue;
            }
            const auto node_host = n.has("myself") ? e->_host : n._ip;
            redis_gateway_detail::cluster_node_client c(tls, *e, node_host, n._port,
                                                        _config._kythira_version);
            for (const auto& id : ids) {
                auto r = c.call({"CLUSTER", "FORGET", id});
                // A node that never knew the member (or already forgot it)
                // answers "Unknown node": it is forgotten there too.
                if (!r.is_error() || r._text.find("Unknown node") != std::string::npos) {
                    ++forgotten;
                }
            }
        }
    } catch (const std::exception& ex) {
        return s._writer.error(std::string("ERR the members stopped, but CLUSTER FORGET failed: ") +
                               ex.what());
    }
    for (const auto& m : members) {
        std::lock_guard lock(_replica_mutex);
        _migration_credentials.erase(m._id);
    }
    audit(s, "KYTHIRA.CLUSTER", "LEAVE " + members.front()._source);
    _logger.log(log_level::info, "redis cluster member: left",
                {{"seed", members.front()._source}, {"members", std::to_string(members.size())}});
    return s._writer.integer(forgotten);
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::cluster_member_view() const
    -> std::shared_ptr<const redis_member_view> {
    std::lock_guard lock(_member_views_mutex);
    return _member_views.empty() ? nullptr : _member_views.begin()->second;
}

/// One member on this gateway: the bus from the member's record, its state
/// written back every second (renewing the lease), until `LEAVE` cancels
/// the job, the lease is lost to another gateway, or the front end stops
/// (which hands the member back for another gateway to take over).
template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::run_cluster_member_job(redis_migration_job job)
    -> void {
    auto store = migration_store();
    const auto epoch = job._lease._epoch;
    const auto bus_port = take_member_bus_port();
    if (bus_port == 0) {
        try {
            redis_migration_release(*store, job._id, epoch, now_ms());
        } catch (const std::exception&) {
            // The lease runs out instead.
        }
        return;
    }
    // The port goes back however the member ends.
    const std::shared_ptr<void> give_back(
        nullptr, [this, bus_port](void*) { give_member_bus_port(bus_port); });
    const auto finish = [&](const std::string& error) {
        _logger.log(log_level::error, "redis cluster member: cannot run",
                    {{"job", job._id}, {"error", error}});
        try {
            redis_migration_finish(*store, job._id, epoch, now_ms(), error);
        } catch (const redis_migration_lease_lost&) {
        }
    };
    // The address the member announces: this gateway's cluster address
    // (its client port; any gateway serves any member's slots), its IP
    // literal or none (each node then uses the link's address).
    std::string announce = _config._cluster_announce;
    if (announce.empty() && _self_address) {
        announce = _self_address();
    }
    std::string ip;
    std::uint16_t port = 0;
    if (auto ep = redis_parse_endpoint(announce)) {
        boost::system::error_code ec;
        (void)boost::asio::ip::make_address(ep->first, ec);
        ip = ec ? std::string{} : ep->first;
        port = ep->second;
    }
    if (port == 0) {
        try {
            port = redis_gateway_detail::parse_listen(_config._listen).second;
        } catch (const std::exception&) {
        }
    }
    auto config = redis_member_config_of(job._options, ip, port, bus_port);
    auto snapshot = redis_member_snapshot_of(job._options);
    if (!config || !snapshot) {
        finish(!config ? config.error() : snapshot.error());
        return;
    }
    const auto lease_ms = member_lease_ms(job);
    std::string bind = "0.0.0.0";
    try {
        bind = redis_gateway_detail::parse_listen(_config._listen).first;
    } catch (const std::exception&) {
    }
    if (bind.empty()) {
        bind = "0.0.0.0";
    }
    const auto address = (ip.empty() ? std::string("?") : ip) + ":" + std::to_string(port) + "@" +
                         std::to_string(bus_port);
    redis_cluster_member_service svc(*config, bind, [this, id = job._id](const std::string& what) {
        _logger.log(log_level::info, "redis cluster member: " + what, {{"job", id}});
    });
    try {
        svc.start();
    } catch (const std::exception& ex) {
        _logger.log(log_level::warning, "redis cluster member: bus port unavailable",
                    {{"job", job._id}, {"port", std::to_string(bus_port)}, {"error", ex.what()}});
        try {
            redis_migration_release(*store, job._id, epoch, now_ms());
        } catch (const std::exception&) {
            // The lease runs out instead.
        }
        return;
    }
    // The catalog can block for a long time on a gateway cut off from it
    // (a proposal on a leader that lost its quorum), so nothing the bus
    // waits on writes the catalog in line: the record is written on a
    // thread of its own, and this thread fences on the last renewal. A
    // holder that has not renewed for two thirds of the lease stops its
    // bus before the lease runs out, so two gateways never speak for one
    // node id.
    struct renewal {
        std::mutex _mutex;
        std::condition_variable _wake;
        std::optional<redis_member_snapshot> _next;  ///< the next state to record
        bool _stop = false;
        std::atomic<std::uint64_t> _renewed_ms{0};
        /// 0: carry on; 1: paused or cancelled (`LEAVE`); 2: lease lost.
        std::atomic<int> _outcome{0};
    };
    const auto r = std::make_shared<renewal>();
    r->_renewed_ms = now_ms();
    const auto fence_ms = lease_ms * 2 / 3;
    const auto release = [&] {
        try {
            redis_migration_release(*store, job._id, epoch, now_ms());
        } catch (const std::exception& ex) {
            // The lease runs out instead.
            _logger.log(log_level::warning, "redis cluster member: not handed back",
                        {{"job", job._id}, {"error", ex.what()}});
        }
    };
    std::thread writer([this, r, store, id = job._id, epoch, lease_ms, address] {
        for (;;) {
            redis_member_snapshot snap;
            {
                std::unique_lock lock(r->_mutex);
                r->_wake.wait(lock, [&] { return r->_stop || r->_next.has_value(); });
                if (r->_stop) {
                    return;
                }
                snap = std::move(*r->_next);
                r->_next.reset();
            }
            try {
                const auto signal = redis_migration_record(
                    *store, id, epoch, now_ms(), lease_ms, [&](redis_migration_job& j) {
                        redis_member_record_snapshot(j._options, snap);
                        j._options[std::string(redis_member_option::address)] = address;
                    });
                r->_renewed_ms = now_ms();
                if (signal != redis_migration_signal::carry_on) {
                    r->_outcome = 1;
                    return;
                }
            } catch (const redis_migration_lease_lost&) {
                r->_outcome = 2;
                return;
            } catch (const std::exception& ex) {
                // The catalog is unreachable for now; the fence decides.
                _logger.log(log_level::warning, "redis cluster member: record not written",
                            {{"job", id}, {"error", ex.what()}});
            }
        }
    });
    // A vote is in the record before its ACK goes out: a holder that lost
    // the lease cannot vote, and none votes twice in an epoch (M4). The
    // bus waits at most a second for the record; a vote not recorded by
    // then is refused (the write may still land: that only marks the
    // epoch voted, which is the safe side).
    std::mutex votes_mutex;
    std::vector<std::thread> votes;
    const auto vote_guard = [&votes_mutex, &votes, store, id = job._id, epoch, lease_ms](
                                std::uint64_t vote_epoch, const redis_bus_node_id&) {
        auto done = std::make_shared<std::promise<bool>>();
        auto answer = done->get_future();
        {
            std::lock_guard lock(votes_mutex);
            votes.emplace_back([done, store, id, epoch, lease_ms, vote_epoch] {
                bool recorded = false;
                try {
                    (void)redis_migration_record(
                        *store, id, epoch, now_ms(), lease_ms, [&](redis_migration_job& j) {
                            recorded = redis_member_record_vote(j._options, vote_epoch);
                        });
                } catch (const std::exception&) {
                    recorded = false;
                }
                done->set_value(recorded);
            });
        }
        return answer.wait_for(std::chrono::seconds{1}) == std::future_status::ready &&
               answer.get();
    };
    const bool fresh = snapshot->_peers.empty();
    svc.with_member([&](redis_cluster_member& m) {
        m.set_vote_guard(vote_guard);
        m.restore(*snapshot, redis_cluster_member_service::now_ms());
        return 0;
    });
    if (fresh) {
        auto seed = redis_member_peers_parse(std::string(40, '0') + " " +
                                             job._options[std::string(redis_member_option::seed)]);
        if (seed && seed->size() == 1) {
            const auto& p = seed->front();
            svc.meet(p._ip, p._port, p._bus_port);
        }
    }
    _logger.log(log_level::info,
                fresh ? "redis cluster member: joining" : "redis cluster member: taking over",
                {{"job", job._id},
                 {"node", job._options[std::string(redis_member_option::node_id)]},
                 {"address", address},
                 {"lease-epoch", std::to_string(epoch)}});
    // Clients read the cluster from the member's latest view (task 13c),
    // published every tick and withdrawn before the bus stops.
    const auto self_id = job._options[std::string(redis_member_option::node_id)];
    const auto publish_view = [&] {
        auto view = std::make_shared<const redis_member_view>(
            svc.with_member([](redis_cluster_member& m) { return redis_member_view_of(m); }));
        std::lock_guard lock(_member_views_mutex);
        _member_views[self_id] = std::move(view);
    };
    publish_view();
    bool hand_back = false;
    for (int tick = 0;; ++tick) {
        std::this_thread::sleep_for(std::chrono::milliseconds{100});
        publish_view();
        if (_migration_stopping.load() || !_running.load()) {
            hand_back = true;
            break;
        }
        if (const auto o = r->_outcome.load(); o != 0) {
            _logger.log(o == 1 ? log_level::info : log_level::warning,
                        o == 1 ? "redis cluster member: left the cluster or paused"
                               : "redis cluster member: lease lost to another gateway",
                        {{"job", job._id}});
            break;
        }
        if (now_ms() - r->_renewed_ms.load() >= fence_ms) {
            _logger.log(log_level::warning,
                        "redis cluster member: lease not renewed in time; bus stopped",
                        {{"job", job._id}});
            break;
        }
        if (tick % 10 == 9) {
            auto snap = svc.with_member([](redis_cluster_member& m) { return m.snapshot(); });
            std::lock_guard lock(r->_mutex);
            r->_next = std::move(snap);
            r->_wake.notify_one();
        }
    }
    // The bus first: whatever the catalog does next, this gateway no
    // longer speaks for the member, nor answers clients for it.
    {
        std::lock_guard lock(_member_views_mutex);
        _member_views.erase(self_id);
    }
    svc.stop();
    {
        std::lock_guard lock(r->_mutex);
        r->_stop = true;
        r->_wake.notify_one();
    }
    writer.join();
    {
        std::lock_guard lock(votes_mutex);
        for (auto& t : votes) {
            t.join();
        }
    }
    if (hand_back && r->_outcome.load() == 0) {
        release();
        _logger.log(log_level::info, "redis cluster member: handed back for another gateway",
                    {{"job", job._id}});
    }
}

}  // namespace kythira
