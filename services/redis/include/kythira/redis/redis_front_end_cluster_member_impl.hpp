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
/// timeout, renewed four times a lease (at most every second) with the
/// member's state.
///
/// A member needs no credentials for the bus (it has none); the job keeps
/// the seed's for `LEAVE` and the slot moves of task 14, by reference, or
/// in this front end's memory for an inline password.

#include <kythira/redis/redis_cluster_member_record.hpp>
#include <kythira/redis/redis_cluster_member_service.hpp>
#include <kythira/redis/redis_cluster_member_view.hpp>

#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/address.hpp>
#include <boost/asio/ip/udp.hpp>

#include <netdb.h>

#include <algorithm>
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

    /// Each exchange gets its own deadline, so a connection may serve a
    /// whole slot move (`MIGRATE` waits up to 10 s itself).
    auto call(const std::vector<std::string>& argv) -> redis_reply {
        _link->set_deadline(std::chrono::steady_clock::now() + k_exchange_timeout);
        return _client->call(argv);
    }

    /// The commands sent at once, then every reply in order.
    auto pipeline(const std::vector<std::vector<std::string>>& cmds) -> std::vector<redis_reply> {
        _link->set_deadline(std::chrono::steady_clock::now() + k_exchange_timeout);
        return _client->pipeline(cmds);
    }

private:
    static constexpr std::chrono::seconds k_exchange_timeout{15};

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

/// The local IP this host sends from toward `ip` (a UDP connect picks the
/// route and sends nothing); empty when `ip` is empty or unroutable.
inline auto local_ip_toward(const std::string& ip) -> std::string {
    boost::system::error_code ec;
    const auto to = boost::asio::ip::make_address(cluster_ip_of(ip), ec);
    if (ec) {
        return {};
    }
    boost::asio::io_context io;
    boost::asio::ip::udp::socket sock(io);
    (void)sock.open(to.is_v4() ? boost::asio::ip::udp::v4() : boost::asio::ip::udp::v6(), ec);
    if (!ec) {
        (void)sock.connect({to, 9}, ec);
    }
    if (ec) {
        return {};
    }
    const auto local = sock.local_endpoint(ec);
    return ec ? std::string{} : local.address().to_string();
}

}  // namespace redis_gateway_detail

/// How long an export batch waits after marking its keys in flight, for
/// commands already past the check to finish (task 14b; M6).
inline constexpr std::uint64_t k_member_export_grace_ms = 100;

/// The most slots one import or export step moves together (`STEP n`).
inline constexpr std::uint64_t k_member_max_step = 1024;

/// A `STEP` value as a number of slots, 0 when out of range.
[[nodiscard]] inline auto redis_member_step(std::string_view text) -> std::uint64_t {
    std::uint64_t v = 0;
    if (std::from_chars(text.data(), text.data() + text.size(), v).ptr !=
            text.data() + text.size() ||
        v > k_member_max_step) {
        return 0;
    }
    return v;
}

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
    if (sub == "IMPORT") {
        return cluster_import(s, cmd);
    }
    if (sub == "EXPORT") {
        return cluster_export(s, cmd);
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
                           "'. Try KYTHIRA.CLUSTER JOIN|LEAVE|MEMBERS|IMPORT|EXPORT.");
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
    // Portable is decided before the password is read in: a password named
    // by reference (an environment variable, a file) goes in the record as
    // the reference, so the gateway that takes the member over reads it
    // too; only an inline one stays in this gateway's memory.
    const bool portable = redis_endpoint_portable(e);
    const auto credentials_ref = portable ? redis_endpoint_ref_encode(e) : std::string{};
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
            job._credentials_ref = credentials_ref;
            jobs.push_back(std::move(job));
        }
    }
    std::vector<std::string> ids;
    try {
        for (auto& job : jobs) {
            if (!portable) {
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
    // Members a LEAVE stopped within the hour, newest first: a LEAVE whose
    // CLUSTER FORGET round failed (a node unreachable, the reply lost) has
    // already cancelled them, so asking again must finish the forgetting
    // rather than answer that there is nothing to leave.
    std::vector<redis_migration_job> stopped;
    const auto now = now_ms();
    try {
        for (const auto& r : store->list()) {
            if (r._job._kind != redis_migration_kind::cluster_member) {
                continue;
            }
            if (!redis_migration_finished(r._job._state)) {
                members.push_back(r._job);
            } else if (r._job._state == redis_migration_state::cancelled &&
                       r._job._updated_ms + 3'600'000 > now) {
                stopped.push_back(r._job);
            }
        }
    } catch (const std::exception& ex) {
        return s._writer.error(std::string("ERR migration job store: ") + ex.what());
    }
    const bool again = members.empty();
    if (again) {
        std::ranges::sort(
            stopped, [](const auto& x, const auto& y) { return x._updated_ms > y._updated_ms; });
        for (auto& m : stopped) {
            if (m._source == stopped.front()._source) {
                members.push_back(std::move(m));
            }
        }
        if (members.empty()) {
            return s._writer.error("ERR this cluster is not a member of a Redis Cluster");
        }
    }
    // Requirement 15.6: a member that owns slots cannot leave.
    for (const auto& m : members) {
        auto it = m._options.find(std::string(redis_member_option::slots));
        if (!again && it != m._options.end() && !it->second.empty()) {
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
        if (again) {
            continue;
        }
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
    std::int64_t removed = 0;  ///< nodes that still knew a member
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
            // Redis answers OK to forgetting a node it forgot less than a
            // minute ago, so whether one still knows a member is read from
            // its own node table (only asked on a repeated LEAVE).
            std::string known;
            if (again) {
                auto r = c.call({"CLUSTER", "NODES"});
                known = r.is_error() ? std::string{} : std::move(r._text);
            }
            for (const auto& id : ids) {
                if (known.find(id) != std::string::npos) {
                    ++removed;
                }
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
    if (again && removed == 0) {
        // The last LEAVE had finished after all.
        return s._writer.error("ERR this cluster is not a member of a Redis Cluster");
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

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::publish_member_view(redis_cluster_member_service& svc)
    -> void {
    std::uint64_t read = 0;
    auto view =
        std::make_shared<const redis_member_view>(svc.with_member([&](redis_cluster_member& m) {
            read = _member_view_order.number();
            return redis_member_view_of(m);
        }));
    const auto self = view->_self;
    std::lock_guard lock(_member_views_mutex);
    if (_member_view_order.admit(self, read)) {
        _member_views[self] = std::move(view);
    }
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::cluster_member_elsewhere()
    -> std::optional<std::string> {
    if (_config._cluster_bus_port == 0) {
        return std::nullopt;
    }
    const auto now = now_ms();
    std::lock_guard lock(_remote_member_mutex);
    if (_remote_member_read_ms != 0 && now - _remote_member_read_ms < 1000) {
        return _remote_member_address;
    }
    try {
        const auto self = migration_owner();
        std::optional<std::string> found;
        for (const auto& r : migration_store()->list()) {
            const auto& j = r._job;
            if (j._kind != redis_migration_kind::cluster_member ||
                redis_migration_finished(j._state)) {
                continue;
            }
            if (j._lease._owner == self) {
                // Held in this gateway's name with no member running here:
                // it is being taken over, or this gateway held it before a
                // restart and the lease has not run out. Clients wait.
                found = std::string{};
                break;
            }
            if (found) {
                continue;  // the first member's holder takes the clients
            }
            auto it = j._options.find(std::string(redis_member_option::address));
            auto client =
                it == j._options.end() ? std::string{} : it->second.substr(0, it->second.find('@'));
            found = client.starts_with('?') ? std::string{} : std::move(client);
        }
        if (!found && catalog().version() == 0 && !catalog().known_absent()) {
            // No catalog read yet (a gateway just started, or started again
            // after a kill, while the catalog is out of reach): "no job" is
            // not known to mean "no member", and serving a member's slots
            // as plain Kythira would write keys into slots a Redis node
            // owns, left behind there. Clients wait until the catalog
            // answers, however long that takes. A cluster shown to have no
            // catalog at all (every data node holds no replica, or there
            // are none) can have no member job, and is served as before.
            found = std::string{};
        }
        _remote_member_address = std::move(found);
        _remote_member_read_ms = now;
    } catch (const std::exception&) {
        // The catalog is unreachable for now: keep the last answer, and
        // before any answer let clients wait rather than serve them.
        if (_remote_member_read_ms == 0) {
            return std::string{};
        }
    }
    return _remote_member_address;
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::cluster_member_importing(std::uint16_t slot) const
    -> bool {
    std::lock_guard lock(_member_views_mutex);
    return std::ranges::any_of(_member_views,
                               [&](const auto& v) { return v.second->_importing.contains(slot); });
}

/// `KYTHIRA.CLUSTER IMPORT <slots> [TO <node id>] [BATCH n] [RATE keys/s]
/// [STEP n] [AUTH-USER u] [AUTH-PASSWORD-ENV name | AUTH-PASSWORD-FILE file]`
/// (Requirement 15.4): add the slots ("0-100,200") to what a member (the
/// first, or the one named) still has to import. The member's lease holder
/// imports them `STEP` at a time (default one); the record says what is left, so another
/// holder picks up where the last stopped. The `AUTH-*` options name the
/// Kythira user the Redis node's `MIGRATE` logs in as; the password is
/// named by reference so whichever gateway holds the member can read it.
template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::cluster_import(session& s, const resp_command& cmd)
    -> std::string {
    const auto& a = cmd._argv;
    if (a.size() < 3) {
        return s._writer.error(
            "ERR wrong number of arguments for 'kythira.cluster|import' command");
    }
    auto slots = redis_member_slots_parse(a[2]);
    if (!slots) {
        return s._writer.error("ERR slots must be like 0-100,200 (0 to 16383): '" + a[2] + "'");
    }
    std::string to;
    std::map<std::string, std::string> set;
    for (std::size_t i = 3; i < a.size(); ++i) {
        const auto opt = resp_to_upper(a[i]);
        const bool has_next = i + 1 < a.size();
        const auto number = [&](std::string_view key) -> bool {
            std::uint64_t v = 0;
            const auto& t = a[i + 1];
            if (std::from_chars(t.data(), t.data() + t.size(), v).ptr != t.data() + t.size()) {
                return false;
            }
            set[std::string(key)] = std::to_string(v);
            ++i;
            return true;
        };
        if (opt == "TO" && has_next) {
            to = a[++i];
        } else if (opt == "BATCH" && has_next) {
            if (!number(redis_member_option::import_batch) ||
                set[std::string(redis_member_option::import_batch)] == "0") {
                return s._writer.error("ERR BATCH must be a positive number of keys");
            }
        } else if (opt == "RATE" && has_next) {
            if (!number(redis_member_option::import_rate)) {
                return s._writer.error("ERR RATE must be keys per second (0: no limit)");
            }
        } else if (opt == "STEP" && has_next) {
            if (!number(redis_member_option::import_step) ||
                redis_member_step(set[std::string(redis_member_option::import_step)]) == 0) {
                return s._writer.error("ERR STEP must be 1 to " +
                                       std::to_string(k_member_max_step) + " slots");
            }
        } else if (opt == "AUTH-USER" && has_next) {
            set[std::string(redis_member_option::import_user)] = a[++i];
        } else if (opt == "AUTH-PASSWORD-ENV" && has_next) {
            set[std::string(redis_member_option::import_password_env)] = a[++i];
        } else if (opt == "AUTH-PASSWORD-FILE" && has_next) {
            set[std::string(redis_member_option::import_password_file)] = a[++i];
        } else if (opt == "AUTH-PASSWORD") {
            return s._writer.error(
                "ERR name the password with AUTH-PASSWORD-ENV or AUTH-PASSWORD-FILE: whichever "
                "gateway holds the member must be able to read it");
        } else {
            return s._writer.error("ERR syntax error near '" + a[i] + "'");
        }
    }
    {
        // The reference must be one any gateway would accept.
        redis_replicaof_options o;
        o._host = "kythira";
        o._port = 1;
        o._user = set.contains(std::string(redis_member_option::import_user))
                      ? std::optional(set[std::string(redis_member_option::import_user)])
                      : std::nullopt;
        if (auto it = set.find(std::string(redis_member_option::import_password_env));
            it != set.end()) {
            o._password_env = it->second;
        }
        if (auto it = set.find(std::string(redis_member_option::import_password_file));
            it != set.end()) {
            o._password_file = it->second;
        }
        if (auto e = prepare_migration_endpoint(o)) {
            return s._writer.error(*e);
        }
        if (!o._password_file.empty()) {
            set[std::string(redis_member_option::import_password_file)] = o._password_file;
        }
    }
    auto store = migration_store();
    std::optional<redis_migration_job> member;
    try {
        for (const auto& r : store->list()) {
            const auto& j = r._job;
            if (j._kind != redis_migration_kind::cluster_member ||
                redis_migration_finished(j._state)) {
                continue;
            }
            const auto& id = j._options.at(std::string(redis_member_option::node_id));
            if (!to.empty() ? id == to
                            : (!member ||
                               j._options.at(std::string(redis_member_option::number)) <
                                   member->_options.at(std::string(redis_member_option::number)))) {
                member = j;
            }
        }
    } catch (const std::exception& ex) {
        return s._writer.error(std::string("ERR migration job store: ") + ex.what());
    }
    if (!member) {
        return s._writer.error(to.empty() ? "ERR this cluster is not a member of a Redis Cluster"
                                          : "ERR no Kythira member has node id " + to);
    }
    std::string pending_text;
    try {
        (void)redis_migration_detail::update(*store, member->_id, [&](redis_migration_job& j) {
            auto pending = *slots;
            const auto key = std::string(redis_member_option::import_slots);
            if (auto it = j._options.find(key); it != j._options.end()) {
                if (auto was = redis_member_slots_parse(it->second)) {
                    for (std::size_t b = 0; b < pending.size(); ++b) {
                        pending[b] = static_cast<std::uint8_t>(pending[b] | (*was)[b]);
                    }
                }
            }
            if (auto it = j._options.find(std::string(redis_member_option::slots));
                it != j._options.end()) {
                if (auto owned = redis_member_slots_parse(it->second)) {
                    for (std::size_t b = 0; b < pending.size(); ++b) {
                        pending[b] = static_cast<std::uint8_t>(pending[b] & ~(*owned)[b]);
                    }
                }
            }
            pending_text = redis_member_slots_text(pending);
            if (pending_text.empty()) {
                j._options.erase(key);
            } else {
                j._options[key] = pending_text;
            }
            for (const auto& [k, v] : set) {
                j._options[k] = v;
            }
            j._options.erase(std::string(redis_member_option::import_error));
            return true;
        });
    } catch (const std::exception& ex) {
        return s._writer.error(std::string("ERR migration job store: ") + ex.what());
    }
    audit(s, "KYTHIRA.CLUSTER", "IMPORT " + a[2] + " to " + member->_id);
    _logger.log(log_level::info, "redis cluster member: slots to import",
                {{"job", member->_id}, {"slots", pending_text}});
    return s._writer.bulk(pending_text);
}

/// The import thread of one member (Requirement 15.4, design "Slot
/// moves"), `STEP` slots of one Redis node `R` at a time (default one;
/// each round below is pipelined for the lot, under one config epoch);
/// for each slot `s`:
///
/// 1. the member marks `s` importing from `R` (clients `-ASK`ed here are
///    served) and `CLUSTER SETSLOT s MIGRATING <member>` goes to `R`;
/// 2. `CLUSTER GETKEYSINSLOT s <batch>` on `R`, then `MIGRATE` sent to `R`
///    toward the member's address as `R` knows it, until `R` has none left:
///    `R` pushes each batch with `RESTORE-ASKING`, which this gateway (or
///    the one now holding the member) stores like `RESTORE`, and deletes
///    them; meanwhile `R` serves the keys it still has and `-ASK`s for the
///    rest, so clients stay correct;
/// 3. the member claims `s` under a new config epoch (`SETSLOT NODE` on
///    the importing node), then `CLUSTER SETSLOT s NODE <member>` goes to
///    `R` and to every other node.
///
/// A slot nobody owns is claimed without moving anything. A stop leaves
/// the slot `MIGRATING` on `R`; the next holder repeats the steps, which
/// are idempotent (`MIGRATE ... REPLACE`).
template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::run_member_import(const redis_migration_job& job,
                                                               redis_member_import_state& st)
    -> void {
    auto& svc = *st._svc;
    const auto option = [&](std::string_view k, const std::string& otherwise) {
        std::lock_guard lock(st._mutex);
        auto it = st._options.find(std::string(k));
        return it == st._options.end() ? otherwise : it->second;
    };
    const auto refuse = [&](std::uint16_t slot, const std::string& why) {
        std::lock_guard lock(st._mutex);
        redis_bus_set_slot(st._refused, slot, true);
        st._error = "slot " + std::to_string(slot) + ": " + why;
        st._error_retried = false;
        _logger.log(log_level::warning, "redis cluster member: slot not imported",
                    {{"job", job._id}, {"slot", std::to_string(slot)}, {"error", why}});
    };
    const auto pause = [&](std::chrono::milliseconds d) {
        const auto until = std::chrono::steady_clock::now() + d;
        while (!st._stop.load() && std::chrono::steady_clock::now() < until) {
            std::this_thread::sleep_for(std::chrono::milliseconds{20});
        }
    };
    // Publish the member's view now rather than at the worker's next tick:
    // clients sent here by `-ASK` must find the slot marked importing.
    const auto publish = [&] { publish_member_view(svc); };
    const auto claim = [&](const std::vector<std::uint16_t>& slots, std::string_view why) {
        if (slots.empty()) {
            return;
        }
        const auto epoch =
            svc.with_member([&](redis_cluster_member& m) { return m.finish_imports(slots); });
        publish();
        _logger.log(log_level::info, why,
                    {{"job", job._id},
                     {"slots", redis_member_slots_text(slots)},
                     {"epoch", std::to_string(epoch)}});
    };
    // One step: the slots in `candidates` that the first one's owner holds
    // (the rest wait for the next step), moved together.
    const auto import_step = [&](const std::vector<std::uint16_t>& candidates) {
        const auto view =
            svc.with_member([](redis_cluster_member& m) { return redis_member_view_of(m); });
        std::vector<std::uint16_t> unowned;
        std::vector<std::uint16_t> unknown;
        std::vector<std::uint16_t> group;
        const redis_member_view_node* owner = nullptr;
        for (const auto slot : candidates) {
            const auto* o = view.owner_of(slot);
            if (o != nullptr && o->_id == view._self) {
                continue;
            }
            if (o == nullptr) {
                unknown.push_back(slot);
            } else if (o->_kythira) {
                refuse(slot, "it belongs to Kythira member " + o->_id);
            } else if (owner == nullptr || o->_id == owner->_id) {
                owner = o;
                group.push_back(slot);
            }
        }
        if (group.empty() && unknown.empty()) {
            return;
        }
        const auto reachable = [&](const redis_member_view_node& n) {
            return !n._kythira && n._id != view._self && !n.is(redis_bus_node_flag::fail) &&
                   !n.is(redis_bus_node_flag::pfail) && !n.is(redis_bus_node_flag::handshake) &&
                   !n._ip.empty() && n._port != 0;
        };
        const bool asking = group.empty();
        if (asking) {
            // Slots the member's view gives nobody are claimed only once a
            // Redis node says so too: the view of a gateway that has just
            // taken the member over has no slots until gossip fills it, and
            // claiming then would take slots, keys and all, from their owner
            // without moving a key. A healthy Redis node (a primary when
            // there is one) is asked; its CLUSTER NODES below decides.
            for (const auto& n : view._nodes) {
                if (reachable(n) &&
                    (owner == nullptr || (n.is_primary() && !owner->is_primary()))) {
                    owner = &n;
                }
            }
            if (owner == nullptr) {
                throw std::runtime_error("the member knows no Redis node to ask about slots " +
                                         redis_member_slots_text(unknown));
            }
            group = std::move(unknown);
        }
        std::string error;
        auto e = migration_endpoint(job, error);
        if (!e) {
            throw std::runtime_error("the Redis nodes' credentials are gone (" +
                                     (error.empty() ? std::string("inline password") : error) +
                                     ")");
        }
        // The password the Redis node's MIGRATE logs in here with.
        redis_replicaof_options kythira;
        kythira._host = "kythira";
        kythira._port = 1;
        if (auto u = option(redis_member_option::import_user, {}); !u.empty()) {
            kythira._user = u;
        }
        kythira._password_env = option(redis_member_option::import_password_env, {});
        kythira._password_file = option(redis_member_option::import_password_file, {});
        if (!kythira._password_env.empty() || !kythira._password_file.empty()) {
            if (auto err = redis_resolve_password(kythira, redis_gateway_detail::process_env)) {
                throw std::runtime_error("the import password: " + *err);
            }
        }
        std::shared_ptr<boost::asio::ssl::context> tls;
        if (e->_tls) {
            tls = redis_gateway_detail::replica_tls_context(*e);
        }
        const auto claimant_of = [&](const std::vector<redis_cluster_nodes_line>& lines,
                                     std::uint16_t slot) -> std::optional<std::string> {
            std::optional<std::string> found;
            for (const auto& n : lines) {
                if (redis_bus_slot_owned(n._slots, slot)) {
                    found = redis_bus_id_text(n._id);
                }
            }
            return found;
        };
        auto source = std::make_unique<redis_gateway_detail::cluster_node_client>(
            tls, *e, owner->_ip, owner->_port, _config._kythira_version);
        auto nodes = redis_parse_cluster_nodes(source->call({"CLUSTER", "NODES"})._text);
        if (!nodes) {
            throw std::runtime_error(nodes.error());
        }
        if (asking) {
            // The node asked may lag (a replica keeps a slot its primary
            // gave away): the node it names answers for itself.
            const auto named = claimant_of(*nodes, group.front());
            if (named && *named != owner->_id && *named != view._self) {
                const redis_member_view_node* next = nullptr;
                for (const auto& n : view._nodes) {
                    if (n._id == *named && reachable(n)) {
                        next = &n;
                    }
                }
                if (next == nullptr) {
                    throw std::runtime_error("slot " + std::to_string(group.front()) +
                                             " belongs to " + *named +
                                             ", which the member cannot reach yet");
                }
                owner = next;
                source = std::make_unique<redis_gateway_detail::cluster_node_client>(
                    tls, *e, owner->_ip, owner->_port, _config._kythira_version);
                nodes = redis_parse_cluster_nodes(source->call({"CLUSTER", "NODES"})._text);
                if (!nodes) {
                    throw std::runtime_error(nodes.error());
                }
            }
        }
        // Where the source reaches this member (it may know an address
        // the member never announced: the link's), and who the source says
        // owns each slot: a slot freed by `DELSLOTS` everywhere is still
        // the old owner's in gossip until someone claims it.
        std::string ip;
        std::uint16_t port = 0;
        for (const auto& n : *nodes) {
            if (redis_bus_id_text(n._id) == view._self) {
                ip = n._ip;
                port = n._port;
            }
        }
        std::vector<std::uint16_t> moving;
        std::vector<std::uint16_t> adopted;
        for (const auto slot : group) {
            const auto claimant = claimant_of(*nodes, slot);
            if (!claimant) {
                unowned.push_back(slot);
            } else if (*claimant == view._self) {
                // The cluster gives the member a slot its state lacks: a
                // holder that died after claiming it, before its record
                // was written. Its keys came here before the claim.
                adopted.push_back(slot);
            } else if (*claimant == owner->_id && owner->is_primary()) {
                moving.push_back(slot);
            } else {
                throw std::runtime_error("slot " + std::to_string(slot) + " moved to " + *claimant +
                                         "; trying again");
            }
        }
        claim(unowned, "redis cluster member: claimed unowned slots");
        claim(adopted, "redis cluster member: took back slots the cluster gives it");
        if (moving.empty()) {
            return;
        }
        if (ip.empty() || port == 0) {
            throw std::runtime_error(owner->_id + " does not know this member's address yet");
        }
        // A Redis primary left with no slot makes itself a replica of the
        // node that took them (and its replicas follow) unless replica
        // migration is off. The member cannot feed a replica (M4), and a
        // replica of it could later fail it over with none of its data, so
        // the source refuses to follow before any slot moves (on every
        // node, as each decides for itself). Redis still follows when the
        // one update that empties it is all the member owns, so a step
        // never takes a primary's last slots while the member owns none.
        const std::vector<std::string> no_follow{"CONFIG", "SET", "cluster-allow-replica-migration",
                                                 "no"};
        if (auto r = source->call(no_follow); r.is_error()) {
            throw std::runtime_error("CONFIG SET cluster-allow-replica-migration no: " + r._text);
        }
        std::vector<std::unique_ptr<redis_gateway_detail::cluster_node_client>> others;
        for (const auto& n : *nodes) {
            const auto id = redis_bus_id_text(n._id);
            if (id == view._self || id == owner->_id || n.has("fail") || n.has("noaddr") ||
                n.has("handshake") || n._hostname.starts_with("kythira-")) {
                continue;
            }
            try {
                auto c = std::make_unique<redis_gateway_detail::cluster_node_client>(
                    tls, *e, n._ip, n._port, _config._kythira_version);
                (void)c->call(no_follow);
                others.push_back(std::move(c));
            } catch (const std::exception&) {
                // Gossip carries the new owner to it.
            }
        }
        std::size_t left = 0;
        std::size_t mine = 0;
        for (std::uint32_t slot = 0; slot < redis_bus_slots; ++slot) {
            const auto* o = view.owner_of(static_cast<std::uint16_t>(slot));
            left += o != nullptr && o->_id == owner->_id ? 1 : 0;
            mine += o != nullptr && o->_id == view._self ? 1 : 0;
        }
        if (moving.size() > 1 && mine == 0 && left == moving.size()) {
            moving.pop_back();
        }
        // A replica decides from its own view: it follows the member when
        // the update that empties its primary moves every slot that update
        // gives the member, so one that has not yet heard of the member's
        // earlier slots follows even though the member owns them. The step
        // that empties a primary waits until each of its replicas knows
        // what the member owns already.
        if (left == moving.size() && mine > 0) {
            const auto self = redis_bus_id(view._self);
            for (const auto& n : *nodes) {
                if (n._primary != owner->_id || n.has("fail") || n.has("noaddr") ||
                    n.has("handshake")) {
                    continue;
                }
                redis_gateway_detail::cluster_node_client replica(tls, *e, n._ip, n._port,
                                                                  _config._kythira_version);
                auto seen = redis_parse_cluster_nodes(replica.call({"CLUSTER", "NODES"})._text);
                if (!seen) {
                    throw std::runtime_error(seen.error());
                }
                std::size_t known = 0;
                for (const auto& m : *seen) {
                    if (m._id == self) {
                        for (std::uint32_t slot = 0; slot < redis_bus_slots; ++slot) {
                            known +=
                                redis_bus_slot_owned(m._slots, static_cast<std::uint16_t>(slot))
                                    ? 1
                                    : 0;
                        }
                    }
                }
                if (known < mine) {
                    throw std::runtime_error("replica " + redis_bus_id_text(n._id) + " of " +
                                             owner->_id + " knows " + std::to_string(known) +
                                             " of the member's " + std::to_string(mine) +
                                             " slots; trying again");
                }
            }
        }
        (void)svc.with_member([&](redis_cluster_member& m) {
            for (const auto slot : moving) {
                m.set_importing(slot, redis_bus_id(owner->_id));
            }
            return 0;
        });
        publish();
        const auto each = [&](const std::vector<std::string>& head, const std::string& tail) {
            std::vector<std::vector<std::string>> cmds;
            cmds.reserve(moving.size());
            for (const auto slot : moving) {
                auto c = head;
                c.push_back(std::to_string(slot));
                c.insert(c.end(), {tail, view._self});
                cmds.push_back(std::move(c));
            }
            return cmds;
        };
        for (const auto& r : source->pipeline(each({"CLUSTER", "SETSLOT"}, "MIGRATING"))) {
            if (r.is_error()) {
                throw std::runtime_error("CLUSTER SETSLOT MIGRATING: " + r._text);
            }
        }
        std::uint64_t batch = 100;
        std::uint64_t rate = 0;
        {
            const auto b = option(redis_member_option::import_batch, "100");
            (void)std::from_chars(b.data(), b.data() + b.size(), batch);
            const auto t = option(redis_member_option::import_rate, "0");
            (void)std::from_chars(t.data(), t.data() + t.size(), rate);
        }
        batch = std::max<std::uint64_t>(batch, 1);
        std::uint64_t moved = 0;
        for (const auto slot : moving) {
            const auto slot_text = std::to_string(slot);
            for (;;) {
                if (st._stop.load()) {
                    return;  // the next holder carries on
                }
                auto keys =
                    source->call({"CLUSTER", "GETKEYSINSLOT", slot_text, std::to_string(batch)});
                if (keys.is_error()) {
                    throw std::runtime_error("CLUSTER GETKEYSINSLOT: " + keys._text);
                }
                if (keys._elements.empty()) {
                    break;
                }
                std::vector<std::string> argv{"MIGRATE", ip,       std::to_string(port), "", "0",
                                              "10000",   "REPLACE"};
                if (kythira._password) {
                    if (kythira._user) {
                        argv.insert(argv.end(), {"AUTH2", *kythira._user, *kythira._password});
                    } else {
                        argv.insert(argv.end(), {"AUTH", *kythira._password});
                    }
                }
                argv.emplace_back("KEYS");
                for (auto& k : keys._elements) {
                    argv.push_back(std::move(k._text));
                }
                auto m = source->call(argv);
                if (m.is_error()) {
                    throw std::runtime_error("MIGRATE: " + m._text);
                }
                moved += keys._elements.size();
                if (rate > 0) {
                    pause(std::chrono::milliseconds{keys._elements.size() * 1000 / rate});
                }
            }
        }
        const auto epoch =
            svc.with_member([&](redis_cluster_member& m) { return m.finish_imports(moving); });
        publish();
        const auto node_cmds = each({"CLUSTER", "SETSLOT"}, "NODE");
        for (const auto& r : source->pipeline(node_cmds)) {
            if (r.is_error()) {
                throw std::runtime_error("CLUSTER SETSLOT NODE on the source: " + r._text);
            }
        }
        // The other nodes learn it from the member's pings too; telling
        // them closes the window in which they would send clients to R.
        for (auto& c : others) {
            try {
                (void)c->pipeline(node_cmds);
            } catch (const std::exception&) {
                // Gossip carries the new owner to it.
            }
        }
        _logger.log(log_level::info, "redis cluster member: slots imported",
                    {{"job", job._id},
                     {"slots", redis_member_slots_text(moving)},
                     {"from", owner->_id},
                     {"keys", std::to_string(moved)},
                     {"epoch", std::to_string(epoch)}});
    };
    std::chrono::milliseconds backoff{500};
    while (!st._stop.load()) {
        auto step = redis_member_step(option(redis_member_option::import_step, "1"));
        step = std::max<std::uint64_t>(step, 1);
        const auto owned = svc.with_member([](redis_cluster_member& m) { return m.slots(); });
        std::vector<std::uint16_t> next;
        {
            // What is left and what was refused are read together: a
            // renewal takes a refused slot out of both at once.
            std::lock_guard lock(st._mutex);
            const auto it = st._options.find(std::string(redis_member_option::import_slots));
            const auto pending =
                redis_member_slots_parse(it == st._options.end() ? std::string{} : it->second);
            if (!pending) {
                return;
            }
            for (std::uint16_t slot = 0; slot < redis_bus_slots && next.size() < step; ++slot) {
                if (redis_bus_slot_owned(*pending, slot) && !redis_bus_slot_owned(owned, slot) &&
                    !redis_bus_slot_owned(st._refused, slot)) {
                    next.push_back(slot);
                }
            }
        }
        if (next.empty()) {
            return;
        }
        try {
            import_step(next);
            backoff = std::chrono::milliseconds{500};
            std::lock_guard lock(st._mutex);
            if (st._error_retried) {
                st._error.clear();  // the retried step went through
                st._error_retried = false;
            }
        } catch (const std::exception& ex) {
            {
                std::lock_guard lock(st._mutex);
                st._error = "slots " + redis_member_slots_text(next) + ": " + ex.what();
                st._error_retried = true;
            }
            _logger.log(
                log_level::warning, "redis cluster member: slot import failed; retrying",
                {{"job", job._id}, {"slots", redis_member_slots_text(next)}, {"error", ex.what()}});
            pause(backoff);
            backoff = std::min(backoff * 2, std::chrono::milliseconds{30000});
        }
    }
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::member_export_release(
    const redis_member_export_hold& hold) -> void {
    std::lock_guard lock(_member_exports_mutex);
    if (hold._counted) {
        auto& n = _member_slot_active.at(hold._slot);
        n = n == 0 ? 0 : n - 1;
        return;
    }
    auto it = _member_exports.find(hold._slot);
    if (it == _member_exports.end()) {
        return;
    }
    for (const auto& k : hold._keys) {
        if (auto at = it->second._serving.find(k); at != it->second._serving.end()) {
            it->second._serving.erase(at);
        }
    }
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::member_keys_present(
    const session& s, const std::set<std::string_view>& keys) -> std::optional<std::size_t> {
    if constexpr (k_transactional && !k_string_only_store) {
        // An export batch deletes its keys in one transaction, and a
        // batch over more than one shard commits in two phases: the delete
        // is decided before each shard applies it, and plain reads see the
        // old value until then. The exporting gateway waits that out
        // before it lets commands on the keys through, but a gateway
        // killed in between leaves the intents behind until a reader
        // resolves them, and the gateway that takes the member over
        // routes those keys as present. A command served here then found
        // the key gone, created it again, and the export had already
        // walked the slot: the write stayed in Kythira in a slot Redis
        // owned (one INCR lost, one key left behind). Read through a
        // transaction that waits for (and past its lease, resolves) any
        // intent, so a moved key reads as moved.
        try {
            txn_client client(*this);
            coordinator_type coordinator(client);
            auto options = make_options(s);
            options.isolation = txn_isolation::read_committed_wait;
            options.start_ts = 0;
            coordinator.begin(options);
            std::size_t present = 0;
            const auto now = now_ms();
            for (const auto& k : keys) {
                const std::string key(k);
                if (!coordinator.get(key)) {
                    continue;
                }
                // Expired but not yet swept reads as gone, as EXISTS has it.
                const auto e = client.entry_of(key);
                if (!e || e->_expire_at_ms == 0 || e->_expire_at_ms > now) {
                    ++present;
                }
            }
            coordinator.rollback();
            return present;
        } catch (const std::exception&) {
            return std::nullopt;
        }
    } else {
        session probe;
        probe._identity = s._identity;
        probe._source = s._source;
        resp_command exists;
        exists._argv.emplace_back("EXISTS");
        for (const auto& k : keys) {
            exists._argv.emplace_back(k);
        }
        const auto reply = parse_resp2_reply(execute_command(probe, "EXISTS", exists));
        if (!reply || reply->_kind != redis_reply_kind::integer || reply->_integer < 0) {
            return std::nullopt;
        }
        return static_cast<std::size_t>(reply->_integer);
    }
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::member_export_redirect(
    session& s, std::uint16_t slot, const std::vector<std::string_view>& keys,
    std::optional<redis_member_export_hold>& hold) -> std::optional<std::string> {
    // A key in a batch being moved waits for the batch, as a Redis
    // client waits out the `MIGRATE` that blocks its node, and then finds
    // it gone (`-ASK`). A client answered `-TRYAGAIN` instead retries a
    // few times within a fraction of a second (redis-py gives up after
    // 16), shorter than a batch of a hundred keys can take.
    std::string ask;
    const auto until = std::chrono::steady_clock::now() + std::chrono::seconds{2};
    for (;;) {
        bool moving = false;
        {
            std::lock_guard lock(_member_exports_mutex);
            auto it = _member_exports.find(slot);
            if (it == _member_exports.end()) {
                // Counted under the lock the export marks its slots under,
                // so an export starting now waits for this command.
                ++_member_slot_active.at(slot);
                redis_member_export_hold h;
                h._slot = slot;
                h._counted = true;
                hold = std::move(h);
                return std::nullopt;
            }
            ask = it->second._ask;
            for (const auto& k : keys) {
                moving = moving || it->second._in_flight.contains(std::string(k));
            }
            if (!moving) {
                // Held from here until the command has run (or is sent
                // elsewhere below), under the lock the export marks keys
                // in flight under, so no batch takes them in between.
                redis_member_export_hold h;
                h._slot = slot;
                for (const auto& k : keys) {
                    h._keys.emplace_back(k);
                    it->second._serving.emplace(k);
                }
                hold = std::move(h);
            }
        }
        if (!moving) {
            break;
        }
        if (std::chrono::steady_clock::now() >= until) {
            return std::string("TRYAGAIN Multiple keys request during rehashing of slot");
        }
        std::this_thread::sleep_for(std::chrono::milliseconds{5});
    }
    // Which keys are still here, wherever each key's leader is.
    const std::set<std::string_view> distinct(keys.begin(), keys.end());
    const auto present = member_keys_present(s, distinct);
    if (present && *present >= distinct.size()) {
        return std::nullopt;
    }
    if (hold) {
        member_export_release(*hold);
        hold.reset();
    }
    if (!present) {
        // Unknown is not "here": served here, a key already moved would be
        // created again in a slot about to be Redis's. Cluster clients
        // retry -CLUSTERDOWN (redis_member_client_reply says why).
        return std::string("CLUSTERDOWN the slot's keys could not be read, retry");
    }
    if (*present == 0) {
        return "ASK " + std::to_string(slot) + " " + ask;
    }
    return std::string("TRYAGAIN Multiple keys request during rehashing of slot");
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::keys_in_slots(session& s,
                                                           const std::vector<std::uint16_t>& slots,
                                                           std::string& error)
    -> std::optional<std::vector<std::string>> {
    // The slot keyspace keeps a slot's keys in one range; the ordered one
    // spreads them, so it is walked once for the lot and filtered.
    const bool by_slot = _data.keyspace() == redis_keyspace::slot;
    redis_bus_slot_bitmap wanted{};
    for (const auto slot : slots) {
        redis_bus_set_slot(wanted, slot, true);
    }
    const redis_scan_filter all;
    std::vector<std::string> keys;
    const auto walk = [&](std::string from, const std::optional<std::string>& to) -> bool {
        for (;;) {
            auto page = fetch_page(s, from, to, 1000, 0, all, error);
            if (!page) {
                return false;
            }
            for (auto& k : page->_keys) {
                if (by_slot || redis_bus_slot_owned(wanted, redis_cluster::key_slot(k))) {
                    keys.push_back(std::move(k));
                }
            }
            if (page->_last) {
                from = *page->_last + '\0';
            }
            if (page->_exhausted) {
                if (!page->_range_end || (to && *page->_range_end >= *to)) {
                    return true;
                }
                from = std::max(from, *page->_range_end);
            }
        }
    };
    if (!by_slot) {
        return walk({}, std::nullopt) ? std::optional(std::move(keys)) : std::nullopt;
    }
    for (const auto slot : slots) {
        const std::optional<std::string> to =
            slot + 1 < redis_cluster::k_slots
                ? std::optional(redis_slot_boundary(static_cast<std::uint16_t>(slot + 1)))
                : std::nullopt;
        if (!walk(redis_slot_boundary(slot), to)) {
            return std::nullopt;
        }
    }
    return keys;
}

/// `KYTHIRA.CLUSTER EXPORT <slots> TO <node id> [FROM <member id>]
/// [BATCH n] [RATE keys/s] [STEP n]` (Requirement 15.5): give a member's slots to a
/// Redis primary. As for IMPORT, the record holds what is left and the
/// lease holder does the work.
template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::cluster_export(session& s, const resp_command& cmd)
    -> std::string {
    const auto& a = cmd._argv;
    if (a.size() < 5) {
        return s._writer.error(
            "ERR wrong number of arguments for 'kythira.cluster|export' command");
    }
    auto slots = redis_member_slots_parse(a[2]);
    if (!slots) {
        return s._writer.error("ERR slots must be like 0-100,200 (0 to 16383): '" + a[2] + "'");
    }
    std::string to;
    std::string from;
    std::map<std::string, std::string> set;
    for (std::size_t i = 3; i < a.size(); ++i) {
        const auto opt = resp_to_upper(a[i]);
        const bool has_next = i + 1 < a.size();
        const auto number = [&](std::string_view key) -> bool {
            std::uint64_t v = 0;
            const auto& t = a[i + 1];
            if (std::from_chars(t.data(), t.data() + t.size(), v).ptr != t.data() + t.size()) {
                return false;
            }
            set[std::string(key)] = std::to_string(v);
            ++i;
            return true;
        };
        if (opt == "TO" && has_next) {
            to = a[++i];
        } else if (opt == "FROM" && has_next) {
            from = a[++i];
        } else if (opt == "BATCH" && has_next) {
            if (!number(redis_member_option::export_batch) ||
                set[std::string(redis_member_option::export_batch)] == "0") {
                return s._writer.error("ERR BATCH must be a positive number of keys");
            }
        } else if (opt == "RATE" && has_next) {
            if (!number(redis_member_option::export_rate)) {
                return s._writer.error("ERR RATE must be keys per second (0: no limit)");
            }
        } else if (opt == "STEP" && has_next) {
            if (!number(redis_member_option::export_step) ||
                redis_member_step(set[std::string(redis_member_option::export_step)]) == 0) {
                return s._writer.error("ERR STEP must be 1 to " +
                                       std::to_string(k_member_max_step) + " slots");
            }
        } else {
            return s._writer.error("ERR syntax error near '" + a[i] + "'");
        }
    }
    if (to.size() != 40 || !redis_bus_id_valid(redis_bus_id(to))) {
        return s._writer.error("ERR TO names the Redis primary's 40-character node id");
    }
    auto store = migration_store();
    std::optional<redis_migration_job> member;
    try {
        for (const auto& r : store->list()) {
            const auto& j = r._job;
            if (j._kind != redis_migration_kind::cluster_member ||
                redis_migration_finished(j._state)) {
                continue;
            }
            const auto& id = j._options.at(std::string(redis_member_option::node_id));
            if (id == to) {
                return s._writer.error("ERR TO names a Kythira member; export to a Redis node");
            }
            if (!from.empty() && id != from) {
                continue;
            }
            // The member that owns the slots (the first that owns any).
            auto owned = j._options.find(std::string(redis_member_option::slots));
            if (owned == j._options.end() || member) {
                continue;
            }
            auto bits = redis_member_slots_parse(owned->second);
            if (!bits) {
                continue;
            }
            for (std::size_t b = 0; b < bits->size() && !member; ++b) {
                if (((*bits)[b] & (*slots)[b]) != 0) {
                    member = j;
                }
            }
        }
    } catch (const std::exception& ex) {
        return s._writer.error(std::string("ERR migration job store: ") + ex.what());
    }
    if (!member) {
        return s._writer.error("ERR no Kythira member owns any of the slots " + a[2]);
    }
    std::string pending_text;
    std::string refusal;
    try {
        (void)redis_migration_detail::update(*store, member->_id, [&](redis_migration_job& j) {
            refusal.clear();
            const auto key = std::string(redis_member_option::export_slots);
            if (auto it = j._options.find(std::string(redis_member_option::export_to));
                it != j._options.end() && it->second != to && j._options.contains(key)) {
                refusal = "ERR an export to " + it->second + " is still running";
                return false;
            }
            auto pending = *slots;
            if (auto it = j._options.find(key); it != j._options.end()) {
                if (auto was = redis_member_slots_parse(it->second)) {
                    for (std::size_t b = 0; b < pending.size(); ++b) {
                        pending[b] = static_cast<std::uint8_t>(pending[b] | (*was)[b]);
                    }
                }
            }
            redis_bus_slot_bitmap owned{};
            if (auto it = j._options.find(std::string(redis_member_option::slots));
                it != j._options.end()) {
                if (auto o = redis_member_slots_parse(it->second)) {
                    owned = *o;
                }
            }
            for (std::size_t b = 0; b < pending.size(); ++b) {
                pending[b] = static_cast<std::uint8_t>(pending[b] & owned[b]);
            }
            pending_text = redis_member_slots_text(pending);
            if (pending_text.empty()) {
                j._options.erase(key);
            } else {
                j._options[key] = pending_text;
            }
            j._options[std::string(redis_member_option::export_to)] = to;
            for (const auto& [k, v] : set) {
                j._options[k] = v;
            }
            j._options.erase(std::string(redis_member_option::export_error));
            return true;
        });
    } catch (const std::exception& ex) {
        return s._writer.error(std::string("ERR migration job store: ") + ex.what());
    }
    if (!refusal.empty()) {
        return s._writer.error(refusal);
    }
    audit(s, "KYTHIRA.CLUSTER", "EXPORT " + a[2] + " to " + to + " from " + member->_id);
    _logger.log(log_level::info, "redis cluster member: slots to export",
                {{"job", member->_id}, {"slots", pending_text}, {"to", to}});
    return s._writer.bulk(pending_text);
}

/// The export side (Requirement 15.5, design "Slot moves"): for each slot
/// `s` the member owns and is to give to Redis primary `T`:
///
/// 1. `CLUSTER SETSLOT s IMPORTING <member>` on `T`, and this gateway
///    routes `s` as a migrating slot: a command whose keys are all still
///    here runs here, one whose keys are all gone is `-ASK`ed to `T`, a mix
///    or a key being moved is `-TRYAGAIN`, as a Redis node answers;
/// 2. batch by batch: the keys are marked in flight (clients get
///    `-TRYAGAIN` for them), read with `DUMP` and `PTTL`, sent to `T` with
///    `RESTORE-ASKING ... REPLACE` and deleted here. With multi-version
///    transactions (`mvcc::on`) the batch is `WATCH`ed and deleted in
///    `MULTI`/`EXEC`, so a write in between fails the `EXEC` and the batch
///    goes again; without, a command that passed the in-flight check just
///    before the mark has a grace period to finish before the read (M6);
/// 3. with no key left, `CLUSTER SETSLOT s NODE T` on `T` (which takes the
///    slot under a new epoch), the member gives the slot up, and every
///    other node is told.
template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::run_member_export(const redis_migration_job& job,
                                                               redis_member_import_state& st)
    -> void {
    auto& svc = *st._svc;
    const auto option = [&](std::string_view k, const std::string& otherwise) {
        std::lock_guard lock(st._mutex);
        auto it = st._options.find(std::string(k));
        return it == st._options.end() ? otherwise : it->second;
    };
    const auto pause = [&](std::chrono::milliseconds d) {
        const auto until = std::chrono::steady_clock::now() + d;
        while (!st._stop.load() && std::chrono::steady_clock::now() < until) {
            std::this_thread::sleep_for(std::chrono::milliseconds{20});
        }
    };
    const auto refuse = [&](std::uint16_t slot, const std::string& why) {
        {
            // A takeover may have marked it to send missing keys on;
            // the member keeps the slot, so it serves them again.
            std::lock_guard exports(_member_exports_mutex);
            _member_exports.erase(slot);
        }
        std::lock_guard lock(st._mutex);
        redis_bus_set_slot(st._export_refused, slot, true);
        st._export_error = "slot " + std::to_string(slot) + ": " + why;
        _logger.log(log_level::warning, "redis cluster member: slot not exported",
                    {{"job", job._id}, {"slot", std::to_string(slot)}, {"error", why}});
    };
    auto identity = _acl.identity_of(job._operator);
    if (!identity && _acl.empty() && _config._allow_anonymous && job._operator == "anonymous") {
        identity = redis_anonymous_identity();  // a node without an ACL
    }
    if (!identity) {
        std::lock_guard lock(st._mutex);
        st._export_error = "the operator '" + job._operator + "' no longer exists";
        return;
    }
    const auto run = [&](session& xs, std::vector<std::string> argv) {
        resp_command c;
        const auto upper = resp_to_upper(argv.front());
        c._argv = std::move(argv);
        auto reply = parse_resp2_reply(execute_command(xs, upper, c));
        if (!reply) {
            throw std::runtime_error(upper + ": unreadable reply");
        }
        return *reply;
    };
    const auto publish = [&] { publish_member_view(svc); };
    // Until plain reads find none of `keys` (true), or the export stops.
    const auto wait_gone = [&](session& xs, const std::vector<std::string>& keys) {
        std::vector<std::string> exists{"EXISTS"};
        exists.insert(exists.end(), keys.begin(), keys.end());
        const auto since = std::chrono::steady_clock::now();
        bool warned = false;
        for (;;) {
            if (auto r = run(xs, exists); r._kind == redis_reply_kind::integer && r._integer == 0) {
                return true;
            }
            if (st._stop.load()) {
                return false;
            }
            if (!warned && std::chrono::steady_clock::now() - since > std::chrono::seconds{5}) {
                warned = true;
                _logger.log(log_level::warning,
                            "redis cluster member: exported keys still visible; waiting",
                            {{"job", job._id}, {"keys", std::to_string(keys.size())}});
            }
            std::this_thread::sleep_for(std::chrono::milliseconds{5});
        }
    };
    // One step: `slots` moved to `target_id` together.
    const auto export_step = [&](const std::vector<std::uint16_t>& slots,
                                 const std::string& target_id) {
        const auto view =
            svc.with_member([](redis_cluster_member& m) { return redis_member_view_of(m); });
        const redis_member_view_node* target = nullptr;
        for (const auto& n : view._nodes) {
            if (n._id == target_id) {
                target = &n;
            }
        }
        if (target == nullptr) {
            for (const auto slot : slots) {
                refuse(slot, "no node " + target_id + " in the cluster");
            }
            return;
        }
        if (target->_kythira || !target->is_primary() || target->is(redis_bus_node_flag::fail)) {
            for (const auto slot : slots) {
                refuse(slot, target_id + " is not a healthy Redis primary");
            }
            return;
        }
        std::string error;
        auto e = migration_endpoint(job, error);
        if (!e) {
            throw std::runtime_error("the Redis nodes' credentials are gone (" +
                                     (error.empty() ? std::string("inline password") : error) +
                                     ")");
        }
        std::shared_ptr<boost::asio::ssl::context> tls;
        if (e->_tls) {
            tls = redis_gateway_detail::replica_tls_context(*e);
        }
        redis_gateway_detail::cluster_node_client dest(tls, *e, target->_ip, target->_port,
                                                       _config._kythira_version);
        const auto each = [&](std::string_view how, const std::string& node) {
            std::vector<std::vector<std::string>> cmds;
            cmds.reserve(slots.size());
            for (const auto slot : slots) {
                cmds.push_back(
                    {"CLUSTER", "SETSLOT", std::to_string(slot), std::string(how), node});
            }
            return cmds;
        };
        for (const auto& r : dest.pipeline(each("IMPORTING", view._self))) {
            if (r.is_error()) {
                throw std::runtime_error("CLUSTER SETSLOT IMPORTING: " + r._text);
            }
        }
        {
            std::lock_guard lock(_member_exports_mutex);
            for (const auto slot : slots) {
                _member_exports[slot]._ask = target->_ip + ":" + std::to_string(target->_port);
            }
        }
        // Commands let through before the slots were marked finish before
        // the first walk: one still running could otherwise write a key
        // after the last walk found none, left in Kythira once the slot
        // is Redis's.
        for (const auto until = std::chrono::steady_clock::now() + std::chrono::seconds{10};;) {
            bool busy = false;
            {
                std::lock_guard lock(_member_exports_mutex);
                for (const auto slot : slots) {
                    busy = busy || _member_slot_active.at(slot) != 0;
                }
            }
            if (!busy) {
                break;
            }
            if (std::chrono::steady_clock::now() >= until || st._stop.load()) {
                throw std::runtime_error("commands on the slots kept running; trying again");
            }
            std::this_thread::sleep_for(std::chrono::milliseconds{2});
        }
        session xs;
        xs._identity = identity;
        xs._source = "cluster-export:" + job._id;
        std::uint64_t batch = 100;
        std::uint64_t rate = 0;
        {
            const auto b = option(redis_member_option::export_batch, "100");
            (void)std::from_chars(b.data(), b.data() + b.size(), batch);
            const auto t = option(redis_member_option::export_rate, "0");
            (void)std::from_chars(t.data(), t.data() + t.size(), rate);
        }
        batch = std::max<std::uint64_t>(batch, 1);
        std::uint64_t moved = 0;
        // Batches of `batch` keys across the step's slots, until a walk
        // finds none: a key created after the first walk (by a command that
        // passed the routing check before the slots were marked) is found
        // by the next.
        const auto settle_until = std::chrono::steady_clock::now() + std::chrono::seconds{10};
        for (;;) {
            std::string err;
            auto found = keys_in_slots(xs, slots, err);
            if (!found) {
                throw std::runtime_error("the slots' keys: " + err);
            }
            if (found->empty()) {
                // A command still running here on a key of these slots
                // found it present and may write it after this walk: the
                // slots go to Redis only once none is, and a walk after
                // it finds what it wrote.
                bool serving = false;
                {
                    std::lock_guard lock(_member_exports_mutex);
                    for (const auto slot : slots) {
                        if (auto it = _member_exports.find(slot);
                            it != _member_exports.end() && !it->second._serving.empty()) {
                            serving = true;
                        }
                    }
                }
                if (!serving) {
                    break;
                }
                if (std::chrono::steady_clock::now() >= settle_until || st._stop.load()) {
                    throw std::runtime_error("commands on the slots kept running; trying again");
                }
                std::this_thread::sleep_for(std::chrono::milliseconds{2});
                continue;
            }
            for (std::size_t at = 0; at < found->size(); at += batch) {
                if (st._stop.load()) {
                    return;  // the slots stay IMPORTING on T; the next holder goes on
                }
                const std::vector<std::string> chunk(
                    found->begin() + static_cast<std::ptrdiff_t>(at),
                    found->begin() + static_cast<std::ptrdiff_t>(
                                         std::min<std::size_t>(at + batch, found->size())));
                const auto* keys = &chunk;
                {
                    std::lock_guard lock(_member_exports_mutex);
                    for (const auto& k : chunk) {
                        _member_exports[redis_cluster::key_slot(k)]._in_flight.insert(k);
                    }
                }
                const auto release_keys = [&] {
                    std::lock_guard lock(_member_exports_mutex);
                    for (const auto& k : chunk) {
                        _member_exports[redis_cluster::key_slot(k)]._in_flight.erase(k);
                    }
                };
                // Commands let through on these keys before they were marked
                // finish first; new ones wait for the batch.
                const auto busy_until = std::chrono::steady_clock::now() + std::chrono::seconds{10};
                for (;;) {
                    bool busy = false;
                    {
                        std::lock_guard lock(_member_exports_mutex);
                        for (const auto& k : chunk) {
                            const auto& e = _member_exports[redis_cluster::key_slot(k)];
                            busy = busy || e._serving.contains(k);
                        }
                    }
                    if (!busy) {
                        break;
                    }
                    if (std::chrono::steady_clock::now() >= busy_until || st._stop.load()) {
                        release_keys();
                        throw std::runtime_error("keys stayed busy; trying again");
                    }
                    std::this_thread::sleep_for(std::chrono::milliseconds{2});
                }
                // Commands that reached the data layer some other way (see M6).
                pause(std::chrono::milliseconds{k_member_export_grace_ms});
                bool done = false;
                try {
                    for (int attempt = 0; attempt < 5 && !done; ++attempt) {
                        if constexpr (k_snapshot) {
                            std::vector<std::string> watch{"WATCH"};
                            watch.insert(watch.end(), keys->begin(), keys->end());
                            if (auto w = run(xs, watch); w.is_error()) {
                                throw std::runtime_error("WATCH: " + w._text);
                            }
                        }
                        std::vector<std::string> present;
                        for (const auto& k : *keys) {
                            auto body = run(xs, {"DUMP", k});
                            if (body.is_error()) {
                                throw std::runtime_error("DUMP: " + body._text);
                            }
                            if (body._kind != redis_reply_kind::bulk) {
                                continue;  // gone meanwhile
                            }
                            auto ttl = run(xs, {"PTTL", k});
                            const auto ms =
                                ttl._kind == redis_reply_kind::integer ? ttl._integer : -1;
                            if (ms == -2) {
                                continue;
                            }
                            auto put = dest.call({"RESTORE-ASKING", k,
                                                  std::to_string(std::max<std::int64_t>(ms, 0)),
                                                  body._text, "REPLACE"});
                            if (put.is_error()) {
                                throw std::runtime_error("RESTORE-ASKING on " + target_id + ": " +
                                                         put._text);
                            }
                            present.push_back(k);
                        }
                        std::vector<std::string> del{"DEL"};
                        del.insert(del.end(), present.begin(), present.end());
                        if constexpr (k_snapshot) {
                            if (present.empty()) {
                                (void)run(xs, {"UNWATCH"});
                                done = true;
                                break;
                            }
                            // The delete only if nothing changed since WATCH: a
                            // null EXEC sends the batch again.
                            (void)run(xs, {"MULTI"});
                            (void)run(xs, del);
                            auto exec = run(xs, {"EXEC"});
                            if (exec.is_error()) {
                                throw std::runtime_error("EXEC: " + exec._text);
                            }
                            if (exec._kind == redis_reply_kind::array) {
                                moved += present.size();
                                done = true;
                            }
                        } else {
                            if (!present.empty()) {
                                if (auto d = run(xs, del); d.is_error()) {
                                    throw std::runtime_error("DEL: " + d._text);
                                }
                            }
                            moved += present.size();
                            done = true;
                        }
                    }
                    // The batch stays in flight until plain reads see it
                    // gone. With transactions a batch over more than one
                    // shard commits in two phases: EXEC answers once the
                    // commit is decided, and each shard resolves its delete
                    // intents after, unseen by plain reads (Requirement 5.1)
                    // until then. A command let through meanwhile found its
                    // key still here (EXISTS), wrote it over the resolved
                    // tombstone and left the key, with that write, in a slot
                    // Redis then took; the walk could also find the key and
                    // move its stale value again.
                    if (done && !wait_gone(xs, *keys)) {
                        return;  // stopped; the next holder carries on
                    }
                } catch (...) {
                    release_keys();
                    throw;
                }
                release_keys();
                if (!done) {
                    throw std::runtime_error("keys kept changing while being moved; trying again");
                }
                if (rate > 0) {
                    pause(std::chrono::milliseconds{keys->size() * 1000 / rate});
                }
            }
        }
        const auto node_cmds = each("NODE", target_id);
        for (const auto& r : dest.pipeline(node_cmds)) {
            if (r.is_error()) {
                throw std::runtime_error("CLUSTER SETSLOT NODE on " + target_id + ": " + r._text);
            }
        }
        (void)svc.with_member([&](redis_cluster_member& m) {
            for (const auto slot : slots) {
                m.release_slot(slot, redis_bus_id(target_id));
            }
            return 0;
        });
        publish();
        {
            std::lock_guard lock(_member_exports_mutex);
            for (const auto slot : slots) {
                _member_exports.erase(slot);
            }
        }
        if (auto nodes = redis_parse_cluster_nodes(dest.call({"CLUSTER", "NODES"})._text)) {
            for (const auto& n : *nodes) {
                const auto id = redis_bus_id_text(n._id);
                if (id == view._self || id == target_id || n.has("fail") || n.has("noaddr") ||
                    n.has("handshake") || n._hostname.starts_with("kythira-")) {
                    continue;
                }
                try {
                    redis_gateway_detail::cluster_node_client c(tls, *e, n._ip, n._port,
                                                                _config._kythira_version);
                    (void)c.pipeline(node_cmds);
                } catch (const std::exception&) {
                    // Gossip carries the new owner to it.
                }
            }
        }
        _logger.log(log_level::info, "redis cluster member: slots exported",
                    {{"job", job._id},
                     {"slots", redis_member_slots_text(slots)},
                     {"to", target_id},
                     {"keys", std::to_string(moved)}});
    };
    std::chrono::milliseconds backoff{500};
    while (!st._stop.load()) {
        const auto target = option(redis_member_option::export_to, {});
        if (target.empty()) {
            break;
        }
        auto step = redis_member_step(option(redis_member_option::export_step, "1"));
        step = std::max<std::uint64_t>(step, 1);
        const auto owned = svc.with_member([](redis_cluster_member& m) { return m.slots(); });
        std::vector<std::uint16_t> next;
        {
            // Read with the refused slots, as for imports.
            std::lock_guard lock(st._mutex);
            const auto it = st._options.find(std::string(redis_member_option::export_slots));
            const auto pending =
                redis_member_slots_parse(it == st._options.end() ? std::string{} : it->second);
            if (!pending) {
                break;
            }
            for (std::uint16_t slot = 0; slot < redis_bus_slots && next.size() < step; ++slot) {
                if (redis_bus_slot_owned(*pending, slot) && redis_bus_slot_owned(owned, slot) &&
                    !redis_bus_slot_owned(st._export_refused, slot)) {
                    next.push_back(slot);
                }
            }
        }
        if (next.empty()) {
            break;
        }
        try {
            export_step(next, target);
            backoff = std::chrono::milliseconds{500};
        } catch (const std::exception& ex) {
            {
                std::lock_guard lock(st._mutex);
                st._export_error = "slots " + redis_member_slots_text(next) + ": " + ex.what();
            }
            _logger.log(
                log_level::warning, "redis cluster member: slot export failed; retrying",
                {{"job", job._id}, {"slots", redis_member_slots_text(next)}, {"error", ex.what()}});
            pause(backoff);
            backoff = std::min(backoff * 2, std::chrono::milliseconds{30000});
        }
    }
    if (st._stop.load()) {
        // Stopped mid-slot: the routing goes with this holder; the next one
        // sets it up again when it carries on.
        std::lock_guard lock(_member_exports_mutex);
        _member_exports.clear();
    }
}

/// One member on this gateway: the bus from the member's record, its state
/// written back four times a lease (renewing it), until `LEAVE` cancels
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
    auto snapshot = redis_member_snapshot_of(job._options);
    if (ip.empty() && snapshot) {
        // No IP to announce: use the one this host reaches the cluster
        // from, which is the address the nodes see on the member's links
        // anyway. It goes into the record, where gateways not holding the
        // member read it to send clients on (`cluster_member_elsewhere`);
        // "?" there could only tell them to try again.
        std::string toward;
        if (!snapshot->_peers.empty()) {
            toward = snapshot->_peers.front()._ip;
        } else if (auto seed = redis_member_peers_parse(
                       std::string(40, '0') + " " +
                       job._options[std::string(redis_member_option::seed)]);
                   seed && !seed->empty()) {
            toward = seed->front()._ip;
        }
        ip = redis_gateway_detail::local_ip_toward(toward);
    }
    auto config = redis_member_config_of(job._options, ip, port, bus_port);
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
    // Slot imports (task 14): the writer hands the record's import options
    // to the import thread and takes finished or refused slots out.
    const auto imports = std::make_shared<redis_member_import_state>();
    imports->_svc = &svc;
    std::thread writer([this, r, imports, store, id = job._id, epoch, lease_ms, address] {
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
                        record_imports(j._options, snap, *imports);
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
    const auto publish_view = [&] { publish_member_view(svc); };
    // Taking over mid-export: the previous holder may already have moved
    // some keys of the step it was on to the Redis node (which still has
    // the slots IMPORTING), and may have finished whole steps (the slots
    // are the node's) after its last record write, which the restored
    // member still owns. Before any client is served, the slots the node
    // owns are given up and the ones it may hold keys of are routed as
    // migrating, so a key missing here is sent there with -ASK, never
    // created here: a key written here in a slot Redis owns would stay
    // behind, and the write with it, once the member gives the slot up
    // (seen as one lost INCR and one key left in Kythira after EXPORT).
    if (auto slots_it = job._options.find(std::string(redis_member_option::export_slots)),
        to_it = job._options.find(std::string(redis_member_option::export_to));
        slots_it != job._options.end() && to_it != job._options.end()) {
        auto step_it = job._options.find(std::string(redis_member_option::export_step));
        const auto step = std::max<std::uint64_t>(
            redis_member_step(step_it == job._options.end() ? "1" : step_it->second), 1);
        const auto pending = redis_member_slots_parse(slots_it->second);
        const auto view =
            svc.with_member([](redis_cluster_member& m) { return redis_member_view_of(m); });
        const auto owned = svc.with_member([](redis_cluster_member& m) { return m.slots(); });
        for (const auto& n : view._nodes) {
            if (!pending || n._id != to_it->second || n._ip.empty()) {
                continue;
            }
            // The node's own line says which slots it owns and imports;
            // without it every slot left is routed as migrating.
            std::optional<redis_cluster_nodes_line> target;
            try {
                std::string error;
                if (auto e = migration_endpoint(job, error)) {
                    std::shared_ptr<boost::asio::ssl::context> tls;
                    if (e->_tls) {
                        tls = redis_gateway_detail::replica_tls_context(*e);
                    }
                    redis_gateway_detail::cluster_node_client c(tls, *e, n._ip, n._port,
                                                                _config._kythira_version);
                    if (auto lines =
                            redis_parse_cluster_nodes(c.call({"CLUSTER", "NODES"})._text)) {
                        for (auto& l : *lines) {
                            if (l.has("myself") && redis_bus_id_text(l._id) == n._id) {
                                target = std::move(l);
                            }
                        }
                    }
                }
            } catch (const std::exception&) {
                // Unreachable for now: the safe plan below.
            }
            const auto plan = redis_member_takeover_plan_of(*pending, owned, step, target);
            if (!plan._release.empty()) {
                (void)svc.with_member([&](redis_cluster_member& m) {
                    for (const auto slot : plan._release) {
                        m.release_slot(slot, redis_bus_id(n._id));
                    }
                    return 0;
                });
                _logger.log(log_level::warning,
                            "redis cluster member: slots already exported given up on takeover",
                            {{"job", job._id},
                             {"slots", redis_member_slots_text(plan._release)},
                             {"to", n._id}});
            }
            std::lock_guard lock(_member_exports_mutex);
            for (const auto slot : plan._ask) {
                _member_exports[slot]._ask = n._ip + ":" + std::to_string(n._port);
            }
        }
    }
    publish_view();
    bool hand_back = false;
    std::thread importer;
    // Renew four times a lease (at most once a second): the fence at two
    // thirds of it then leaves well over one renewal of slack. Once a
    // second against a 2 s lease (node timeout 6 s) left a third of a
    // second, and one slow catalog write stopped a healthy member.
    const int renew_ticks = static_cast<int>(std::clamp<std::uint64_t>(lease_ms / 4 / 100, 1, 10));
    for (int tick = 0;; ++tick) {
        std::this_thread::sleep_for(std::chrono::milliseconds{100});
        publish_view();
        if (!imports->_running.load()) {
            if (importer.joinable()) {
                importer.join();
            }
            bool pending = false;
            {
                std::lock_guard lock(imports->_mutex);
                pending =
                    imports->_options.contains(std::string(redis_member_option::import_slots)) ||
                    imports->_options.contains(std::string(redis_member_option::export_slots));
            }
            if (pending) {
                imports->_running = true;
                importer = std::thread([this, imports, job] {
                    try {
                        run_member_import(job, *imports);
                        run_member_export(job, *imports);
                    } catch (const std::exception& ex) {
                        _logger.log(log_level::error, "redis cluster member: import stopped",
                                    {{"job", job._id}, {"error", ex.what()}});
                    }
                    imports->_running = false;
                });
            }
        }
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
        if (tick % renew_ticks == renew_ticks - 1) {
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
        _member_view_order.withdraw(self_id);
    }
    imports->_stop = true;
    if (importer.joinable()) {
        importer.join();
    }
    {
        // A step that was finishing may have stored a view it read after
        // the withdrawal above; it is gone with the step.
        std::lock_guard lock(_member_views_mutex);
        _member_views.erase(self_id);
        _member_view_order.withdraw(self_id);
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
