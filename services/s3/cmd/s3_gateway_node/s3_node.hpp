// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// What one S3 node runs, built from its settings
// (.kiro/specs/s3-compatible-storage/ tasks 16, 16a and 17): the chunk
// store, the outbound clients, the data path, the internal listener, the
// front end, the S3 API and website listeners (the gateway), and the
// leader-side workers, over whichever metadata layer the node has.
//
// The gateway serves the API through its own front end, in process, unless
// `KYTHIRA_S3_FRONT_END_ENDPOINTS` names front ends: it then authenticates
// each request and hands it to the front end its prefix maps to
// (`s3_gateway.hpp`), its own included, in process, when its node id is
// listed. A front end serves gateways' calls on the internal listener.
//
// Metadata:
//
//  - `start()`: the group in process and in memory (local_metadata) on a
//    metadata node without Raft peers, or the metadata nodes over the
//    internal transport (remote_metadata) on a front end.
//  - `start_with(meta, leads, group_routes)`: any metadata_access; the S3
//    module (s3_module.hpp) passes the index group on Raft, its leadership
//    and the routes the members forward on.

#include <kythira/s3/s3_authenticated_call.hpp>
#include <kythira/s3/s3_gateway.hpp>
#include <kythira/s3/s3_host_link.hpp>
#include <kythira/s3/s3_lifecycle.hpp>
#include <kythira/s3/s3_migration.hpp>
#include <kythira/s3/s3_node_config.hpp>
#include <kythira/s3/s3_notifications.hpp>
#include <kythira/s3/s3_outbound.hpp>
#include <kythira/s3/s3_placement_mover.hpp>
#include <kythira/s3/s3_remote_metadata.hpp>
#include <kythira/s3/s3_replication.hpp>
#include <kythira/s3/s3_roles.hpp>
#include <kythira/s3/s3_service.hpp>
#include <kythira/s3/s3_sweeps.hpp>
#include <kythira/s3/s3_tiers.hpp>
#include <kythira/s3/s3_workers.hpp>

#include <raft/beast_https_server.hpp>
#if defined(KYTHIRA_S3_NODE_METAL)
#include "metal_link.hpp"
#endif
#include <raft/chunk_service.hpp>
#include <raft/chunk_store.hpp>
#include <raft/layer_identity.hpp>
#include <raft/mtls_https_client.hpp>
#include <raft/record_segment_store.hpp>
#include <raft/static_key_authorizer.hpp>

#include <algorithm>
#include <chrono>
#include <deque>
#include <mutex>
#include <filesystem>
#include <functional>
#include <iostream>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace kythira::s3_node {

namespace s3 = kythira::s3;
namespace https = kythira::https;
namespace http = boost::beast::http;

inline void log_line(bool warning, std::string_view line) {
    std::cerr << (warning ? "[warn] " : "[info] ") << "s3_gateway_node: " << line << "\n";
}

inline auto plain(unsigned status, std::string body) -> https::response {
    https::response r{static_cast<http::status>(status), 11};
    r.set(http::field::content_type, "text/plain");
    r.body() = std::move(body);
    return r;
}

/// One request from the listener as the pipeline takes it.
inline auto to_s3(const https::request& req, const https::request_context& ctx, bool secure)
    -> s3::http_request {
    s3::http_request in;
    in.method = std::string(req.method_string());
    in.target = std::string(req.target());
    for (const auto& f : req) {
        in.headers.emplace_back(std::string(f.name_string()), std::string(f.value()));
    }
    in.host = s3::find_header(in.headers, "Host").value_or("");
    in.body = s3::memory_body(req.body());
    in.source_ip = ctx.peer_address;
    in.secure_transport = secure;
    return in;
}

/// The pipeline's answer as a whole-body listener sends it: HTTP/2
/// requests, which the streaming entry point does not take. A streamed
/// body is collected here.
inline auto from_s3(s3::s3_response out) -> https::response {
    https::response res{static_cast<http::status>(out.status), 11};
    for (const auto& [k, v] : out.headers) {
        if (kythira::aws_rest_xml::detail::iequals(k, "Content-Length")) {
            // Through content_length(), so the listener sees it is set and
            // keeps it on a HEAD answer.
            res.content_length(std::stoull(v));
        } else {
            res.insert(k, v);
        }
    }
    if (out.stream) {
        std::string body;
        body.reserve(out.stream_length);
        const auto err = out.stream([&body](std::span<const std::byte> b) {
            body.append(reinterpret_cast<const char*>(b.data()), b.size());  // NOLINT
            return true;
        });
        if (err) {
            // After the headers S3 can only cut the connection; before them
            // the listener answers 500 and closes.
            throw std::runtime_error("object read failed: " + err->message);
        }
        res.body() = std::move(body);
    } else {
        res.body() = std::move(out.body);
    }
    return res;
}

/// The wire bytes a listener takes for a body of `max_request_bytes`: a
/// sixteenth more for aws-chunked framing and multipart form fields.
[[nodiscard]] inline auto wire_limit(std::uint64_t max_request_bytes) -> std::uint64_t {
    return max_request_bytes + (max_request_bytes / 16) + (std::uint64_t{1} << 20U);
}

/// The listener's body as the pipeline pulls it, a piece at a time.
[[nodiscard]] inline auto listener_body(https::body_exchange& x) -> s3::body_source {
    return [&x](std::string& out) -> kythira::aws_rest_xml::result<bool> {
        try {
            return x.read(out, s3::front_end_api::piece_bytes);
        } catch (const std::exception& e) {
            return kythira::aws_rest_xml::errors::make(
                400, "IncompleteBody",
                std::string("The request body could not be read: ") + e.what());
        }
    };
}

/// Sends `out` through `x`: the head with the body's length, then the
/// body, streamed as an object read produces it. An object read that fails
/// after the head leaves the answer unfinished, which cuts the connection,
/// as S3 does.
inline void send_streamed(https::body_exchange& x, s3::s3_response out) {
    https::response head{static_cast<http::status>(out.status), 11};
    std::optional<std::uint64_t> declared;
    for (const auto& [k, v] : out.headers) {
        if (kythira::aws_rest_xml::detail::iequals(k, "Content-Length")) {
            try {
                declared = std::stoull(v);
            } catch (const std::exception&) {
                declared.reset();
            }
        } else {
            head.insert(k, v);
        }
    }
    const bool head_request = x.head().method() == http::verb::head;
    const std::uint64_t length = head_request ? declared.value_or(0)
                                 : out.stream ? out.stream_length
                                              : out.body.size();
    if (!x.start(std::move(head), length)) {
        return;
    }
    if (out.stream && !head_request) {
        const auto err = out.stream([&x](std::span<const std::byte> b) {
            // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
            return x.write(std::string_view(reinterpret_cast<const char*>(b.data()), b.size()));
        });
        if (err) {
            log_line(true, "object read failed midway: " + err->message);
            return;
        }
    } else if (!head_request && !x.write(out.body)) {
        return;
    }
    (void)x.finish();
}

/// Serves S3 requests through a listener's streaming entry point (task
/// 17b): the pipeline pulls the request body as it arrives and the answer
/// streams back, so neither is held whole.
[[nodiscard]] inline auto streamed_s3(std::function<s3::s3_response(s3::http_request)> serve,
                                      bool secure) -> https::body_handler {
    return [serve = std::move(serve), secure](https::body_exchange& x,
                                              const https::request_context& ctx) {
        auto in = to_s3(x.head(), ctx, secure);
        in.body = listener_body(x);
        send_streamed(x, serve(std::move(in)));
        return true;
    };
}

/// A call to a front end over the mutual-TLS client's streamed request.
class mtls_call_channel final : public s3::call_channel {
public:
    explicit mtls_call_channel(std::unique_ptr<kythira::mtls::streamed_request> r)
        : _r(std::move(r)) {}

    auto write(std::string_view bytes) -> bool override { return _r->write(bytes); }
    auto finish() -> std::optional<unsigned> override { return _r->finish(); }
    auto read(std::string& out, std::size_t max) -> std::optional<bool> override {
        return _r->read(out, max);
    }

private:
    std::unique_ptr<kythira::mtls::streamed_request> _r;
};

/// A static-key authorizer that also answers anonymous requests: refused,
/// so only ACL grants to AllUsers open a bucket to anonymous readers (there
/// is no policy evaluator without IAM).
struct static_authorizer {
    kythira::aws_auth::static_key_authorizer keys;

    static_authorizer(std::vector<kythira::aws_auth::static_key> k, std::string partition)
        : keys(std::move(k), std::move(partition)) {
        keys.register_service(s3::s3_static_roles());
    }

    auto authenticate(const kythira::sigv4::request& r, const kythira::sigv4::service_rules& rules)
        -> kythira::aws_auth::authn_result {
        return keys.authenticate(r, rules);
    }
    auto resolve(const kythira::sigv4::claim& c, kythira::sigv4::error_protocol p)
        -> kythira::aws_auth::resolve_result {
        return keys.resolve(c, p);
    }
    auto authorize(const kythira::aws_auth::principal_context& w,
                   const kythira::aws_auth::authz_request& r) -> kythira::aws_auth::authz_decision {
        return keys.authorize(w, r);
    }
};

/// A route the internal listener hands over: (method, target, body) to the
/// status and body.
using route_handler = std::function<std::pair<unsigned, std::string>(
    std::string_view method, std::string_view target, std::string_view body)>;

/// The mutual-TLS client settings for calls to other S3 nodes.
[[nodiscard]] inline auto internal_client_config(const s3::node_config& cfg)
    -> kythira::mtls::client_config {
    kythira::mtls::client_config c;
    c.cert_path = cfg.internal_tls.cert;
    c.key_path = cfg.internal_tls.key;
    c.ca_path = cfg.internal_tls.ca;
    c.timeout = std::chrono::seconds(30);
    c.max_body_bytes = std::uint64_t{64} << 20U;
    return c;
}

/// Every node's chunk access a placement may name, by node id: this
/// node's store, the metadata nodes' (co-located) and the blob nodes' (a
/// pool). Members learned at run time (an evacuation's target, task 19)
/// are added while the data path reads it, so lookups lock; what is added
/// stays put, so a pointer handed out remains good.
class copy_set {
public:
    explicit copy_set(kythira::mtls::client_config client) : _client(std::move(client)) {}

    void add_local(const std::string& id, kythira::local_chunk_access& local) {
        const std::scoped_lock lock(_mutex);
        if (find_locked(id) == nullptr) {
            _copies.emplace_back(id, local);
            _inventories.push_back(std::make_unique<s3::chunk_inventory>(id, local));
        }
    }

    /// Adds `id` at `url` unless it is known already.
    void add_remote(const std::string& id, const std::string& url) {
        const std::scoped_lock lock(_mutex);
        if (find_locked(id) != nullptr) {
            return;
        }
        _remotes.push_back(std::make_unique<kythira::remote_chunk_access>(
            _client, url, kythira::chunk_store_options{}._max_chunk_bytes));
        _copies.emplace_back(id, *_remotes.back());
        _inventories.push_back(std::make_unique<s3::chunk_inventory>(id, *_remotes.back()));
    }

    [[nodiscard]] auto find(std::string_view id) const -> const s3::chunk_copy* {
        const std::scoped_lock lock(_mutex);
        return find_locked(id);
    }

    [[nodiscard]] auto inventories() const -> std::vector<const s3::chunk_inventory*> {
        const std::scoped_lock lock(_mutex);
        std::vector<const s3::chunk_inventory*> out;
        out.reserve(_inventories.size());
        for (const auto& i : _inventories) {
            out.push_back(i.get());
        }
        return out;
    }

    [[nodiscard]] auto empty() const -> bool {
        const std::scoped_lock lock(_mutex);
        return _copies.empty();
    }

    [[nodiscard]] auto resolver() const -> s3::copy_resolver {
        return [this](std::string_view id) { return find(id); };
    }

private:
    [[nodiscard]] auto find_locked(std::string_view id) const -> const s3::chunk_copy* {
        for (const auto& c : _copies) {
            if (c.node() == id) {
                return &c;
            }
        }
        return nullptr;
    }

    kythira::mtls::client_config _client;
    mutable std::mutex _mutex;
    std::vector<std::unique_ptr<kythira::remote_chunk_access>> _remotes;
    std::deque<s3::chunk_copy> _copies;
    std::vector<std::unique_ptr<s3::chunk_inventory>> _inventories;
};

class node {
public:
    explicit node(const s3::node_config& cfg) : _cfg(cfg) {}

    node(const node&) = delete;
    auto operator=(const node&) -> node& = delete;
    node(node&&) = delete;
    auto operator=(node&&) -> node& = delete;
    ~node() { stop(); }

    /// Starts a node whose metadata is in process and in memory, or remote.
    void start() {
        if (_cfg.raft()) {
            throw std::logic_error("s3 node: a Raft member starts through the S3 module");
        }
        if (_cfg.roles.has(s3::role::data)) {
            // The index is in memory, so the change log it keeps state for
            // starts empty too.
            std::filesystem::remove_all(_cfg.data_dir / "changes");
            _changes = std::make_unique<kythira::record_segment_store>(
                kythira::record_segment_store_options{._data_dir = _cfg.data_dir / "changes"});
            _local = std::make_unique<s3::local_metadata>(s3::index_options{}, _changes.get());
            // One metadata node holds its group alone, so it always leads.
            start_with(*_local, {}, {});
        } else if (!_cfg.metadata_endpoints.empty()) {
            std::vector<std::string> urls;
            for (const auto& [id, url] : _cfg.metadata_endpoints) {
                urls.push_back(url);
            }
            auto client = std::make_shared<kythira::mtls::client>(internal_client_config(_cfg));
            _remote = std::make_unique<s3::remote_metadata>(s3::endpoint_transport(
                urls, [client](const std::string& url, const std::string& target,
                               const std::string& body) {
                    return client->request("POST", url, target, body, "application/octet-stream",
                                           "kythira-s3");
                }));
            start_with(*_remote, {}, {});
        } else {
            start_with(_none, {}, {});
        }
    }

    /// Starts every layer the roles name over `meta`. `leads` gates the
    /// workers (empty: this node always leads); `group_routes` serves the
    /// index group's member routes (empty: none here).
    template<s3::metadata_access M>
    void start_with(M& meta, std::function<bool()> leads, route_handler group_routes) {
        build_blobs();
        build_outbound();
        s3::placement_view::fetch_fn fetch = [] { return s3::placement_state{}; };
        if constexpr (s3::placement_access<M>) {
            fetch = [&meta] { return meta.placement(); };
        }
        build_data_path(std::move(fetch));
        if (_cfg.roles.has(s3::role::data)) {
            auto server = std::make_shared<s3::metadata_server<M>>(meta);
            _metadata_routes = [server](std::string_view method, std::string_view target,
                                        std::string_view body) {
                return server->handle(method, target, body);
            };
            if constexpr (s3::placement_access<M>) {
                auto admin = std::make_shared<s3::admin_server<M>>(
                    meta, _evacuation,
                    [this](const s3::placement_map& m) { return unreachable_in(m); });
                _admin_routes = [admin](std::string_view method, std::string_view target,
                                        std::string_view body) {
                    return admin->handle(method, target, body);
                };
            }
        }
        _group_routes = std::move(group_routes);
        if (_cfg.roles.has(s3::role::front_end)) {
            build_front_end(meta);
        }
        start_internal();
        if (_cfg.metal) {
            if constexpr (s3::host_link_metadata<M>) {
                start_metal(meta);
            } else {
                throw std::runtime_error(
                    "KYTHIRA_S3_METAL_LISTEN: this node's metadata layer cannot serve "
                    "metal's host link");
            }
        }
        if (_cfg.roles.has(s3::role::gateway)) {
            start_gateway();
        }
        if constexpr (s3::change_log_access<M> && s3::tier_metadata_access<M> &&
                      s3::chunk_metadata_access<M>) {
            if (_cfg.roles.has(s3::role::data)) {
                start_workers(meta, std::move(leads));
            }
        }
        log_line(false, "running roles " + s3::s3_roles_string(_cfg.roles) + " as node " +
                            _cfg.node_id + " in cluster " + _cfg.cluster +
                            (_cfg.raft() ? ", index on Raft with " +
                                               std::to_string(_cfg.raft_peers.size()) + " members"
                                         : ""));
    }

    /// The index group's members now, for co-located placement (a Raft
    /// member's group changes as nodes join and are evacuated). Set before
    /// `start_with`; unset uses the settings' members.
    void set_replicas_source(std::function<std::vector<std::string>()> source) {
        _replicas_source = std::move(source);
    }

    /// The evacuation admin calls, which the Raft module provides. Set
    /// before `start_with`.
    void set_evacuation(s3::evacuation_hooks hooks) { _evacuation = std::move(hooks); }

    /// A metadata node learned at run time (an evacuation's target): its
    /// chunk store joins the ones co-located placement may name.
    void learn_member(const std::string& id, const std::string& url) {
        if (id != _cfg.node_id) {
            _copies.add_remote(id, url);
        }
    }

    /// Whether every live chunk is placed on `voters`, as this node's last
    /// sweeper pass found: true when that pass placed co-located chunks on
    /// exactly these replicas and found every chunk on each of them, every
    /// node answering, or when chunks live in a blob pool and so do not
    /// follow the replicas. An evacuation removes a replica only then
    /// (`s3_module.hpp`), so the replica leaves no chunk behind that the
    /// group's other replicas lack. False before this node's first pass
    /// (it runs on the leader only).
    [[nodiscard]] auto chunks_placed_on(std::vector<std::string> voters) const -> bool {
        const std::scoped_lock lock(_pass_mutex);
        if (!_last_pass) {
            return false;
        }
        if (_last_pass->rule == s3::placement_rule::rendezvous) {
            return true;
        }
        auto used = _last_pass->replicas;
        std::ranges::sort(used);
        std::ranges::sort(voters);
        return _last_pass->placed && used == voters;
    }

    /// Stops taking requests (the workers and every listener). Each
    /// listener first drains: the requests it is answering finish, up to
    /// `KYTHIRA_S3_DRAIN_SECONDS`, before their connections are cut. A
    /// front end cut mid-call would go on committing a write whose gateway
    /// already answered 500, and the client's retry would then be
    /// overwritten by the first attempt landing late. The API and website
    /// listeners drain first, while the internal one still serves their
    /// calls' hops.
    void stop() {
        if (_workers) {
            _workers->stop();
        }
        if (_metal != nullptr) {
            _metal->stop();
        }
        for (auto* s : {_website.get(), _api.get(), _internal.get()}) {
            if (s != nullptr && !s->drain(_cfg.drain_timeout)) {
                log_line(true, "stopping with requests still in flight after " +
                                   std::to_string(_cfg.drain_timeout.count()) + " s (" +
                                   std::to_string(s->in_flight()) + ")");
            }
        }
        // Chunk copies still being written after their PUT was answered
        // at the quorum: let them land, so a planned stop leaves no chunk
        // a copy short for the sweeper to repair.
        if (_data && !_data->drain(_cfg.drain_timeout)) {
            log_line(true, "stopping with " +
                               std::to_string(_data->stats().background_copies_in_flight) +
                               " chunk copies still being written after " +
                               std::to_string(_cfg.drain_timeout.count()) + " s");
        }
        for (auto* s : {_website.get(), _api.get(), _internal.get()}) {
            if (s != nullptr) {
                s->stop();
            }
        }
    }

    [[nodiscard]] auto api_port() const -> std::uint16_t { return _api ? _api->port() : 0; }

    /// The gateway's way to its front ends; null when it serves through its
    /// own front end alone.
    [[nodiscard]] auto front_ends() const -> const s3::front_end_link* { return _link.get(); }

    /// The workers' counters, by job name.
    [[nodiscard]] auto worker_stats(std::string_view job) const -> s3::worker_job_stats {
        return _workers ? _workers->stats(job) : s3::worker_job_stats{};
    }

private:
    /// A front end with no metadata node to reach: never started (the
    /// settings refuse it), here so `start()` has something to pass.
    struct no_metadata {
        static auto none() -> s3::metadata_unavailable {
            return s3::metadata_unavailable("no metadata nodes");
        }
        auto propose(const s3::index_command&) -> s3::index_result { throw none(); }
        [[nodiscard]] auto bucket(std::string_view) const -> std::optional<s3::bucket_descriptor> {
            throw none();
        }
        [[nodiscard]] auto list_buckets(std::string_view) const
            -> std::vector<s3::bucket_descriptor> {
            throw none();
        }
        [[nodiscard]] auto version(std::uint64_t, std::string_view,
                                   const std::optional<std::string>&) const
            -> std::optional<s3::object_version> {
            throw none();
        }
        [[nodiscard]] auto list_objects(std::uint64_t, std::string_view, std::string_view,
                                        std::string_view, std::size_t) const -> s3::object_listing {
            throw none();
        }
        [[nodiscard]] auto list_versions(std::uint64_t, std::string_view, std::string_view,
                                         std::string_view, std::string_view, std::size_t) const
            -> s3::version_listing {
            throw none();
        }
        [[nodiscard]] auto upload(std::uint64_t, std::string_view, std::string_view) const
            -> std::optional<s3::upload_record> {
            throw none();
        }
        [[nodiscard]] auto list_uploads(std::uint64_t, std::string_view, std::string_view,
                                        std::string_view, std::size_t) const
            -> std::pair<std::vector<s3::upload_record>, bool> {
            throw none();
        }
    };

    /// Where co-located placement puts a chunk: the index group's members
    /// (every Raft member, or this node alone), or for a front end the
    /// metadata nodes it reaches.
    [[nodiscard]] auto replicas() const -> std::vector<std::string> {
        std::vector<std::string> out;
        if (_cfg.raft()) {
            for (const auto& [id, addr] : _cfg.raft_peers) {
                out.push_back(id);
            }
            return out;
        }
        if (_cfg.roles.has(s3::role::data)) {
            return {_cfg.node_id};
        }
        for (const auto& [id, url] : _cfg.metadata_endpoints) {
            out.push_back(id);
        }
        return out;
    }

    [[nodiscard]] auto grace_ms() const -> std::uint64_t {
        return static_cast<std::uint64_t>(
            std::chrono::duration_cast<std::chrono::milliseconds>(_cfg.sweep_grace).count());
    }

    /// The longest write the front end lets commit: 15 minutes, or less
    /// when the sweeper's grace period is short, which must exceed it plus
    /// the clock allowance (`s3_sweeps.hpp`).
    [[nodiscard]] auto max_write_ms() const -> std::uint64_t {
        const std::uint64_t standard = std::uint64_t{15} * 60 * 1000;
        const auto grace = grace_ms();
        if (grace > standard + s3::chunk_clock_skew_ms) {
            return standard;
        }
        return grace > 2 * s3::chunk_clock_skew_ms ? (grace - s3::chunk_clock_skew_ms) / 2 : 1;
    }

    void build_blobs() {
        if (!_cfg.roles.has(s3::role::segments)) {
            return;
        }
        kythira::chunk_store_options o;
        o._data_dir = _cfg.data_dir / "blobs";
        _store = std::make_unique<kythira::chunk_store>(std::move(o));
        _local_chunks = std::make_unique<kythira::local_chunk_access>(*_store);
        // The route guard has already checked the caller's layer identity.
        _chunk_service = std::make_unique<kythira::chunk_service>(
            *_store, [](const https::request_context&) { return true; });
    }

    void build_outbound() {
        _keys = std::make_shared<s3::sse_keys>();
        _keys->partition = _cfg.partition;
        if (!_cfg.sse_passphrase.empty()) {
            _keys->s3_managed = s3::key_provider(s3::local_key_provider(_cfg.sse_passphrase));
        }
        if (_cfg.outbound.empty()) {
            log_line(false,
                     "no outbound credentials: SSE-KMS is refused, notifications and "
                     "replication are off");
            return;
        }
        kythira::mtls::client_config tls;
        tls.ca_path = _cfg.outbound_ca;
        tls.client_certificate = false;
        tls.timeout = std::chrono::seconds(30);
        tls.max_body_bytes = _cfg.max_request_bytes;
        auto secure = std::make_shared<kythira::mtls::client>(tls);
        tls.plaintext = true;
        auto plain_client = std::make_shared<kythira::mtls::client>(tls);
        _outbound.endpoints = _cfg.endpoints;
        _outbound.credentials = _cfg.outbound;
        _outbound.region = _cfg.region;
        _outbound.send =
            [secure, plain_client](
                const s3::outbound_request& r) -> std::optional<std::pair<unsigned, std::string>> {
            std::vector<std::pair<std::string, std::string>> extra;
            std::string content_type;
            for (const auto& [k, v] : r.headers) {
                if (kythira::aws_rest_xml::detail::iequals(k, "Content-Type")) {
                    content_type = v;
                } else if (!kythira::aws_rest_xml::detail::iequals(k, "Host")) {
                    extra.emplace_back(k, v);
                }
            }
            const auto& c = r.url.starts_with("http://") ? *plain_client : *secure;
            return c.request(r.method, r.url, r.target, r.body, content_type, "kythira-s3", extra);
        };
        _keys->kms = s3::key_provider(s3::kms_api_provider(s3::make_kms_call(_outbound)));
        _notifications =
            s3::notification_sink(s3::notification_api_sink(s3::make_event_api_call(_outbound)));
    }

    void build_data_path(s3::placement_view::fetch_fn fetch) {
        if (!_cfg.roles.has(s3::role::front_end) && !_cfg.roles.has(s3::role::data)) {
            return;
        }
        if (_local_chunks) {
            _copies.add_local(_cfg.node_id, *_local_chunks);
        }
        for (const auto& [id, url] : _cfg.metadata_endpoints) {
            if (id != _cfg.node_id || !_local_chunks) {
                _copies.add_remote(id, url);
            }
        }
        for (const auto& [id, url] : _cfg.blob_endpoints) {
            if (id != _cfg.node_id || !_local_chunks) {
                _copies.add_remote(id, url);
            }
        }
        // Not named `replicas`: that would hide the member function inside
        // its own initializer.
        s3::placement_view::replicas_fn members = [fixed = replicas()] { return fixed; };
        if (_replicas_source) {
            members = _replicas_source;
        }
        _view = std::make_unique<s3::placement_view>(std::move(fetch), std::move(members),
                                                     placement_refresh_ms);
        s3::data_path_options data_options;
        data_options.ack_at_quorum = !_cfg.wait_all_copies;
        _data = std::make_unique<s3::data_path>(
            _view->writes(), _copies.resolver(), data_options, [](const s3::chunk_event& e) {
                log_line(true, "chunk copy on " + e.node + (e.repaired ? " repaired" : " missing"));
            });
        _data->set_read_placement(_view->reads());
    }

    /// Why this node could not use `map`: a pool node it has no way to
    /// reach (`KYTHIRA_S3_BLOB_ENDPOINTS`), or nullopt.
    [[nodiscard]] auto unreachable_in(const s3::placement_map& map) const
        -> std::optional<std::string> {
        for (const auto& n : map.nodes) {
            if (_copies.find(n.id) == nullptr) {
                return "this node cannot reach blob node " + n.id +
                       ": give every node its KYTHIRA_S3_BLOB_ENDPOINTS entry first";
            }
        }
        return std::nullopt;
    }

    /// Metal's host link (task 24) on `KYTHIRA_S3_METAL_LISTEN`: S3's
    /// `host_link` over this node's metadata layer, the blob nodes asked
    /// which host each runs on through their internal listeners.
    template<typename M>
    requires s3::host_link_metadata<M>
    void start_metal([[maybe_unused]] M& meta) {
#if defined(KYTHIRA_S3_NODE_METAL)
        struct parts {
            std::shared_ptr<kythira::mtls::client> client;
            std::unique_ptr<s3::blob_report_cache> reports;
            std::unique_ptr<s3::host_link<M>> link;
            std::unique_ptr<metal_host_service<M>> service;
            std::unique_ptr<metal_listener> listener;
        };
        auto p = std::make_shared<parts>();
        p->client = std::make_shared<kythira::mtls::client>(internal_client_config(_cfg));
        p->reports = std::make_unique<s3::blob_report_cache>(
            _cfg.blob_endpoints, [client = p->client](const std::string&, const std::string& url) {
                return client->request("GET", url, std::string(s3::blob_host_path), "", "",
                                       "kythira-s3");
            });
        p->link = std::make_unique<s3::host_link<M>>(
            meta, [r = p->reports.get()](std::uint64_t host) { return (*r)(host); });
        p->link->set_replicas([this] { return replicas(); });
        p->service = std::make_unique<metal_host_service<M>>(*p->link, log_line);
        https::server_config sc;
        sc.bind_address = _cfg.metal->bind;
        sc.port = _cfg.metal->port;
        sc.tls_cert_path = _cfg.internal_tls.cert;
        sc.tls_key_path = _cfg.internal_tls.key;
        sc.client_ca_path = _cfg.metal_ca;
        p->listener = std::make_unique<metal_listener>(sc, *p->service, log_line);
        p->listener->start();
        _metal = &p->listener->server();
        log_line(false, "metal's host link on " + _cfg.metal->bind + ":" +
                            std::to_string(p->listener->port()));
        _metal_keepalive = std::move(p);
#else
        throw std::runtime_error(
            "KYTHIRA_S3_METAL_LISTEN: this s3_gateway_node was built without the metal module");
#endif
    }

    void start_internal() {
        if (!_cfg.internal) {
            return;
        }
        _guard =
            std::make_unique<kythira::layers::route_guard>(kythira::layers::route_guard_options{
                std::string(s3::layer_service), _cfg.cluster, s3::internal_route_rules(), {}, {}});
        https::server_config sc;
        sc.bind_address = _cfg.internal->bind;
        sc.port = _cfg.internal->port;
        sc.tls_cert_path = _cfg.internal_tls.cert;
        sc.tls_key_path = _cfg.internal_tls.key;
        sc.client_ca_path = _cfg.internal_tls.ca;
        sc.max_body_bytes = kythira::chunk_store_options{}._max_chunk_bytes + (1U << 20U);
        // A gateway's call streams through the body handler, framed.
        sc.max_streamed_body_bytes = wire_limit(_cfg.max_request_bytes);
        sc.io_timeout = std::chrono::seconds(300);
        // A gateway fails over to another front end on this answer: while
        // this node drains, the call has not run here.
        sc.draining_body = std::string(s3::front_end_api::not_executed_body);
        _internal = std::make_unique<https::server>(
            sc,
            [this](const https::request& req, const https::request_context& ctx) {
                return internal(req, ctx);
            },
            log_line);
        _internal->set_body_handler(
            [this](https::body_exchange& x, const https::request_context& ctx) {
                return front_end_call(x, ctx);
            });
        _internal->start();
        log_line(false, "internal listener on " + _cfg.internal->bind + ":" +
                            std::to_string(_internal->port()));
    }

    auto internal(const https::request& req, const https::request_context& ctx) -> https::response {
        const std::string_view target(req.target().data(), req.target().size());
        const auto v = _guard->check(req, ctx);
        if (v.kind == kythira::layers::verdict_kind::not_internal) {
            return plain(404, "not an internal route\n");
        }
        if (!v.permitted()) {
            return plain(403, v.reason + "\n");
        }
        const auto binary = [&](const route_handler& h, std::string_view missing) {
            if (!h) {
                return plain(404, std::string(missing));
            }
            auto [status, body] = h(std::string_view(req.method_string()), target, req.body());
            auto res = plain(status, std::move(body));
            res.set(http::field::content_type, "application/octet-stream");
            return res;
        };
        if (target.starts_with(s3::front_end_route_prefix)) {
            // HTTP/2 only: HTTP/1.1 calls stream through front_end_call.
            if (!_execute) {
                return plain(503, std::string(s3::front_end_api::not_executed_body));
            }
            if (target != s3::front_end_api::call_path) {
                return plain(404, "no such front-end route\n");
            }
            auto [status, body] = s3::serve_call(s3::memory_body(req.body()), _execute);
            auto res = plain(status, std::move(body));
            res.set(http::field::content_type, "application/octet-stream");
            return res;
        }
        if (target.starts_with(s3::metadata_route_prefix)) {
            return binary(_metadata_routes, "this node has no metadata role\n");
        }
        if (target.starts_with(s3::group_route_prefix)) {
            return binary(_group_routes, "this node is not a member of an index group\n");
        }
        if (target.starts_with(s3::admin_route_prefix)) {
            auto res = binary(_admin_routes, "this node has no metadata role\n");
            res.set(http::field::content_type, "application/json");
            return res;
        }
        if (target == s3::blob_host_path) {
            if (!_cfg.roles.has(s3::role::segments)) {
                return plain(404, "this node has no blobs role\n");
            }
            auto res = plain(200, s3::encode_blob_report({_cfg.node_id, _cfg.host_id}));
            res.set(http::field::content_type, "application/json");
            return res;
        }
        if (kythira::chunk_service::owns(target) && _chunk_service) {
            if (auto res = _chunk_service->handle(req, ctx)) {
                return std::move(*res);
            }
        }
        return plain(404, "this node has no blobs role\n");
    }

    /// A gateway's call on the internal listener, streamed both ways (task
    /// 17b): the call's body is read as the gateway sends it and the answer
    /// written as the pipeline produces it. A call this node will not run
    /// is answered before its body is asked for, so the gateway can give it
    /// to another front end. Other routes are declined, to `internal`.
    auto front_end_call(https::body_exchange& x, const https::request_context& ctx) -> bool {
        const auto& req = x.head();
        const std::string_view target(req.target().data(), req.target().size());
        if (!target.starts_with(s3::front_end_route_prefix)) {
            return false;
        }
        const auto early = [&x](unsigned status, std::string_view body) {
            auto res = plain(status, std::string(body));
            if (x.start(res, body.size()) && x.write(body)) {
                (void)x.finish();
            }
            return true;
        };
        const auto v = _guard->check(req, ctx);
        if (!v.permitted()) {
            return early(403, v.reason + "\n");
        }
        if (!_execute) {
            // Not run: the gateway may give it to another front end.
            return early(503, s3::front_end_api::not_executed_body);
        }
        if (target != s3::front_end_api::call_path) {
            return early(404, "no such front-end route\n");
        }
        const bool whole =
            s3::serve_call(listener_body(x), _execute,
                           {[&x](unsigned status) {
                                https::response head{static_cast<http::status>(status), 11};
                                head.set(http::field::content_type, "application/octet-stream");
                                return x.start(std::move(head), std::nullopt);
                            },
                            [&x](std::string_view b) { return x.write(b); }});
        if (whole) {
            (void)x.finish();
        }
        // Otherwise unfinished: the connection is cut and the gateway sees
        // the answer end early.
        return true;
    }

    /// The front end: the pipeline over `meta`, serving this node's own
    /// gateway in process and other gateways' calls.
    template<s3::metadata_access M> void build_front_end(M& meta) {
        _auth = std::make_unique<static_authorizer>(_cfg.keys, _cfg.partition);

        s3::service_options o;
        o.region = _cfg.region;
        o.partition = _cfg.partition;
        o.addressing.domains = _cfg.domains;
        o.account_namespaces = _cfg.account_namespaces;
        o.encryption = _keys;
        o.notifications = _notifications;
        o.website_domains = _cfg.website_domains;
        o.max_write_ms = max_write_ms();
        auto svc = std::make_shared<s3::s3_service<M, static_authorizer>>(meta, *_data, *_auth,
                                                                          std::move(o));
        _service_keepalive = svc;
        _serve = [svc](s3::http_request in) { return svc->serve(std::move(in)); };
        _execute = [svc](const s3::authenticated_call& c, s3::body_source body,
                         std::function<s3::header_list()> trailers) {
            return svc->execute(c, std::move(body), std::move(trailers));
        };
    }

    /// The gateway's link to the front ends `KYTHIRA_S3_FRONT_END_ENDPOINTS`
    /// names; this node's own front end in process.
    void build_link() {
        std::vector<s3::front_end_endpoint> endpoints;
        endpoints.reserve(_cfg.front_end_endpoints.size());
        for (const auto& [id, url] : _cfg.front_end_endpoints) {
            endpoints.push_back({id, url});
        }
        auto tls = internal_client_config(_cfg);
        // Each step of a streamed call: the dial, a write, the wait for an
        // answer while the front end commits, a read.
        tls.timeout = std::chrono::seconds(120);
        auto client = std::make_shared<kythira::mtls::client>(tls);
        _link = std::make_unique<s3::front_end_link>(
            std::move(endpoints),
            [client](const std::string& url) -> s3::call_opening {
                auto r = client->open("POST", url, std::string(s3::front_end_api::call_path),
                                      "application/octet-stream", "kythira-s3", {},
                                      /*expect_continue=*/true);
                if (!r) {
                    return {};
                }
                if (const auto status = r->early_status()) {
                    std::string body;
                    while (body.size() < 4096) {
                        const auto more = r->read(body, 4096);
                        if (!more || !*more) {
                            break;
                        }
                    }
                    return {nullptr, std::pair<unsigned, std::string>(*status, std::move(body))};
                }
                return {std::make_unique<mtls_call_channel>(std::move(r)), std::nullopt};
            },
            _cfg.node_id, _execute,
            [](const std::string& id, const std::string& what) {
                log_line(true, "front end " + id + ": " + what);
            });
    }

    /// The S3 API and website listeners.
    void start_gateway() {
        std::function<s3::s3_response(s3::http_request)> serve = _serve;
        if (!_cfg.front_end_endpoints.empty()) {
            build_link();
            _gate_auth = std::make_unique<static_authorizer>(_cfg.keys, _cfg.partition);
            s3::gateway_options go;
            go.region = _cfg.region;
            go.addressing.domains = _cfg.domains;
            go.website_domains = _cfg.website_domains;
            go.max_body_bytes = _cfg.max_request_bytes;
            auto gw = std::make_shared<s3::s3_gateway<static_authorizer>>(*_gate_auth, go, *_link);
            _gateway_keepalive = gw;
            serve = [gw](s3::http_request in) { return gw->serve(std::move(in)); };
            log_line(false, "gateway hands calls to " +
                                std::to_string(_cfg.front_end_endpoints.size()) +
                                " front ends by prefix");
        }
        if (!serve) {
            throw std::logic_error("s3 node: a gateway needs a front end, here or named");
        }

        https::server_config sc;
        sc.bind_address = _cfg.api.bind;
        sc.port = _cfg.api.port;
        sc.tls_cert_path = _cfg.api_tls.cert;
        sc.tls_key_path = _cfg.api_tls.key;
        sc.insecure_plaintext = _cfg.insecure_plaintext;
        // Bodies stream (task 17b); whole bodies only for HTTP/2, bounded
        // as the internal routes are.
        sc.max_body_bytes = std::min<std::uint64_t>(_cfg.max_request_bytes, 64U << 20U);
        sc.max_streamed_body_bytes = wire_limit(_cfg.max_request_bytes);
        sc.io_timeout = std::chrono::seconds(300);
        const bool secure = !_cfg.insecure_plaintext;
        _api = std::make_unique<https::server>(
            sc,
            [serve, secure](const https::request& req, const https::request_context& ctx) {
                return from_s3(serve(to_s3(req, ctx, secure)));
            },
            log_line);
        _api->set_body_handler(streamed_s3(serve, secure));
        _api->start();
        log_line(false, "S3 API on " + _cfg.api.bind + ":" + std::to_string(_api->port()) +
                            (secure ? " (HTTPS)" : " (plain HTTP)"));

        if (_cfg.website) {
            https::server_config wc;
            wc.bind_address = _cfg.website->bind;
            wc.port = _cfg.website->port;
            // S3's website endpoints are plain HTTP; HTTPS in front of them
            // is a CDN's job, as on AWS.
            wc.insecure_plaintext = true;
            wc.max_body_bytes = 64 * 1024;
            wc.max_streamed_body_bytes = 64 * 1024;
            _website = std::make_unique<https::server>(
                wc,
                [serve](const https::request& req, const https::request_context& ctx) {
                    return from_s3(serve(to_s3(req, ctx, false)));
                },
                [](bool warning, std::string_view line) {
                    // The listener's plaintext warning is aimed at the API;
                    // a website endpoint is plain HTTP on purpose.
                    if (line.find("PLAINTEXT") == std::string_view::npos) {
                        log_line(warning, line);
                    }
                });
            // Pages stream back as objects do.
            _website->set_body_handler(streamed_s3(serve, false));
            _website->start();
            log_line(false, "website endpoint on " + _cfg.website->bind + ":" +
                                std::to_string(_website->port()) + " for *." +
                                _cfg.website_domains.front());
        }
    }

    template<s3::metadata_access M> void start_workers(M& meta, std::function<bool()> leads) {
        const auto every =
            std::chrono::duration_cast<std::chrono::milliseconds>(_cfg.worker_interval);
        const auto often = std::min(every, std::chrono::milliseconds(5000));
        std::vector<s3::worker_job> jobs;
        auto lifecycle = std::make_shared<s3::lifecycle_worker<M>>(meta);
        jobs.push_back({"lifecycle", every, [lifecycle] {
                            const auto r = lifecycle->run();
                            return r.expired + r.transitioned + r.uploads_aborted == 0
                                       ? std::string{}
                                       : std::to_string(r.expired) + " expired, " +
                                             std::to_string(r.transitioned) + " transitioned, " +
                                             std::to_string(r.uploads_aborted) + " uploads aborted";
                        }});
        auto tiers = std::make_shared<s3::tier_worker<M>>(meta, *_data,
                                                          std::vector<const s3::cloud_tier*>{});
        jobs.push_back({"tiers", every, [tiers] {
                            const auto r = tiers->run();
                            return r.failures == 0 ? std::string{}
                                                   : std::to_string(r.failures) + " failures";
                        }});
        if constexpr (s3::placement_access<M>) {
            if (!_copies.empty()) {
                start_mover(meta, jobs, every);
            }
        }
        if (_notifications) {
            s3::notification_options no;
            no.region = _cfg.region;
            no.partition = _cfg.partition;
            no.account_namespaces = _cfg.account_namespaces;
            auto notifier = std::make_shared<s3::notification_worker<M>>(meta, _notifications, no);
            jobs.push_back({"notifications", often, [notifier] {
                                const auto r = notifier->run();
                                return r.delivered + r.dropped == 0
                                           ? std::string{}
                                           : std::to_string(r.delivered) + " delivered, " +
                                                 std::to_string(r.dropped) + " dropped";
                            }});
            s3::replication_options ro;
            ro.account_namespaces = _cfg.account_namespaces;
            auto replicator = std::make_shared<s3::replication_worker<M>>(
                meta, *_data, _keys, s3::make_replication_call(_outbound, _cfg.max_request_bytes),
                ro);
            jobs.push_back({"replication", often, [replicator] {
                                const auto r = replicator->run();
                                return r.failures == 0 ? std::string{}
                                                       : std::to_string(r.failures) + " failures";
                            }});
        }
        _workers = std::make_unique<s3::worker_runner>(_cfg.roles, std::move(leads),
                                                       std::move(jobs), log_line);
        _workers->start();
    }

    /// The sweeper's pass under the placement mover (task 18): chunks
    /// collected, orphans claimed, copies repaired, and during a move copied
    /// to the new map and released from the old.
    template<s3::metadata_access M>
    requires s3::chunk_metadata_access<M> && s3::placement_access<M>
    void start_mover(M& meta, std::vector<s3::worker_job>& jobs, std::chrono::milliseconds every) {
        s3::sweep_options so;
        so.grace_ms = grace_ms();
        so.max_write_ms = max_write_ms();
        auto sweeper = std::make_shared<s3::chunk_sweeper<M>>(
            meta, [this] { return _copies.inventories(); }, _view->writes(), so);
        s3::placement_mover_options mo;
        mo.initial = _cfg.placement;
        mo.settle_ms = 2 * placement_refresh_ms + s3::chunk_clock_skew_ms;
        mo.max_write_ms = max_write_ms();
        auto mover = std::make_shared<s3::placement_mover<M>>(meta, *sweeper, *_view, mo);
        jobs.push_back({"sweeper", every, [this, sweeper, mover] {
                            const auto r = mover->run();
                            {
                                const std::scoped_lock lock(_pass_mutex);
                                _last_pass = chunk_pass{r.rule, r.replicas, r.sweep.placed()};
                            }
                            std::string out;
                            const auto add = [&out](const std::string& part) {
                                out += (out.empty() ? "" : ", ") + part;
                            };
                            if (r.proposed) {
                                add("placement epoch " + std::to_string(r.epoch) + " set, moving");
                            } else if (!r.refused.empty()) {
                                add("placement refused: " + r.refused);
                            }
                            if (r.sweep.deleted + r.sweep.repaired != 0) {
                                add(std::to_string(r.sweep.deleted) + " deleted, " +
                                    std::to_string(r.sweep.repaired) + " repaired");
                            }
                            if (r.sweep.released != 0) {
                                add(std::to_string(r.sweep.released) + " released");
                            }
                            if (r.finished) {
                                add("placement move to epoch " + std::to_string(r.epoch) + " done");
                            }
                            return out;
                        }});
    }

    /// How often a node reads the placement map again; a move releases old
    /// copies two of these (and the clock allowance) after it starts.
    static constexpr std::uint64_t placement_refresh_ms = 5000;

    /// What this node's last sweeper pass found (it runs on the leader).
    struct chunk_pass {
        s3::placement_rule rule = s3::placement_rule::co_located;
        std::vector<std::string> replicas;
        bool placed = false;
    };
    mutable std::mutex _pass_mutex;
    std::optional<chunk_pass> _last_pass;

    const s3::node_config& _cfg;
    std::unique_ptr<kythira::chunk_store> _store;
    std::unique_ptr<kythira::local_chunk_access> _local_chunks;
    std::unique_ptr<kythira::chunk_service> _chunk_service;
    copy_set _copies{internal_client_config(_cfg)};
    std::function<std::vector<std::string>()> _replicas_source;
    s3::evacuation_hooks _evacuation;
    route_handler _admin_routes;
    std::unique_ptr<s3::placement_view> _view;
    std::unique_ptr<s3::data_path> _data;

    std::unique_ptr<kythira::record_segment_store> _changes;
    std::unique_ptr<s3::local_metadata> _local;
    std::unique_ptr<s3::remote_metadata> _remote;
    no_metadata _none;
    route_handler _metadata_routes;
    route_handler _group_routes;

    std::shared_ptr<s3::sse_keys> _keys;
    s3::outbound_options _outbound;
    s3::notification_sink _notifications;
    std::unique_ptr<static_authorizer> _auth;
    std::shared_ptr<void> _service_keepalive;
    std::function<s3::s3_response(s3::http_request)> _serve;
    s3::call_executor _execute;
    std::unique_ptr<s3::front_end_link> _link;
    std::unique_ptr<static_authorizer> _gate_auth;
    std::shared_ptr<void> _gateway_keepalive;

    std::unique_ptr<kythira::layers::route_guard> _guard;
    std::unique_ptr<https::server> _internal;
    std::unique_ptr<https::server> _api;
    std::unique_ptr<https::server> _website;
    /// Metal's host link (task 24): its listener, and what it runs over.
    https::server* _metal = nullptr;
    std::shared_ptr<void> _metal_keepalive;

    std::unique_ptr<s3::worker_runner> _workers;
};

}  // namespace kythira::s3_node
