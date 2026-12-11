// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <raft/types.hpp>
#include <raft/file_stamp.hpp>
#include <raft/network.hpp>
#include <raft/http_exceptions.hpp>
#include <raft/metrics.hpp>
#include <raft/serializer_registry.hpp>
#include <raft/http_content_negotiation.hpp>
#include <raft/http_connection_gate.hpp>
#include <raft/peer_capability_cache.hpp>
#include <concepts/future.hpp>
#include <network_simulator/types.hpp>

#include <string>
#include <chrono>
#include <cstddef>
#include <filesystem>
#include <unordered_map>
#include <functional>
#include <memory>
#include <optional>
#include <mutex>
#include <condition_variable>
#include <deque>
#include <atomic>
#include <thread>
#include <stop_token>
#include <future>
#include <vector>

// Forward declarations for folly (when available)
#ifdef FOLLY_AVAILABLE
namespace folly {
template<typename T> class Future;
}
#endif

// Forward declarations for cpp-httplib
namespace httplib {
class Client;
class Server;
class SSLServer;
class Request;
class Response;
}

namespace kythira::net_bind {
template<typename Server> class httplib_listeners;
}

namespace kythira {

// Default HTTP transport types implementation using folly
template<typename RPC_Serializer, typename Metrics, typename Executor> struct http_transport_types {
#ifdef FOLLY_AVAILABLE
    template<typename T> using future_template = folly::Future<T>;
#else
    template<typename T> using future_template = network_simulator::SimpleFuture<T>;
#endif
    using serializer_type = RPC_Serializer;
    using serializer_registry_type = single_serializer_registry<RPC_Serializer>;
    using metrics_type = Metrics;
    using executor_type = Executor;
};

// Alternative implementations for different future types
template<typename RPC_Serializer, typename Metrics, typename Executor>
struct std_http_transport_types {
    template<typename T> using future_template = std::future<T>;
    using serializer_type = RPC_Serializer;
    using serializer_registry_type = single_serializer_registry<RPC_Serializer>;
    using metrics_type = Metrics;
    using executor_type = Executor;
};

// Simple future implementation for when folly is not available
template<typename RPC_Serializer, typename Metrics, typename Executor>
struct simple_http_transport_types {
    template<typename T> using future_template = network_simulator::SimpleFuture<T>;
    using serializer_type = RPC_Serializer;
    using serializer_registry_type = single_serializer_registry<RPC_Serializer>;
    using metrics_type = Metrics;
    using executor_type = Executor;
};

// Client configuration structure
struct cpp_httplib_client_config {
    /// @brief Most connections open to any one peer at once (Requirement 11.5).
    ///
    /// Each RPC leases a connection for its whole exchange, so this is also
    /// how many RPCs to one peer can be in flight together. An RPC that finds
    /// every connection leased waits for one to be returned, bounded by its
    /// own deadline. Zero is treated as one.
    std::size_t connection_pool_size{10};
    std::chrono::milliseconds connection_timeout{5000};
    std::chrono::milliseconds request_timeout{10000};
    /// @brief How long a returned connection may sit idle before it is closed
    ///     instead of reused (Requirement 11.4).
    ///
    /// Checked on every lease, across all peers, so an idle connection to a
    /// peer that is no longer contacted is still closed by traffic to others.
    std::chrono::milliseconds keep_alive_timeout{60000};
    bool enable_ssl_verification{true};
    std::string ca_cert_path{};
    std::string client_cert_path{};
    std::string client_key_path{};
    std::string cipher_suites{};
    std::string min_tls_version{"TLSv1.2"};
    std::string max_tls_version{"TLSv1.3"};
    std::string user_agent{"raft-cpp-httplib/1.0"};

    /// @brief Disable Nagle's algorithm on the socket.
    ///
    /// **Default `true`, which is a change of behaviour and a deliberate one.**
    /// cpp-httplib's own default (`CPPHTTPLIB_TCP_NODELAY`) is `false`, so a
    /// small write waits for an ACK the peer's delayed-ACK timer will not send
    /// for 40 ms. That is the wrong default for RPC traffic, where every
    /// message is small and every one is on a latency path.
    ///
    /// It is a field rather than an unconditional call so that a row taken
    /// before this existed can be re-taken as it was originally measured.
    /// `.kiro/specs/multi-raft-performance/` compares rows across sessions and
    /// machines; a behaviour change with no way back makes every such
    /// comparison a comparison of two binaries.
    bool tcp_nodelay{true};
};

// Server configuration structure
struct cpp_httplib_server_config {
    /// @brief Most connections the server holds open at once, across every
    ///     listener (a "*" bind's 0.0.0.0 and :: share one count;
    ///     Requirement 14.6). 0 is refused by the constructor with
    ///     `std::invalid_argument`.
    ///
    /// cpp-httplib holds one worker thread per connection for its whole
    /// keep-alive life; workers start as connections arrive. Past the limit,
    /// `net_bind::gated_task_queue` refuses the accepted socket and httplib
    /// closes it before reading from it or starting a TLS handshake; the
    /// client sees EOF or a reset. The slot is released when the connection
    /// closes. (.kiro/specs/http-server-request-limits/.)
    std::size_t max_concurrent_connections{100};
    /// Largest request body, in bytes, the server reads (inclusive), via
    /// `set_payload_max_length`. A larger one is answered
    /// `413 Payload Too Large` with a `text/plain` body and never reaches a
    /// handler.
    std::size_t max_request_body_size{10 * 1024 * 1024};  // 10 MB
    /// Most members a batched AppendEntries may carry; a larger batch is
    /// answered `413` before any member is dispatched, and the sender resends
    /// its members one by one (.kiro/specs/multi-raft-message-batching/
    /// Requirement 5.4). Matches `batching_config::_max_messages`' default.
    std::size_t max_append_entries_batch_members{256};
    std::chrono::seconds request_timeout{30};
    bool enable_ssl{false};
    std::string ssl_cert_path{};
    std::string ssl_key_path{};
    std::string ca_cert_path{};
    bool require_client_cert{false};
    std::string cipher_suites{};
    std::string min_tls_version{"TLSv1.2"};
    std::string max_tls_version{"TLSv1.3"};

    /// @brief Disable Nagle's algorithm on the socket.
    ///
    /// **Default `true`, which is a change of behaviour and a deliberate one.**
    /// cpp-httplib's own default (`CPPHTTPLIB_TCP_NODELAY`) is `false`, so a
    /// small write waits for an ACK the peer's delayed-ACK timer will not send
    /// for 40 ms. That is the wrong default for RPC traffic, where every
    /// message is small and every one is on a latency path.
    ///
    /// It is a field rather than an unconditional call so that a row taken
    /// before this existed can be re-taken as it was originally measured.
    /// `.kiro/specs/multi-raft-performance/` compares rows across sessions and
    /// machines; a behaviour change with no way back makes every such
    /// comparison a comparison of two binaries.
    bool tcp_nodelay{true};
};

// HTTP client implementation
//
// `NodeId` names the peers: the URL map's key, the capability cache's key and
// every `send_*` target, and the id type the requests carry. It defaults to
// `std::uint64_t`, so `cpp_httplib_client<Types>` is the numeric client it
// always was; a textual or composite id (.kiro/specs/cloud-composite-node-ids/,
// Requirement 9.2) instantiates it on that type instead. No id travels in a
// URL or a header -- every RPC posts to a fixed path and the ids ride in the
// body -- so a textual id needs no escaping here, and HTTPS still binds each
// connection to the URL's host, not to the peer's id.
template<typename Types, typename NodeId = std::uint64_t>
requires kythira::transport_types<Types>
class cpp_httplib_client {
public:
    // Type aliases for convenience
    using serializer_type = typename Types::serializer_type;
    using serializer_registry_type = typename Types::serializer_registry_type;
    using metrics_type = typename Types::metrics_type;
    using executor_type = typename Types::executor_type;
    template<typename T> using future_template = typename Types::template future_template<T>;
    using node_id_type = NodeId;

    // Constructor
    cpp_httplib_client(std::unordered_map<NodeId, std::string> node_id_to_url_map,
                       cpp_httplib_client_config config, metrics_type metrics);

    // Destructor
    ~cpp_httplib_client();

    // Network client interface
    auto send_request_vote(const NodeId& target,
                           const kythira::request_vote_request<NodeId>& request,
                           std::chrono::milliseconds timeout) ->
        typename Types::template future_template<kythira::request_vote_response<>>;

    auto send_append_entries(const NodeId& target,
                             const kythira::append_entries_request<NodeId>& request,
                             std::chrono::milliseconds timeout) ->
        typename Types::template future_template<kythira::append_entries_response<>>;

    auto send_install_snapshot(const NodeId& target,
                               const kythira::install_snapshot_request<NodeId>& request,
                               std::chrono::milliseconds timeout) ->
        typename Types::template future_template<kythira::install_snapshot_response<>>;

    /// Satisfies `network_client_with_log_fetch`: a peer-to-peer catch-up
    /// fetch, sent to `/v1/raft/fetch_log_entries`.
    auto send_fetch_log_entries(const NodeId& target,
                                const kythira::fetch_log_entries_request<NodeId>& request,
                                std::chrono::milliseconds timeout) ->
        typename Types::template future_template<kythira::fetch_log_entries_response<NodeId>>;
    // Optional extensions (.kiro/specs/http-coap-pre-vote-timeout-now/). A
    // peer on a build without the route answers 404, and one without a
    // registered handler 501; both fail the future with
    // `rpc_not_implemented_exception`, which the core treats as "older peer".
    auto send_request_pre_vote(const NodeId& target,
                               const kythira::request_pre_vote_request<NodeId>& request,
                               std::chrono::milliseconds timeout) ->
        typename Types::template future_template<kythira::request_pre_vote_response<>>;

    auto send_timeout_now(const NodeId& target, const kythira::timeout_now_request<NodeId>& request,
                          std::chrono::milliseconds timeout) ->
        typename Types::template future_template<kythira::timeout_now_response<>>;

    // Batched AppendEntries (.kiro/specs/multi-raft-message-batching/), on
    // `/v1/raft/append_entries_batch`. Offered only when every serializer in
    // the registry can encode a batch (JSON and CBOR can), so a peer can never
    // negotiate a media type the batch has no encoding in. A peer without the
    // route answers 404, one without a handler 501, and both fail the future
    // with `rpc_not_implemented_exception`; a 413 (too many members, or a body
    // above the peer's limit) fails it with `rpc_payload_too_large_exception`.
    using append_entries_batch_request_type =
        kythira::append_entries_batch_request<kythira::append_entries_request<NodeId>>;
    using append_entries_batch_response_type =
        kythira::append_entries_batch_response<kythira::append_entries_response<>>;
    static constexpr bool k_batches_append_entries =
        serializer_registry_type::template handles<append_entries_batch_request_type> &&
        serializer_registry_type::template handles<append_entries_batch_response_type>;

    auto send_append_entries_batch(const NodeId& target,
                                   const append_entries_batch_request_type& request,
                                   std::chrono::milliseconds timeout) ->
        typename Types::template future_template<append_entries_batch_response_type>
    requires k_batches_append_entries
    {
        return send_rpc<append_entries_batch_request_type, append_entries_batch_response_type>(
            target, "/v1/raft/append_entries_batch", request, timeout);
    }

    /// Validates `client_cert_path`/`client_key_path`/`ca_cert_path`, then
    /// closes every idle pooled connection so subsequent RPCs build fresh ones
    /// with the reloaded material. A connection leased by an in-flight RPC
    /// finishes that RPC and is closed when returned rather than pooled again
    /// (Requirement 16.4: established sessions are never forcibly dropped).
    auto reload_tls_material() -> void;

    /// Starts a background thread that polls `client_cert_path`'s stamp
    /// (mtime, inode, size) every `poll_interval` and calls
    /// `reload_tls_material()` when it has changed.
    auto enable_auto_reload(std::chrono::seconds poll_interval) -> void;

    /// Stops the auto-reload background thread cleanly (joined, not detached).
    auto disable_auto_reload() -> void;

private:
    serializer_type _serializer;
    /// Negotiation goes through the registry; `_serializer` is retained because
    /// the surrounding code still names it and, for a single-serializer bundle,
    /// the two encode identically.
    serializer_registry_type _registry;
    /// What each peer last answered in. An optimisation only — every request
    /// still advertises the full `Accept` list, so a stale entry costs a
    /// re-choice, never a failure.
    peer_capability_cache<NodeId> _capability_cache;
    std::unordered_map<NodeId, std::string> _node_id_to_url;
    /// One connection to a peer. An RPC leases it out of its peer's pool and
    /// owns it exclusively until it is returned, so the per-call timeout
    /// setters never race another request on the same client.
    struct pooled_connection {
        std::unique_ptr<httplib::Client> client;
        std::chrono::steady_clock::time_point last_used{};
        /// `_tls_generation` when the connection was built. One from before
        /// a TLS reload is closed when returned rather than pooled again.
        std::uint64_t tls_generation{0};
    };

    /// Every connection to one peer. `open` counts idle and leased ones and is
    /// what `connection_pool_size` bounds.
    struct peer_pool {
        std::vector<pooled_connection> idle;
        std::size_t open{0};
        std::condition_variable returned;
    };

    /// Held by unique_ptr so a waiter's condition variable stays put while
    /// other peers' pools are added.
    std::unordered_map<NodeId, std::unique_ptr<peer_pool>> _pools;
    std::uint64_t _tls_generation{0};
    cpp_httplib_client_config _config;
    metrics_type _metrics;
    mutable std::mutex _mutex;
    std::jthread _auto_reload_thread;
    std::optional<file_stamp> _last_reloaded_cert_stamp;

    // Helper methods
    auto get_base_url(const NodeId& node_id) const -> std::string;
    /// Takes an idle connection to `node_id`, or opens one if the pool has
    /// room, or waits for one to be returned until `deadline`. `nullopt`
    /// means the deadline passed first.
    auto lease_connection(const NodeId& node_id, std::chrono::steady_clock::time_point deadline)
        -> std::optional<pooled_connection>;
    /// Returns a leased connection. One that failed (`reusable` false) or was
    /// built before a TLS reload is closed instead of pooled.
    auto release_connection(const NodeId& node_id, pooled_connection conn, bool reusable) -> void;
    /// Closes idle connections past `keep_alive_timeout` in every pool.
    /// Caller holds `_mutex`.
    auto evict_idle_connections_locked(std::chrono::steady_clock::time_point now) -> void;
    auto make_http_client(const std::string& base_url, const NodeId& node_id)
        -> std::unique_ptr<httplib::Client>;
    auto configure_ssl_client(httplib::Client* client) -> void;
    auto load_client_certificates() -> void;
    auto validate_certificate_files() const -> void;

    /// Runs `send_rpc_now` on a worker of `target`'s send lane and returns
    /// at once, so a caller that sends to several peers in turn (the Raft
    /// leader's tick thread above all) never waits for one peer's round
    /// trip before reaching the next. Future types with no promise to
    /// complete from another thread fall back to `send_rpc_now`.
    template<typename Request, typename Response>
    auto send_rpc(const NodeId& target, const std::string& endpoint, const Request& request,
                  std::chrono::milliseconds timeout) ->
        typename Types::template future_template<Response>;

    /// The blocking RPC: returns a future that is already complete.
    template<typename Request, typename Response>
    auto send_rpc_now(const NodeId& target, const std::string& endpoint, const Request& request,
                      std::chrono::milliseconds timeout) ->
        typename Types::template future_template<Response>;

    /// One job on a send lane. `run(true)` sends; `run(false)` fails the
    /// caller's future because the client is being destroyed first.
    using send_job = std::function<void(bool)>;

    /// The workers that send to one peer. They start on demand, at most
    /// `connection_pool_size` of them (one per connection the pool can
    /// lease), and stay once started. Per peer, so a peer whose requests
    /// stall holds only its own workers and never another peer's sends.
    struct send_lane {
        std::deque<send_job> jobs;
        std::size_t workers{0};
        std::size_t idle{0};
        std::condition_variable work;
    };

    enum class enqueue_result {
        queued,
        stopping,
        full
    };
    /// Queues `job` on `target`'s lane, starting a worker if none is idle
    /// and the lane has room. `full` when the peer already has
    /// `send_lane_queue_factor` times the pool size waiting: a peer that is
    /// down must not grow a backlog of heartbeats without bound.
    auto enqueue_send(const NodeId& target, send_job job) -> enqueue_result;
    static constexpr std::size_t send_lane_queue_factor = 4;
    auto send_lane_worker(send_lane& lane) -> void;
    /// Stops and joins every lane worker. Jobs not yet started are failed.
    auto stop_send_lanes() -> void;

    std::mutex _lanes_mutex;
    /// unique_ptr so a lane's condition variable stays put while others are
    /// added.
    std::unordered_map<NodeId, std::unique_ptr<send_lane>> _lanes;
    std::vector<std::thread> _lane_threads;
    bool _lanes_stopping{false};
};

// HTTP server implementation. `NodeId` is the id type the requests it decodes
// carry, defaulting to `std::uint64_t` as for the client.
template<typename Types, typename NodeId = std::uint64_t>
requires kythira::transport_types<Types>
class cpp_httplib_server {
public:
    // Type aliases for convenience
    using serializer_type = typename Types::serializer_type;
    using serializer_registry_type = typename Types::serializer_registry_type;
    using metrics_type = typename Types::metrics_type;
    using executor_type = typename Types::executor_type;
    template<typename T> using future_template = typename Types::template future_template<T>;
    using node_id_type = NodeId;

    // Constructor
    cpp_httplib_server(std::string bind_address, std::uint16_t bind_port,
                       cpp_httplib_server_config config, metrics_type metrics);

    // Destructor
    ~cpp_httplib_server();

    // Network server interface
    auto register_request_vote_handler(std::function<kythira::request_vote_response<>(
                                           const kythira::request_vote_request<NodeId>&)>
                                           handler) -> void;

    auto register_append_entries_handler(std::function<kythira::append_entries_response<>(
                                             const kythira::append_entries_request<NodeId>&)>
                                             handler) -> void;

    auto register_install_snapshot_handler(std::function<kythira::install_snapshot_response<>(
                                               const kythira::install_snapshot_request<NodeId>&)>
                                               handler) -> void;

    /// Satisfies `network_server_with_log_fetch` (peer-to-peer catch-up).
    auto register_fetch_log_entries_handler(
        std::function<kythira::fetch_log_entries_response<NodeId>(
            const kythira::fetch_log_entries_request<NodeId>&)>
            handler) -> void;
    // Optional extensions. Left unregistered, their routes answer 501 rather
    // than the mandatory RPCs' 500, so a caller can tell "cannot serve this"
    // from "failed while serving it".
    auto register_request_pre_vote_handler(std::function<kythira::request_pre_vote_response<>(
                                               const kythira::request_pre_vote_request<NodeId>&)>
                                               handler) -> void;

    auto register_timeout_now_handler(
        std::function<kythira::timeout_now_response<>(const kythira::timeout_now_request<NodeId>&)>
            handler) -> void;

    // Batched AppendEntries; see the client's note. The route is installed
    // whenever the registry can carry a batch, so an unregistered handler
    // answers 501 like the other extensions.
    using append_entries_batch_request_type =
        kythira::append_entries_batch_request<kythira::append_entries_request<NodeId>>;
    using append_entries_batch_response_type =
        kythira::append_entries_batch_response<kythira::append_entries_response<>>;
    static constexpr bool k_batches_append_entries =
        serializer_registry_type::template handles<append_entries_batch_request_type> &&
        serializer_registry_type::template handles<append_entries_batch_response_type>;

    auto register_append_entries_batch_handler(
        std::function<append_entries_batch_response_type(const append_entries_batch_request_type&)>
            handler) -> void
    requires k_batches_append_entries
    {
        std::lock_guard<std::mutex> lock(_mutex);
        _append_entries_batch_handler = std::move(handler);
    }

    auto start() -> void;
    auto stop() -> void;
    auto is_running() const -> bool;

    /// @brief The port this server is actually listening on, or 0 before the
    /// first successful `start()`.
    ///
    /// Equal to the constructor's `bind_port` whenever that was non-zero. Pass 0
    /// instead to have the kernel allocate a free port, then read it back here
    /// to build the client's URL — the only collision-free way to pick a port,
    /// since any port chosen in advance can be taken before the bind happens.
    /// Mirrors `coap_server::bound_port()` and `grpc_server::bound_port()`.
    auto bound_port() const -> std::uint16_t;

    /// @brief Connections held open right now. For tests and diagnostics.
    [[nodiscard]] auto live_connections() const -> std::size_t { return _gate->live(); }

    /// Re-reads `ssl_cert_path`/`ssl_key_path`/`ca_cert_path` from disk and applies
    /// them to the live SSL context, without closing the listening socket or
    /// dropping any established connection. Validates the new material first
    /// (all-or-nothing): on failure, throws and the server keeps serving its
    /// previous, still-valid material. Requires `enable_ssl` and a running server.
    auto reload_tls_material() -> void;

    /// Starts a background thread that polls `ssl_cert_path`'s stamp
    /// (mtime, inode, size) every `poll_interval` and calls
    /// `reload_tls_material()` when it has changed
    /// since the last successful reload. A failed automatic reload is reported
    /// via `metrics_type` and does not stop the poll loop.
    auto enable_auto_reload(std::chrono::seconds poll_interval) -> void;

    /// Stops the auto-reload background thread cleanly (joined, not detached).
    auto disable_auto_reload() -> void;

private:
    serializer_type _serializer;
    /// Decoding and encoding both go through the registry, so the server can
    /// answer a peer in a format it did not itself pick.
    serializer_registry_type _registry;
    /// One httplib server (plain or SSLServer) per address `_bind_address`
    /// resolves to; see net_bind::httplib_listeners. Built by start().
    std::unique_ptr<kythira::net_bind::httplib_listeners<httplib::Server>> _listeners;
    /// `max_concurrent_connections`, shared by every listener's task queue.
    /// Built by the constructor; a `shared_ptr` because each connection's
    /// slot keeps it alive.
    std::shared_ptr<http_detail::connection_gate> _gate;
    std::function<kythira::request_vote_response<>(const kythira::request_vote_request<NodeId>&)>
        _request_vote_handler;
    std::function<kythira::append_entries_response<>(
        const kythira::append_entries_request<NodeId>&)>
        _append_entries_handler;
    std::function<kythira::install_snapshot_response<>(
        const kythira::install_snapshot_request<NodeId>&)>
        _install_snapshot_handler;
    std::function<kythira::fetch_log_entries_response<NodeId>(
        const kythira::fetch_log_entries_request<NodeId>&)>
        _fetch_log_entries_handler;
    std::function<kythira::request_pre_vote_response<>(
        const kythira::request_pre_vote_request<NodeId>&)>
        _request_pre_vote_handler;
    std::function<kythira::timeout_now_response<>(const kythira::timeout_now_request<NodeId>&)>
        _timeout_now_handler;
    std::function<append_entries_batch_response_type(const append_entries_batch_request_type&)>
        _append_entries_batch_handler;
    std::string _bind_address;
    std::uint16_t _bind_port;
    // Resolved by start(); atomic because bound_port() is callable without the
    // mutex, in the same spirit as _running.
    std::atomic<std::uint16_t> _bound_port{0};
    cpp_httplib_server_config _config;
    metrics_type _metrics;
    std::atomic<bool> _running{false};
    mutable std::mutex _mutex;
    std::jthread _auto_reload_thread;
    std::optional<file_stamp> _last_reloaded_cert_stamp;

    // Helper methods
    auto setup_endpoints(httplib::Server& server) -> void;
    auto make_listener() -> std::unique_ptr<httplib::Server>;
    auto configure_ssl_server() -> std::unique_ptr<httplib::Server>;
    auto load_server_certificates() -> void;
    auto validate_certificate_files() const -> void;

    template<typename Request, typename Response>
    auto handle_rpc_endpoint(const httplib::Request& http_req, httplib::Response& http_resp,
                             std::function<Response(const Request&)> handler) -> void;
};

}  // namespace kythira
