// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <raft/types.hpp>
#include <raft/file_stamp.hpp>
#include <raft/composite_node_id.hpp>
#include <raft/future_default.hpp>
#include <raft/coap_block_option.hpp>
#include <raft/coap_block1_assembly.hpp>
#include <raft/network.hpp>
#include <raft/coap_exceptions.hpp>
#include <raft/coap_security.hpp>
// coap_client_config / coap_server_config / pending_message /
// received_message_info / translate_legacy_fields() live here, deliberately
// free of any libcoap type so the libnyoci backend can share them.
#include <raft/coap_transport_config.hpp>
#include <raft/coap_exchange_table.hpp>
#include <raft/coap_edhoc.hpp>
#include <raft/coap_ace_oauth.hpp>
#include <raft/metrics.hpp>
#include <raft/logger.hpp>
#include <raft/console_logger.hpp>
#include <raft/json_serializer.hpp>
#include <raft/serializer_registry.hpp>
#include <raft/peer_capability_cache.hpp>
#include <raft/memory_pool.hpp>
#include <concepts/future.hpp>
#include <network_simulator/network_simulator.hpp>

#include <string>
#include <string_view>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <queue>
#include <utility>
#include <unordered_map>
#include <unordered_set>
#include <functional>
#include <memory>
#include <mutex>
#include <atomic>
#include <vector>
#include <optional>
#include <filesystem>
#include <thread>
#include <stop_token>
#include <condition_variable>
#include <deque>

#include <unistd.h>

#include <raft/coap_utils.hpp>

// Conditional libcoap includes
#ifdef LIBCOAP_AVAILABLE
#include <coap3/coap.h>
#endif

// Forward declarations for libcoap
struct coap_context_t;
struct coap_session_t;
struct coap_address_t;
struct coap_pdu_t;
struct coap_resource_t;
struct coap_string_t;
struct coap_string_t;
#ifndef LIBCOAP_AVAILABLE
// coap3/coap.h (included above when LIBCOAP_AVAILABLE is defined) already
// declares these, but not as a forward-declarable `struct coap_uri_t`/
// `struct coap_pdu_code_t` tag — coap_uri_t is an anonymous-struct typedef
// and coap_pdu_code_t is an enum typedef, so redeclaring them here would
// conflict rather than merely forward-declare.
struct coap_uri_t;
using coap_pdu_code_t = std::uint8_t;
#endif

namespace kythira {

class oscore_provider;
namespace oscore {
struct group_context_counters;
}

// kythira::coap_max_token_length is defined in coap_utils.hpp, which is
// compiled with and without libcoap. Where libcoap really is present, hold it
// to libcoap's own limit so the two definitions cannot drift apart.
#ifdef LIBCOAP_AVAILABLE
static_assert(coap_max_token_length == COAP_TOKEN_DEFAULT_MAX,
              "kythira::coap_max_token_length must match libcoap's own token limit");
#endif

// pending_message and received_message_info moved to
// raft/coap_transport_config.hpp (included above) alongside
// coap_client_config/coap_server_config, so the libnyoci backend can share
// them — it cannot include this header, because <coap3/coap.h> and
// <libnyoci/libnyoci.h> cannot coexist in one translation unit. See that
// file's header comment for the full reason.

// Block transfer state management
struct block_transfer_state {
    std::string token;
    std::vector<std::byte> complete_payload;
    std::size_t expected_total_size{0};
    std::size_t received_size{0};
    std::uint32_t next_block_num{0};
    std::uint32_t block_size{1024};
    bool is_complete{false};
    std::chrono::steady_clock::time_point last_activity;
    // The session and resource path the initial block was sent on, so
    // handle_response() can resend subsequent Block1 blocks on the same
    // session/resource when the server asks for continuation.
    coap_session_t* session{nullptr};
    std::string resource_path;

    block_transfer_state(std::string tok, std::uint32_t blk_size)
        : token(std::move(tok)),
          block_size(blk_size),
          last_activity(std::chrono::steady_clock::now()) {}
};

// CoAP error information structure for enhanced error handling
struct coap_error_info {
    coap_pdu_code_t code;
    std::string error_class;
    std::string description;
    bool is_retryable{false};
};

// Note: transport_types concept is defined in types.hpp

// CoAP transport types implementation using folly
template<typename RPC_Serializer, typename Metrics, typename Executor> struct coap_transport_types {
#ifdef FOLLY_AVAILABLE
    template<typename T> using future_template = folly::Future<T>;
#else
    template<typename T> using future_template = network_simulator::SimpleFuture<T>;
#endif
    using serializer_type = RPC_Serializer;
    using serializer_registry_type = single_serializer_registry<RPC_Serializer>;
    using metrics_type = Metrics;
    using executor_type = Executor;
    using logger_type = kythira::console_logger;
};

// Alternative implementations for different future types
template<typename RPC_Serializer, typename Metrics, typename Executor>
struct std_coap_transport_types {
    template<typename T> using future_template = std::future<T>;
    using serializer_type = RPC_Serializer;
    using serializer_registry_type = single_serializer_registry<RPC_Serializer>;
    using metrics_type = Metrics;
    using executor_type = Executor;
    using logger_type = kythira::console_logger;
};

// Simple future implementation for when folly is not available
template<typename RPC_Serializer, typename Metrics, typename Executor>
struct simple_coap_transport_types {
    template<typename T> using future_template = network_simulator::SimpleFuture<T>;
    using serializer_type = RPC_Serializer;
    using serializer_registry_type = single_serializer_registry<RPC_Serializer>;
    using metrics_type = Metrics;
    using executor_type = Executor;
    using logger_type = kythira::console_logger;
};

// Default transport types implementation (deprecated - use coap_transport_types instead).
// PromiseTemplate defaults to kythira::promise_default, matching every current caller's
// FutureType (always kythira::future_default<...>) - callers instantiating this with a
// non-kythira FutureType need to pass their own matching promise template explicitly.
template<typename FutureType, typename RPC_Serializer, typename Metrics, typename Logger,
         template<typename> class PromiseTemplate = kythira::promise_default>
struct default_transport_types {
    template<typename T>
    using future_template = FutureType;  // Note: This assumes FutureType is a template-like wrapper
    using future_type = FutureType;
    template<typename T> using promise_template = PromiseTemplate<T>;
    using serializer_type = RPC_Serializer;
    using serializer_registry_type = single_serializer_registry<RPC_Serializer>;
    using metrics_type = Metrics;
    using logger_type = Logger;
    using executor_type = Logger;  // Use logger as executor for backward compatibility
    using address_type = std::string;
    using port_type = std::uint16_t;
};

// coap_client_config and coap_server_config moved to
// raft/coap_transport_config.hpp (included at the top of this file), so the
// libnyoci backend can accept exactly the same configuration objects this one
// does without having to include <coap3/coap.h> transitively — the two C
// libraries' headers cannot share a translation unit. Every existing use of
// kythira::coap_client_config / kythira::coap_server_config keeps working
// unchanged.

// Memory pool for optimization - see memory_pool.hpp for implementation

// Serialization cache entry
struct cache_entry {
    std::vector<std::byte> serialized_data;
    std::chrono::steady_clock::time_point created;
    std::size_t access_count{1};
    std::chrono::steady_clock::time_point last_accessed;
    std::size_t hash_value{0};

    cache_entry(std::vector<std::byte> data, std::size_t hash)
        : serialized_data(std::move(data)),
          created(std::chrono::steady_clock::now()),
          last_accessed(created),
          hash_value(hash) {}

    auto touch() -> void {
        last_accessed = std::chrono::steady_clock::now();
        access_count++;
    }

    [[nodiscard]] auto age() const -> std::chrono::milliseconds {
        return std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - created);
    }

    [[nodiscard]] auto time_since_last_access() const -> std::chrono::milliseconds {
        return std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - last_accessed);
    }
};

// Multicast response structure
struct multicast_response {
    std::string sender_address;
    std::vector<std::byte> response_data;
    std::chrono::steady_clock::time_point received_time;
};

// Multicast response collector
namespace detail {
// The PEM text of a transport's own certificate, private key and (optional)
// CA bundle, as handed to libcoap. See set_coap_pki_key() in
// coap_transport_impl.hpp for why the transports hand libcoap bytes rather
// than file paths.
struct coap_pki_pem {
    std::string certificate;
    std::string private_key;
    std::string ca;  // empty when no ca_file is configured
};
}  // namespace detail

struct multicast_response_collector {
    std::string token;
    std::vector<multicast_response> responses;
    std::chrono::steady_clock::time_point start_time;
    std::chrono::milliseconds timeout;
    std::function<void(std::vector<std::vector<std::byte>>)> resolve_callback;
    std::function<void(std::exception_ptr)> reject_callback;
    // The UDP session the request went out on. Responses arrive on it, so it
    // has to outlive the collection window; released when the window closes.
    coap_session_t* session{nullptr};

    multicast_response_collector(
        std::string tok, std::chrono::milliseconds to,
        std::function<void(std::vector<std::vector<std::byte>>)> resolve_cb,
        std::function<void(std::exception_ptr)> reject_cb)
        : token(std::move(tok)),
          start_time(std::chrono::steady_clock::now()),
          timeout(to),
          resolve_callback(std::move(resolve_cb)),
          reject_callback(std::move(reject_cb)) {}
};

// What the libcoap client's I/O thread has done since construction
// (coap-client-event-driven-io spec). Counters only ever grow; tests read
// them to check that a burst drains in few passes and that an idle client
// does not spin.
struct coap_io_loop_stats {
    // The mode actually running: readiness or paced, never automatic.
    coap_io_wait_mode mode{coap_io_wait_mode::paced};
    // Outer-loop iterations: drain, housekeeping, wait.
    std::uint64_t passes{0};
    // coap_io_process(NO_WAIT) calls made by the I/O thread.
    std::uint64_t drain_steps{0};
    // Passes that stopped at io_drain_budget with work still ready.
    std::uint64_t budget_exhausted{0};
    // Response and NACK handler invocations.
    std::uint64_t dispatches{0};
};

// Owns one file descriptor and closes it on destruction. Used for the I/O
// thread's wake eventfd so that it is closed only after _io_thread, which
// is declared after it, has been joined -- including when a constructor
// throws after the thread started (Requirement 5.3).
class coap_owned_fd {
public:
    coap_owned_fd() = default;
    coap_owned_fd(const coap_owned_fd&) = delete;
    auto operator=(const coap_owned_fd&) -> coap_owned_fd& = delete;
    ~coap_owned_fd() { reset(); }

    [[nodiscard]] auto get() const noexcept -> int { return _fd; }
    auto reset(int fd = -1) noexcept -> void {
        if (_fd >= 0) {
            ::close(_fd);
        }
        _fd = fd;
    }

private:
    int _fd{-1};
};

// CoAP client class declaration
//
// `NodeId` is the type peers are named by and the requests carry
// (.kiro/specs/cloud-composite-node-ids/, Requirement 9.2): the endpoint map,
// the peer capability cache and every `send_*` target use it. It defaults to
// `std::uint64_t`, so `coap_client<Types>` is the numeric client every
// existing caller uses. Node ids never travel in a Uri-Path or Uri-Query:
// the resource is fixed per RPC ("/raft/request_vote", ...) and the ids ride
// in the serialized body, which `Types::serializer_type` already encodes for
// any id type. Peer authentication is not keyed by node id either; see
// raft/coap_peer_identity.hpp for binding DTLS certificates to node ids,
// and for why PSK identities and OSCORE ids stay operator-provisioned.
template<typename Types, typename NodeId = std::uint64_t>
requires kythira::transport_types<Types>
class coap_client {
public:
    using node_id_type = NodeId;
    template<typename T> using future_template = typename Types::template future_template<T>;
    // Not required by kythira::transport_types (avoids a breaking change for
    // existing Types implementations that don't need it) - only needed by
    // coap_transport_impl.hpp's send_rpc() to construct a promise/future pair
    // matching future_template<T>'s actual backend, instead of the
    // hardcoded-Folly kythira::FutureFactory it used to fall back to.
    template<typename T> using promise_template = typename Types::template promise_template<T>;
    using serializer_type = typename Types::serializer_type;
    using serializer_registry_type = typename Types::serializer_registry_type;
    using metrics_type = typename Types::metrics_type;
    using executor_type = typename Types::executor_type;
    using logger_type = typename Types::logger_type;

    // Constructor and destructor
    coap_client(std::unordered_map<NodeId, std::string> node_id_to_endpoint_map,
                kythira::coap_client_config config, metrics_type metrics);

    ~coap_client();

    // RPC methods
    auto send_request_vote(const NodeId& target,
                           const kythira::request_vote_request<NodeId>& request,
                           std::chrono::milliseconds timeout = std::chrono::milliseconds{5000})
        -> future_template<kythira::request_vote_response<>>;

    auto send_append_entries(const NodeId& target,
                             const kythira::append_entries_request<NodeId>& request,
                             std::chrono::milliseconds timeout = std::chrono::milliseconds{5000})
        -> future_template<kythira::append_entries_response<>>;

    auto send_install_snapshot(const NodeId& target,
                               const kythira::install_snapshot_request<NodeId>& request,
                               std::chrono::milliseconds timeout = std::chrono::milliseconds{30000})
        -> future_template<kythira::install_snapshot_response<>>;

    /// Leadership transfer (Ongaro's dissertation §3.10): POST
    /// /raft/timeout_now, satisfying network_client_with_timeout_now. Always
    /// confirmable, whatever use_confirmable_messages says: one rare message
    /// whose loss costs a whole election timeout is the case CoAP's own
    /// retransmission is worth paying for.
    auto send_timeout_now(const NodeId& target, const kythira::timeout_now_request<NodeId>& request,
                          std::chrono::milliseconds timeout = std::chrono::milliseconds{5000})
        -> future_template<kythira::timeout_now_response<>>;

    /// Peer-to-peer catch-up: POST /raft/fetch_log_entries, satisfying
    /// network_client_with_log_fetch. A follower asks a peer for a range of
    /// committed entries; the response can be large, so it travels
    /// block-wise when enable_block_transfer is set.
    auto send_fetch_log_entries(const NodeId& target,
                                const kythira::fetch_log_entries_request<NodeId>& request,
                                std::chrono::milliseconds timeout = std::chrono::milliseconds{5000})
        -> future_template<kythira::fetch_log_entries_response<NodeId>>;
    /// PreVote (dissertation §9.6): POST /raft/request_pre_vote, satisfying
    /// network_client_with_pre_vote. Sent with RequestVote's reliability, not
    /// TimeoutNow's forced CON: start_pre_vote() retries a lost one, and it
    /// goes out as often as RequestVote does. A peer without the resource
    /// (4.04) or without a handler (5.01) fails the future with
    /// rpc_not_implemented_exception.
    auto send_request_pre_vote(const NodeId& target,
                               const kythira::request_pre_vote_request<NodeId>& request,
                               std::chrono::milliseconds timeout = std::chrono::milliseconds{5000})
        -> future_template<kythira::request_pre_vote_response<>>;

    /// Batched AppendEntries (.kiro/specs/multi-raft-message-batching/): POST
    /// /raft/append_entries_batch, satisfying
    /// network_client_with_append_entries_batch. Offered only when every
    /// serializer in the registry can encode a batch (JSON and CBOR can), so a
    /// peer can never negotiate a media type the batch has no encoding in. A
    /// peer without the resource (4.04) or without a handler (5.01) fails the
    /// future with rpc_not_implemented_exception; a 4.13 (too many members, or
    /// a body above the peer's `max_request_size`) fails it with
    /// rpc_payload_too_large_exception. Under OSCORE the future fails with
    /// rpc_not_implemented_exception without sending: an OSCORE context
    /// vouches for one group's traffic, and a batch spans groups.
    using append_entries_batch_request_type =
        kythira::append_entries_batch_request<kythira::append_entries_request<NodeId>>;
    using append_entries_batch_response_type =
        kythira::append_entries_batch_response<kythira::append_entries_response<>>;
    static constexpr bool k_batches_append_entries =
        serializer_registry_type::template handles<append_entries_batch_request_type> &&
        serializer_registry_type::template handles<append_entries_batch_response_type>;

    auto send_append_entries_batch(
        const NodeId& target, const append_entries_batch_request_type& request,
        std::chrono::milliseconds timeout = std::chrono::milliseconds{5000})
        -> future_template<append_entries_batch_response_type>
    requires k_batches_append_entries
    {
        if (_oscore != nullptr) {
            promise_template<append_entries_batch_response_type> promise;
            auto future = promise.getFuture();
            promise.setException(std::make_exception_ptr(
                kythira::rpc_not_implemented_for(std::string{"append_entries_batch"}, target)));
            return future;
        }
        return send_rpc<append_entries_batch_request_type, append_entries_batch_response_type>(
            target, "/raft/append_entries_batch", request, timeout);
    }

    // Multicast support. Resolves once `timeout` has elapsed with every
    // successful response that arrived in that window, one entry per
    // responding group member -- possibly none.
    auto send_multicast_message(const std::string& multicast_address, std::uint16_t multicast_port,
                                const std::string& resource_path,
                                const std::vector<std::byte>& payload,
                                std::chrono::milliseconds timeout = std::chrono::milliseconds{5000})
        -> future_template<std::vector<std::vector<std::byte>>>;

    // Enhanced multicast discovery operations
    auto discover_raft_nodes(const std::string& multicast_address = "224.0.1.187",
                             std::uint16_t multicast_port = 5683,
                             std::chrono::milliseconds timeout = std::chrono::milliseconds{3000})
        -> future_template<std::vector<std::string>>;

    auto send_multicast_heartbeat(const std::string& multicast_address = "224.0.1.187",
                                  std::uint16_t multicast_port = 5683,
                                  const std::string& node_id = "",
                                  std::chrono::milliseconds timeout = std::chrono::milliseconds{
                                      2000}) -> future_template<std::vector<std::string>>;

    // Multicast group management
    auto join_multicast_group(const std::string& multicast_address) -> bool;
    auto leave_multicast_group(const std::string& multicast_address) -> bool;
    auto get_joined_multicast_groups() const -> std::vector<std::string>;

    // DTLS support
    auto is_dtls_enabled() const -> bool;
    auto establish_dtls_connection(const std::string& endpoint) -> bool;
    auto initiate_dtls_handshake(const std::string& endpoint) -> bool;
    auto complete_dtls_handshake(const std::string& endpoint) -> bool;

    // Certificate validation (exposed for testing)
    auto validate_peer_certificate(const std::string& peer_cert_data) -> bool;

    // Multicast helper methods (exposed for testing)
    auto is_valid_multicast_address(const std::string& address) -> bool;
    auto create_discovery_message(const std::string& node_id = "") -> std::vector<std::byte>;
    auto parse_discovery_response(const std::vector<std::byte>& response_data)
        -> std::optional<std::string>;

    // Concurrent processing control (exposed for testing)
    auto acquire_concurrent_slot() -> bool;
    auto release_concurrent_slot() -> void;

    /// Re-invokes coap_context_set_pki() on the existing, live _coap_context
    /// with refreshed cert_file/key_file/ca_file paths, without tearing down
    /// the context or any existing DTLS association. Validates the new
    /// material via build_pki_config()'s own file-readability/parseability
    /// checks first; on failure, throws and the previous material keeps
    /// serving (all-or-nothing).
    auto reload_tls_material() -> void;

    /// Starts a background thread that polls cert_file's stamp (mtime,
    /// inode, size) every poll_interval and calls reload_tls_material() when
    /// it has changed.
    auto enable_auto_reload(std::chrono::seconds poll_interval) -> void;

    /// Stops the auto-reload background thread cleanly (joined, not detached).
    auto disable_auto_reload() -> void;

    /// The coap_security_provider selected for this client's
    /// coap_client_config::security (post translate_legacy_fields()),
    /// exposed for testing (Requirement 9.1).
    [[nodiscard]] auto security_provider() const -> const coap_security_provider*;

    /// Counters for the I/O thread's passes and drain steps
    /// (coap-client-event-driven-io spec), exposed for tests and probes.
    [[nodiscard]] auto io_loop_stats() const -> coap_io_loop_stats;

    /// Wipes every OSCORE context this endpoint holds for `group_id`, zeroing
    /// the key material (.kiro/specs/coap-transport-multi-raft/ Requirement
    /// 4.9). Call when the group's local replica is destroyed: merged away,
    /// tombstoned or shut down. A no-op unless per-group contexts are on.
    auto forget_oscore_group(std::uint64_t group_id) -> void;

    /// Derivation and rejection counts of the per-group OSCORE contexts, or
    /// nullopt when they are off (Requirement 4.8).
    [[nodiscard]] auto oscore_group_counters() const
        -> std::optional<oscore::group_context_counters>;

private:
    /// Retained alongside `_registry` because the multicast and
    /// serialization-cache paths still encode with a fixed serializer;
    /// negotiation covers unicast RPC only, which is what Requirement 6
    /// scopes. Every negotiated path goes through `_registry`.
    serializer_type _serializer;
    /// The negotiation surface: what this client can encode and decode, in
    /// preference order. `single_serializer_registry<RPC_Serializer>` by
    /// default, so a client built the old way behaves exactly as before.
    serializer_registry_type _registry;
    /// Last media type each peer answered in, so repeat calls converge on a
    /// format that worked instead of renegotiating from the default every
    /// time (Requirement 6.3).
    peer_capability_cache<NodeId> _capability_cache;
    std::unordered_map<NodeId, std::string> _node_id_to_endpoint;
    coap_context_t* _coap_context;
    std::unique_ptr<coap_security_provider> _security_provider;
    // OpenSSL cipher list built from pki_credentials::cipher_suites; empty
    // means libcoap's defaults. The libcoap context's app data points here,
    // which is how detail::libcoap_cipher_list_hook finds it mid-handshake.
    std::string _dtls_cipher_list;
    /// _security_provider when it is the OSCORE one, else null: the send and
    /// receive paths protect and verify each message through it.
    oscore_provider* _oscore{nullptr};
    kythira::coap_client_config _config;
    metrics_type _metrics;
    mutable logger_type _logger;
    std::jthread _auto_reload_thread;
    std::optional<file_stamp> _last_reloaded_cert_stamp;
    // The PEM bytes libcoap's PKI setup currently points into. libcoap reads
    // them on each new DTLS handshake, so a reload installs a fresh set and
    // retires (never frees) the old one: a handshake racing the reload may
    // still be reading it. Rotations are rare and the material is a few KB.
    std::shared_ptr<const detail::coap_pki_pem> _pki_pem;
    std::vector<std::shared_ptr<const detail::coap_pki_pem>> _retired_pki_pem;
    // Serializes reload_tls_material() between a caller and the auto-reload
    // poller, which would otherwise race on _pki_pem.
    std::mutex _pki_reload_mutex;
    // I/O thread wait state (coap-client-event-driven-io spec). All fixed in
    // the constructor before _io_thread starts, and declared before it so
    // that they outlive it. _io_coap_fd is libcoap's epoll descriptor, owned
    // by the context (never closed here), or -1 in paced mode; _io_wake_fd
    // is created in readiness mode only.
    coap_io_wait_mode _io_mode{coap_io_wait_mode::paced};
    int _io_coap_fd{-1};
    coap_owned_fd _io_wake_fd;
    // Set by signal_io_wake() before it writes the eventfd and cleared by the
    // I/O thread after it drains it, so a burst of sends costs one write.
    std::atomic<bool> _io_wake_pending{false};
    std::atomic<std::uint64_t> _io_passes{0};
    std::atomic<std::uint64_t> _io_drain_steps{0};
    std::atomic<std::uint64_t> _io_budget_exhausted{0};
    // Incremented by the response and NACK handlers, which run on the I/O
    // thread inside coap_io_process(); paced mode's "did that step find
    // work?" test.
    std::atomic<std::uint64_t> _io_dispatches{0};
    // Completions handed over by run_deferred_completions(), and the thread
    // that runs them. Their own lock, not _mutex: the point is that this
    // work never holds the lock send_rpc() and the I/O thread need. Declared
    // before _io_thread, which feeds the queue; the destructor joins both.
    std::mutex _completion_mutex;
    std::condition_variable_any _completion_cv;
    std::deque<std::function<void()>> _completion_queue;
    std::jthread _completion_thread;
    // Pumps coap_io_process() on _coap_context for the lifetime of this
    // client -- without this, coap_register_response_handler()'s callback
    // (set up in the constructor) is never invoked by libcoap, and every
    // future returned by send_rpc() hangs forever regardless of whether the
    // peer actually responds. Started in the constructor, stopped in the
    // destructor before coap_free_context() runs.
    std::jthread _io_thread;

    // Message tracking
    std::unordered_map<std::string, std::unique_ptr<pending_message>> _pending_requests;
    // Each pending request's deadline and token, earliest first, so the I/O
    // thread finds the next one to expire without walking every request.
    // Entries are not removed when a request completes some other way; a
    // popped entry whose token is gone, or now names a request with a
    // different deadline, is just dropped. Guarded by _mutex.
    std::priority_queue<std::pair<std::chrono::steady_clock::time_point, std::string>,
                        std::vector<std::pair<std::chrono::steady_clock::time_point, std::string>>,
                        std::greater<>>
        _request_deadlines;
    // Completions handle_response()/handle_nack() queued during the current
    // drain step; see defer_resolve(). Guarded by _mutex.
    std::vector<std::function<void()>> _deferred_completions;
    // Keyed on (peer endpoint, Message ID, token), not the Message ID alone:
    // see coap_exchange_table.hpp for why the bare Message ID conflated peers.
    coap_exchange_table _received_messages;
    std::unordered_map<std::string, std::unique_ptr<block_transfer_state>> _active_block_transfers;
    std::unordered_map<std::string, std::shared_ptr<multicast_response_collector>>
        _multicast_requests;

    // Multicast group management
    std::unordered_set<std::string> _joined_multicast_groups;
    std::unordered_map<std::string, int> _multicast_sockets;

    // Session management
    std::unordered_map<std::string, std::vector<coap_session_t*>> _session_pools;

    // Sessions started by initiate_dtls_handshake(), keyed by endpoint URI,
    // held until complete_dtls_handshake() sees them fail or the client is
    // destroyed.
    std::unordered_map<std::string, coap_session_t*> _dtls_handshake_sessions;
    // How long complete_dtls_handshake() waits, matching
    // establish_dtls_connection()'s own handshake budget.
    static constexpr std::chrono::seconds dtls_handshake_timeout{10};

    // Performance optimization
    std::unique_ptr<memory_pool> _memory_pool;
    std::unordered_map<std::size_t, cache_entry> _serialization_cache;
    std::atomic<std::size_t> _concurrent_requests{0};

    // Network partition detection
    std::unordered_map<std::string, std::chrono::steady_clock::time_point>
        _network_partition_detection;

    // Synchronization. Recursive: send_rpc()'s outer lock (added alongside
    // _io_thread above, to serialize libcoap calls against the io-pump
    // thread's own coap_io_process() calls on the same _coap_context) must
    // nest safely with handle_response()'s own inner lock, since libcoap
    // invokes the response callback synchronously from inside
    // coap_io_process() -- on the io_thread, which already holds this mutex
    // for that call.
    mutable std::recursive_mutex _mutex;
    std::atomic<std::uint64_t> _token_counter{1};
    const coap_utils::token_scrambler _token_scrambler;
    std::atomic<std::uint16_t> _next_message_id{1};

    // Helper methods
    /// @param attempted Media types this peer has already refused with 4.15 for
    ///        this call. Empty on first entry; the retry path re-enters with it
    ///        extended (Requirement 7.3). CoAP needs this for the same reason
    ///        HTTP does — the request `Content-Format` is chosen before the peer
    ///        has said anything, so a wrong first guess has to be recoverable.
    /// @param reliability Whether this request must travel as CON even when
    ///        the configuration says NON (see coap_message_reliability).
    template<typename Request, typename Response>
    auto send_rpc(const NodeId& target, const std::string& resource_path, const Request& request,
                  std::chrono::milliseconds timeout,
                  coap_message_reliability reliability = coap_message_reliability::per_config,
                  std::vector<std::string> attempted = {}) -> future_template<Response>;

    auto get_endpoint_uri(const NodeId& node_id) const -> std::string;
    auto generate_message_token() -> std::string;
    auto generate_message_id() -> std::uint16_t;
    auto setup_dtls_context() -> void;
    auto handle_response(coap_pdu_t* response, const std::string& token) -> void;
    // Rejects the pending request matching token when libcoap gives up on
    // delivering it (all retries exhausted, RST received, ICMP unreachable,
    // etc.) -- see the constructor's coap_register_nack_handler() call for
    // why this must exist: without it, a request that never gets any
    // response leaves its future unresolved forever, even after libcoap
    // itself has internally given up.
    auto handle_nack(const std::string& token, const std::string& reason_description) -> void;
    auto handle_acknowledgment(std::uint16_t message_id) -> void;
    auto is_duplicate_message(const std::string& peer, std::uint16_t message_id,
                              std::string_view token) -> bool;
    auto record_received_message(const std::string& peer, std::uint16_t message_id,
                                 std::string_view token) -> void;
    auto retransmit_message(const std::string& token) -> void;
    auto cleanup_expired_messages() -> void;
    auto calculate_retransmission_timeout(std::size_t attempt) const -> std::chrono::milliseconds;

    // Block transfer methods
    auto should_use_block_transfer(const std::vector<std::byte>& payload) const -> bool;
    auto split_payload_into_blocks(const std::vector<std::byte>& payload) const
        -> std::vector<std::vector<std::byte>>;
    auto reassemble_blocks(const std::string& token, const std::vector<std::byte>& block_data,
                           const block_option& block_opt) -> std::optional<std::vector<std::byte>>;
    auto cleanup_expired_block_transfers() -> void;

    // Session management methods
    auto get_or_create_session(const std::string& endpoint) -> coap_session_t*;
    auto get_or_create_session(const NodeId& target, coap_address_t* dst_addr, coap_uri_t* uri)
        -> coap_session_t*;
    auto create_new_session(coap_address_t* dst_addr, coap_uri_t* uri) -> coap_session_t*;
    // A DTLS client session carrying this client's credentials. Caller holds
    // _mutex.
    auto new_dtls_client_session(const coap_address_t* dst_addr) -> coap_session_t*;
    auto return_session_to_pool(const std::string& endpoint, coap_session_t* session) -> void;
    auto cleanup_expired_sessions() -> void;

    // Error handling methods
    auto handle_resource_exhaustion() -> void;
    auto enforce_connection_limits() -> void;
    auto detect_malformed_message(const std::vector<std::byte>& data) -> bool;
    auto detect_network_partition(const std::string& endpoint) -> bool;
    auto attempt_network_recovery(const std::string& endpoint) -> bool;

    // Performance optimization methods
    auto allocate_from_pool(std::size_t size) -> std::byte*;
    auto deallocate_to_pool(void* ptr) -> void;
    auto reset_memory_pool() -> void;
    auto get_pool_metrics() const -> memory_pool_metrics;
    auto detect_memory_leaks() -> std::vector<memory_leak_info>;
    auto get_cached_serialization(std::size_t hash) -> std::optional<std::vector<std::byte>>;
    auto cache_serialization(std::size_t hash, const std::vector<std::byte>& data) -> void;
    auto cleanup_serialization_cache() -> void;

    // Enhanced serialization caching methods
    template<typename Request>
    auto get_cached_or_serialize(const Request& request) -> std::vector<std::byte>;
    auto cache_serialization_result(std::size_t hash, const std::vector<std::byte>& data) -> void;

    // Adds one Uri-Path option per '/'-delimited segment of resource_path
    // (e.g. "/raft/request_vote" -> "raft", "request_vote"). A single option
    // holding the whole path would have its embedded '/' percent-escaped by
    // the server's coap_get_uri_path() (RFC 7252 Uri-Path option values may
    // not contain '/'), producing "raft%2Frequest_vote" -- which never
    // matches any resource registered via coap_resource_init("raft/...").
    auto add_uri_path_options(coap_pdu_t* pdu, const std::string& resource_path) -> bool;

    // Enhanced response handling methods
    auto validate_response_pdu(coap_pdu_t* response) -> bool;
    auto map_coap_error_code(coap_pdu_code_t code) -> coap_error_info;
    auto should_retry_on_error(const coap_error_info& error_info, std::size_t attempt_count)
        -> bool;
    auto handle_response_timeout(const std::string& token) -> void;
    auto correlate_response_with_request(const std::string& token, coap_pdu_t* response) -> bool;

    // Enhanced multicast methods
    auto handle_multicast_response(const std::string& token,
                                   const std::vector<std::byte>& response_data,
                                   const std::string& sender_address) -> void;
    auto finalize_multicast_response_collection(const std::string& token) -> void;
    auto cleanup_expired_multicast_requests() -> void;
    // Earliest close of an open multicast collection window, as a wait
    // timeout from now (rounded up, so the window has closed when it
    // expires); nullopt when none is open. Caller holds _mutex.
    auto next_multicast_deadline_locked() const -> std::optional<std::chrono::milliseconds>;
    // Fails every unicast request whose per-RPC timeout has run out with a
    // coap_timeout_error. libcoap only gives up on an exchange after its own
    // retransmissions (over a minute at the defaults), or on a NACK, so without
    // this the timeout send_rpc() was given bounded nothing. Takes _mutex
    // itself and runs the completions outside it.
    auto expire_overdue_requests() -> void;
    // Time until the earliest pending request's deadline, rounded up;
    // nullopt when none has one. Caller holds _mutex.
    auto next_request_deadline_locked() const -> std::optional<std::chrono::milliseconds>;

    // I/O thread (coap-client-event-driven-io spec, design §2, §3, §6).
    // Wakes the I/O thread out of its readiness wait. Safe from any thread,
    // with or without _mutex; a no-op in paced mode.
    auto signal_io_wake() noexcept -> void;
    auto run_io_loop(const std::stop_token& stop_token) -> void;
    // One coap_io_process(NO_WAIT) under _mutex, then the completions it
    // queued, outside it.
    auto io_drain_step() -> void;
    // handle_response() and handle_nack() run inside coap_io_process(),
    // under _mutex. They queue the pending request's callback instead of
    // calling it: the callback decodes the response and fulfils the
    // promise, and the promise's continuations run inline -- the Raft
    // node's handling of the reply, and whatever it sends next. Run there,
    // that work held _mutex against every send_rpc() caller and kept the
    // I/O thread from draining. Caller holds _mutex.
    auto defer_resolve(pending_message& message, std::vector<std::byte> data,
                       const std::string& media_type) -> void;
    auto defer_reject(pending_message& message, std::exception_ptr error) -> void;
    // Hands the queued completions to _completion_thread, in order. Called
    // on the I/O thread after each drain step and after the timer pass, and
    // once more by the destructor after the context is freed.
    auto run_deferred_completions() -> void;
    // _completion_thread's body: runs handed-over completions in order until
    // stopped, then runs whatever is still queued and returns.
    auto run_completion_loop(const std::stop_token& stop_token) -> void;
    // Counts a finished pass; budget_hit when it stopped with work ready.
    auto record_io_pass(bool budget_hit) -> void;
    auto handle_multicast_error(const std::string& token, const std::exception_ptr& error) -> void;
    // Records `response` if `token` belongs to an open multicast request.
    // Returns false when it does not, so the caller treats it as unicast.
    auto collect_multicast_response(coap_session_t* session, const coap_pdu_t* response,
                                    const std::string& token) -> bool;

    // Cipher suite configuration methods
    auto validate_cipher_suites(const std::vector<std::string>& cipher_suites) -> void;
    auto select_cipher_suites() -> std::vector<std::string>;
    auto get_supported_cipher_suites() const -> std::vector<std::string>;
};

// CoAP server class declaration
//
// `NodeId` is the type the requests' node ids are decoded into
// (.kiro/specs/cloud-composite-node-ids/, Requirement 9.2); it defaults to
// `std::uint64_t`, so `coap_server<Types>` is the numeric server.
template<typename Types, typename NodeId = std::uint64_t>
requires kythira::transport_types<Types>
class coap_server {
public:
    using node_id_type = NodeId;
    template<typename T> using future_template = typename Types::template future_template<T>;
    // Not required by kythira::transport_types (avoids a breaking change for
    // existing Types implementations that don't need it) - only needed by
    // coap_transport_impl.hpp's send_rpc() to construct a promise/future pair
    // matching future_template<T>'s actual backend, instead of the
    // hardcoded-Folly kythira::FutureFactory it used to fall back to.
    template<typename T> using promise_template = typename Types::template promise_template<T>;
    using serializer_type = typename Types::serializer_type;
    using serializer_registry_type = typename Types::serializer_registry_type;
    using metrics_type = typename Types::metrics_type;
    using executor_type = typename Types::executor_type;
    using logger_type = typename Types::logger_type;
    using address_type = std::string;
    using port_type = std::uint16_t;

    // Constructor and destructor
    coap_server(std::string bind_address, std::uint16_t bind_port,
                kythira::coap_server_config config, metrics_type metrics);

    ~coap_server();

    // Handler registration
    auto register_request_vote_handler(std::function<kythira::request_vote_response<>(
                                           const kythira::request_vote_request<NodeId>&)>
                                           handler) -> void;

    auto register_append_entries_handler(std::function<kythira::append_entries_response<>(
                                             const kythira::append_entries_request<NodeId>&)>
                                             handler) -> void;

    auto register_install_snapshot_handler(std::function<kythira::install_snapshot_response<>(
                                               const kythira::install_snapshot_request<NodeId>&)>
                                               handler) -> void;

    /// Serves POST /raft/timeout_now, satisfying
    /// network_server_with_timeout_now.
    auto register_timeout_now_handler(
        std::function<kythira::timeout_now_response<>(const kythira::timeout_now_request<NodeId>&)>
            handler) -> void;

    /// Serves POST /raft/fetch_log_entries, satisfying
    /// network_server_with_log_fetch.
    auto register_fetch_log_entries_handler(
        std::function<kythira::fetch_log_entries_response<NodeId>(
            const kythira::fetch_log_entries_request<NodeId>&)>
            handler) -> void;
    /// Serves POST /raft/request_pre_vote, satisfying
    /// network_server_with_pre_vote. Until one is registered the resource
    /// answers 5.01 Not Implemented.
    auto register_request_pre_vote_handler(std::function<kythira::request_pre_vote_response<>(
                                               const kythira::request_pre_vote_request<NodeId>&)>
                                               handler) -> void;

    /// Serves POST /raft/append_entries_batch whenever the registry can carry
    /// a batch, so an unregistered handler answers 5.01 like the other
    /// extensions; see the client's note. Not served under OSCORE (4.04 from
    /// the protected dispatch), where the sender does not offer batches.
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
        std::lock_guard lock(_mutex);
        if (!handler) {
            throw coap_transport_error("AppendEntries batch handler cannot be null");
        }
        _append_entries_batch_handler = std::move(handler);
    }

    // Server lifecycle
    auto start() -> void;
    auto stop() -> void;
    auto is_running() const -> bool;

    /// The UDP port actually bound by start(). Differs from the port
    /// passed to the constructor when that was 0 (ephemeral -- let the OS
    /// assign any free port, so multiple coap_server instances never need
    /// to share one hardcoded port). Valid only after start() returns;
    /// before that, returns the constructor's requested port unchanged.
    auto bound_port() const -> port_type;

    // DTLS support
    auto is_dtls_enabled() const -> bool;
    auto initiate_dtls_handshake(coap_session_t* session) -> bool;
    auto complete_dtls_handshake(coap_session_t* session) -> bool;

    // Certificate validation (exposed for testing)
    auto validate_client_certificate(const std::string& client_cert_data) -> bool;

    // Multicast helper methods (exposed for testing)
    auto is_valid_multicast_address(const std::string& address) -> bool;

    // Concurrent processing control (exposed for testing)
    auto acquire_concurrent_slot() -> bool;
    auto release_concurrent_slot() -> void;

    /// Re-invokes coap_context_set_pki() on the existing, live _coap_context
    /// with refreshed cert_file/key_file/ca_file paths, without tearing down
    /// the context or any existing DTLS association (Requirement 16.2).
    auto reload_tls_material() -> void;

    /// Starts a background thread that polls cert_file's stamp (mtime,
    /// inode, size) every poll_interval and calls reload_tls_material() when
    /// it has changed.
    auto enable_auto_reload(std::chrono::seconds poll_interval) -> void;

    /// Stops the auto-reload background thread cleanly (joined, not detached).
    auto disable_auto_reload() -> void;

    /// The coap_security_provider selected for this server's
    /// coap_server_config::security (post translate_legacy_fields()),
    /// exposed for testing (Requirement 9.1).
    [[nodiscard]] auto security_provider() const -> const coap_security_provider*;

    /// Wipes every OSCORE context this endpoint holds for `group_id`, zeroing
    /// the key material (.kiro/specs/coap-transport-multi-raft/ Requirement
    /// 4.9). Call when the group's local replica is destroyed: merged away,
    /// tombstoned or shut down. A no-op unless per-group contexts are on.
    auto forget_oscore_group(std::uint64_t group_id) -> void;

    /// Derivation and rejection counts of the per-group OSCORE contexts, or
    /// nullopt when they are off (Requirement 4.8).
    [[nodiscard]] auto oscore_group_counters() const
        -> std::optional<oscore::group_context_counters>;

private:
    /// See the client's own note: retained for the paths negotiation does not
    /// cover. Every negotiated request/response goes through `_registry`.
    serializer_type _serializer;
    /// What this server can decode requests in and encode responses in.
    /// `single_serializer_registry<RPC_Serializer>` by default, so a server
    /// built the old way behaves exactly as before.
    serializer_registry_type _registry;
    coap_context_t* _coap_context;
    std::unique_ptr<coap_security_provider> _security_provider;
    // OpenSSL cipher list built from pki_credentials::cipher_suites; empty
    // means libcoap's defaults. The libcoap context's app data points here,
    // which is how detail::libcoap_cipher_list_hook finds it mid-handshake.
    std::string _dtls_cipher_list;
    /// _security_provider when it is the OSCORE one, else null: the send and
    /// receive paths protect and verify each message through it.
    oscore_provider* _oscore{nullptr};
    // Inner (protected) Block1 bodies being reassembled, keyed by peer
    // endpoint and Uri-Path; see handle_oscore_request(). Touched only from
    // the I/O thread, which runs every libcoap handler.
    block1_assembly _oscore_block1_assembly;
    address_type _bind_address;
    port_type _bind_port;
    // Set from the real bound address in start() -- see bound_port()'s own
    // comment. Defaults to _bind_port so bound_port() is sensible even
    // before start() runs (a fixed, non-zero port passed to the
    // constructor stays correct either way).
    port_type _actual_bound_port;
    kythira::coap_server_config _config;
    metrics_type _metrics;
    mutable logger_type _logger;
    std::jthread _auto_reload_thread;
    std::optional<file_stamp> _last_reloaded_cert_stamp;
    // The PEM bytes libcoap's PKI setup currently points into. libcoap reads
    // them on each new DTLS handshake, so a reload installs a fresh set and
    // retires (never frees) the old one: a handshake racing the reload may
    // still be reading it. Rotations are rare and the material is a few KB.
    std::shared_ptr<const detail::coap_pki_pem> _pki_pem;
    std::vector<std::shared_ptr<const detail::coap_pki_pem>> _retired_pki_pem;
    // Serializes reload_tls_material() between a caller and the auto-reload
    // poller, which would otherwise race on _pki_pem.
    std::mutex _pki_reload_mutex;
    // Pumps coap_io_process() on _coap_context while the server is running
    // -- without this, the resource handlers coap_register_handler() wires
    // up in setup_resources() are never invoked by libcoap (they only ever
    // fire as a side effect of coap_io_process() reading an incoming PDU
    // and dispatching it), so a real client would never get a response no
    // matter how long it waited. Started in start(), stopped in stop()
    // before any of that method's own libcoap teardown runs.
    std::jthread _io_thread;

    // Server state
    std::atomic<bool> _running{false};
    std::atomic<std::size_t> _active_connections{0};
    std::atomic<std::size_t> _concurrent_requests{0};

    // Message tracking
    // Keyed on (peer endpoint, Message ID, token): two peers' independently
    // numbered requests must never be taken for one another's retransmission.
    coap_exchange_table _received_messages;
    std::unordered_map<std::string, std::unique_ptr<block_transfer_state>> _active_block_transfers;
    std::unordered_set<std::string> _multicast_groups;

    // Resource exhaustion management
    std::atomic<bool> _resource_exhaustion_mode{false};
    std::chrono::steady_clock::time_point _resource_exhaustion_start_time;

    // Performance optimization
    std::unique_ptr<memory_pool> _memory_pool;
    std::unordered_map<std::size_t, cache_entry> _serialization_cache;

    // coap_add_attr() does not copy the value string it is given -- the
    // caller must keep it alive for the resource's lifetime. These back the
    // "sz=<max_block_size>" attribute values set in setup_resources(); kept
    // as separate members (rather than one reused across both resources) so
    // neither resource's coap_str_const_t can be invalidated by the other's
    // assignment reallocating the buffer.
    std::string _ae_block_size_attr_value;
    std::string _is_block_size_attr_value;

    // RPC handlers
    std::function<kythira::request_vote_response<>(const kythira::request_vote_request<NodeId>&)>
        _request_vote_handler;
    std::function<kythira::append_entries_response<>(
        const kythira::append_entries_request<NodeId>&)>
        _append_entries_handler;
    std::function<kythira::install_snapshot_response<>(
        const kythira::install_snapshot_request<NodeId>&)>
        _install_snapshot_handler;
    std::function<kythira::timeout_now_response<>(const kythira::timeout_now_request<NodeId>&)>
        _timeout_now_handler;
    std::function<kythira::fetch_log_entries_response<NodeId>(
        const kythira::fetch_log_entries_request<NodeId>&)>
        _fetch_log_entries_handler;
    std::function<kythira::request_pre_vote_response<>(
        const kythira::request_pre_vote_request<NodeId>&)>
        _request_pre_vote_handler;
    std::function<append_entries_batch_response_type(const append_entries_batch_request_type&)>
        _append_entries_batch_handler;

    // Synchronization
    mutable std::mutex _mutex;

    // Helper methods
    auto setup_resources() -> void;
    auto setup_dtls_context() -> void;
    auto send_error_response(coap_pdu_t* response, coap_pdu_code_t code, const std::string& message)
        -> void;
    auto is_duplicate_message(const std::string& peer, std::uint16_t message_id,
                              std::string_view token) -> bool;
    auto record_received_message(const std::string& peer, std::uint16_t message_id,
                                 std::string_view token) -> void;
    auto cleanup_expired_messages() -> void;

    // Resource handler template
    //
    // `oscore_group` is set when the request arrived OSCORE-protected under a
    // group's context, and the decoded request must then name that group.
    // `request` and `response` are then the unprotected inner messages, which
    // never touch the wire, so the body goes in whole rather than block-wise.
    template<typename Request, typename Response>
    auto handle_rpc_resource(coap_resource_t* resource, coap_session_t* session,
                             const coap_pdu_t* request, const coap_string_t* query,
                             coap_pdu_t* response, std::function<Response(const Request&)> handler,
                             std::optional<std::uint64_t> oscore_group = std::nullopt,
                             bool oscore_inner = false) -> void;

    // OSCORE (raft/oscore.hpp): every protected request arrives at one
    // resource, since its Uri-Path is inside the ciphertext.
    auto setup_oscore_resources() -> void;
    auto handle_oscore_request(coap_resource_t* resource, coap_session_t* session,
                               const coap_pdu_t* request, const coap_string_t* query,
                               coap_pdu_t* response) -> void;

    // Block transfer methods
    auto should_use_block_transfer(const std::vector<std::byte>& payload) const -> bool;
    auto split_payload_into_blocks(const std::vector<std::byte>& payload) const
        -> std::vector<std::vector<std::byte>>;
    auto reassemble_blocks(const std::string& token, const std::vector<std::byte>& block_data,
                           const block_option& block_opt) -> std::optional<std::vector<std::byte>>;
    auto cleanup_expired_block_transfers() -> void;
    auto reject_malformed_request(coap_pdu_t* response, const std::string& reason) -> void;

    // Error handling methods
    auto handle_resource_exhaustion() -> void;
    auto enforce_connection_limits() -> void;
    auto detect_malformed_message(const std::vector<std::byte>& data) -> bool;

    // Performance optimization methods
    auto allocate_from_pool(std::size_t size) -> std::byte*;
    auto deallocate_to_pool(void* ptr) -> void;
    auto reset_memory_pool() -> void;
    auto get_pool_metrics() const -> memory_pool_metrics;
    auto detect_memory_leaks() -> std::vector<memory_leak_info>;
    auto get_cached_serialization(std::size_t hash) -> std::optional<std::vector<std::byte>>;
    auto cache_serialization(std::size_t hash, const std::vector<std::byte>& data) -> void;
    auto cleanup_serialization_cache() -> void;

    // Multicast methods
    auto setup_multicast_listener() -> void;
    auto handle_multicast_message(const std::vector<std::byte>& message_data,
                                  const std::string& resource_path,
                                  const std::string& sender_address) -> void;
    auto handle_multicast_request_vote(const std::vector<std::byte>& message_data,
                                       const std::string& sender_address) -> void;
    auto handle_multicast_append_entries(const std::vector<std::byte>& message_data,
                                         const std::string& sender_address) -> void;
    auto handle_multicast_install_snapshot(const std::vector<std::byte>& message_data,
                                           const std::string& sender_address) -> void;
    auto send_multicast_response(const std::string& target_address,
                                 const std::vector<std::byte>& response_data) -> void;
    auto cleanup_expired_multicast_groups() -> void;

    // Cipher suite configuration methods
    auto validate_cipher_suites(const std::vector<std::string>& cipher_suites) -> void;
    auto select_cipher_suites() -> std::vector<std::string>;
    auto get_supported_cipher_suites() const -> std::vector<std::string>;
};

// ── CoAP multicast peer discovery adaptor ─────────────────────────────────

// Wraps coap_client::discover_raft_nodes() as a peer_discovery implementation.
// NodeId and Address are both std::string; the discovered address is used as
// the node ID (convention: each CoAP Raft node uses its address as its ID).
// Types must satisfy kythira::transport_types. `ClientNodeId` is the wrapped
// client's node id type, so a client built for std::string ids -- the ids
// this adaptor reports -- can be wrapped as well as a numeric one
// (.kiro/specs/cloud-composite-node-ids/, Requirement 9.6).
template<typename Types, typename ClientNodeId = std::uint64_t>
requires kythira::transport_types<Types>
class coap_multicast_peer_discovery {
public:
    using node_id_type = std::string;
    using address_type = std::string;

    explicit coap_multicast_peer_discovery(coap_client<Types, ClientNodeId>& client,
                                           std::string multicast_address = "224.0.1.187",
                                           uint16_t multicast_port = 5683)
        : _client{client},
          _multicast_address{std::move(multicast_address)},
          _multicast_port{multicast_port} {}

    auto register_node(node_id_type, address_type) -> kythira::future_default<void> {
        // CoAP multicast discovery is passive — nodes announce via multicast
        // heartbeats rather than writing to a registry.
        return kythira::future_factory_default::makeFuture();
    }

    [[nodiscard]] auto find_peers(std::chrono::milliseconds timeout) const
        -> kythira::future_default<std::vector<kythira::peer_info<node_id_type, address_type>>> {
        auto addresses =
            std::move(_client.discover_raft_nodes(_multicast_address, _multicast_port, timeout))
                .get();
        std::vector<kythira::peer_info<node_id_type, address_type>> peers;
        peers.reserve(addresses.size());
        for (auto& addr : addresses) {
            peers.push_back({addr, addr});
        }
        return kythira::future_factory_default::makeFuture(std::move(peers));
    }

private:
    coap_client<Types, ClientNodeId>& _client;
    std::string _multicast_address;
    uint16_t _multicast_port;
};

}  // namespace kythira