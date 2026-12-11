// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file proxygen_http_transport.hpp
/// @brief A third `kythira::network_client`/`network_server` implementation,
///     backed by Meta's Proxygen HTTP library driven directly by Folly's
///     `EventBase`/`IOThreadPoolExecutor`, alongside the existing
///     cpp-httplib-backed (`include/raft/http_transport.hpp`) and
///     Boost.Beast-backed (`include/raft/beast_http_transport.hpp`)
///     transports. See `.kiro/specs/proxygen-http-transport/` for the full
///     design and `spike-notes.md` for the empirical findings this header's
///     shape is based on.
///
/// Client/server threading is asymmetric, a direct consequence of
/// Proxygen's own API shape (design.md's "Why Proxygen's own async model"
/// section): `proxygen_client` takes a caller-shared
/// `folly::IOThreadPoolExecutorBase&` and never owns one (Requirement 8.1),
/// the same posture `boost_beast_client` has toward `net::io_context&`.
/// `proxygen_server` owns a dedicated thread to run
/// `proxygen::HTTPServer::start()`'s own blocking call on (Requirement 5.1),
/// the same posture `cpp_httplib_server` has toward
/// `httplib::Server::listen()`.
///
/// Requirement 15: this feature's `Types` bundle is narrower than
/// `transport_types` alone requires -- `Types::template future_template<T>`
/// must be `kythira::future_default<T>` specifically, the same constraint
/// `.kiro/specs/boost-beast-http-transport/` Requirement 19 already
/// established for Beast, for the identical structural reason (the generic
/// bridge, Requirement 14, is built on `kythira::promise_default<T>`).
/// `future_default_proxygen_transport_types`/`proxygen_future_default_transport_types`
/// below are a deliberate, independent *duplicate* of Beast's
/// `future_default_http_transport_types`/`future_default_transport_types`
/// (named distinctly, not `#include`d, so `CONFIG_PROXYGEN_TRANSPORT` and
/// `CONFIG_BOOST_BEAST_TRANSPORT` remain fully independent opt-ins, and so
/// a translation unit that includes both transports' headers -- the
/// three-way cross-transport equivalence test, Requirement 19.5 -- never
/// hits a duplicate-concept-definition error from two identically-shaped
/// concepts sharing one name in the same namespace).

#include <raft/types.hpp>
#include <raft/file_stamp.hpp>
#include <raft/network.hpp>
#include <raft/http_exceptions.hpp>
#include <raft/metrics.hpp>
#include <raft/serializer_registry.hpp>
#include <raft/http_content_negotiation.hpp>
#include <raft/http_connection_gate.hpp>
#include <raft/peer_capability_cache.hpp>
#include <raft/future_default.hpp>
#include <raft/future.hpp>
#include <concepts/future.hpp>

#include <folly/executors/IOThreadPoolExecutor.h>
#include <folly/io/async/EventBase.h>
#include <folly/io/async/SSLContext.h>
#include <folly/futures/Future.h>
#include <folly/futures/Promise.h>
#include <folly/ExceptionWrapper.h>
#include <folly/SocketAddress.h>

#include <proxygen/lib/http/HTTPConnector.h>
#include <proxygen/lib/http/session/HTTPUpstreamSession.h>
#include <proxygen/lib/http/session/HTTPTransaction.h>
#include <proxygen/lib/utils/WheelTimerInstance.h>
#include <proxygen/httpserver/HTTPServer.h>
#include <proxygen/httpserver/RequestHandler.h>
#include <proxygen/httpserver/RequestHandlerFactory.h>
#include <proxygen/httpserver/ResponseBuilder.h>
#include <wangle/ssl/SSLContextConfig.h>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <filesystem>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <stop_token>
#include <string>
#include <string_view>
#include <thread>
#include <tuple>
#include <unordered_map>
#include <vector>

namespace kythira {

/// @brief `Types` bundle whose `future_template` is pinned to
///     `kythira::future_default<T>` (Requirement 15) -- required by
///     `proxygen_client`/`proxygen_server`, not by `transport_types` in
///     general. Additive: does not replace or modify
///     `kythira::http_transport_types` or Beast's own
///     `future_default_http_transport_types`. Identical member shape to
///     Beast's bundle, deliberately independently defined (Requirement
///     15.3) -- see this file's own top comment for why.
template<typename RPC_Serializer, typename Metrics, typename Executor>
struct future_default_proxygen_transport_types {
    template<typename T> using future_template = kythira::future_default<T>;
    using serializer_type = RPC_Serializer;
    using serializer_registry_type = single_serializer_registry<RPC_Serializer>;
    using metrics_type = Metrics;
    using executor_type = Executor;
};

/// @brief Requirement 15.2: `proxygen_client`/`proxygen_server` require
///     `Types::future_template<T>` to be `kythira::future_default<T>`
///     specifically. Named distinctly from Beast's
///     `kythira::future_default_transport_types` (identical constraint,
///     different name) purely to avoid a duplicate-concept-definition
///     error in a translation unit that includes both transports' headers
///     -- see this file's top comment.
template<typename Types>
concept proxygen_future_default_transport_types =
    kythira::transport_types<Types> &&
    std::same_as<typename Types::template future_template<kythira::unit>,
                 kythira::future_default<kythira::unit>>;

/// @brief Client configuration. Field-for-field match with
///     `cpp_httplib_client_config`/`boost_beast_client_config` (Requirement
///     11.1) -- no new data model, so an existing config literal is
///     reusable verbatim across a type-only transport swap.
struct proxygen_client_config {
    std::size_t connection_pool_size{10};
    std::chrono::milliseconds connection_timeout{5000};
    std::chrono::milliseconds request_timeout{10000};
    std::chrono::milliseconds keep_alive_timeout{60000};
    bool enable_ssl_verification{true};
    std::string ca_cert_path{};
    std::string client_cert_path{};
    std::string client_key_path{};
    std::string cipher_suites{};
    std::string min_tls_version{"TLSv1.2"};
    std::string max_tls_version{"TLSv1.3"};
    std::string user_agent{"raft-proxygen/1.0"};
};

/// @brief Server configuration. Field-for-field match with
///     `cpp_httplib_server_config`/`boost_beast_server_config` (Requirement
///     11.2).
struct proxygen_server_config {
    /// Most connections the server holds open at once, across every listener
    /// (a "*" bind's 0.0.0.0 and :: share one count). Proxygen has no such
    /// knob of its own (`HTTPServerAcceptor` is `final`, so its `canAccept()`
    /// cannot be overridden), so `proxygen_server` registers an
    /// `HTTPSession::InfoCallback` that asks a `http_detail::connection_gate`
    /// for a slot in `onCreate` and gives it back in `onDestroy`. A session
    /// that gets no slot is dropped with an RST from the next event-loop turn,
    /// before any request on it is read; the client sees a connection reset
    /// or EOF. The session exists only after accept, and for TLS only after
    /// the handshake, so a refused TLS connection has still cost a handshake.
    /// 0 is refused by the constructor with `std::invalid_argument`.
    /// (.kiro/specs/http-server-request-limits/.)
    std::size_t max_concurrent_connections{100};
    /// Largest request body, in bytes, the server reads (inclusive). A
    /// `Content-Length` over it is answered `413 Payload Too Large`
    /// (`text/plain`, `Connection: close`) from the request's headers, before
    /// any body byte is buffered; a chunked or understated body is counted as
    /// it arrives and refused the same way the moment it crosses the limit.
    /// Either way the handler never sees the request and the connection is
    /// closed after the 413.
    std::size_t max_request_body_size{10 * 1024 * 1024};  // 10 MB
    /// Most members a batched AppendEntries may carry; a larger batch is
    /// answered `413` before any member is dispatched
    /// (.kiro/specs/multi-raft-message-batching/ Requirement 5.4).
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
};

/// @brief Generic (any-future-backend) bridge primitives (Requirement 14)
///     plus the small amount of connection scaffolding built on top of
///     them, adapted to Proxygen's own callback shape --
///     `proxygen::HTTPConnector::Callback` (a pure-virtual interface, not a
///     completion-handler parameter the way Beast's `async_connect` takes
///     one) and `proxygen::HTTPTransaction::Handler`
///     (`HTTPTransactionHandler`, a 10-pure-virtual-method interface --
///     `spike-notes.md` Finding 2 -- of which this bridge only cares about
///     six; the rest are no-ops, HTTP/1.1 request/response scope,
///     Requirement 18.2).
namespace proxygen_detail {

constexpr const char* proxygen_endpoint_request_vote = "/v1/raft/request_vote";
constexpr const char* proxygen_endpoint_append_entries = "/v1/raft/append_entries";
constexpr const char* proxygen_endpoint_install_snapshot = "/v1/raft/install_snapshot";
constexpr const char* proxygen_endpoint_fetch_log_entries = "/v1/raft/fetch_log_entries";
constexpr const char* proxygen_endpoint_request_pre_vote = "/v1/raft/request_pre_vote";
constexpr const char* proxygen_endpoint_timeout_now = "/v1/raft/timeout_now";
// .kiro/specs/multi-raft-message-batching/
constexpr const char* proxygen_endpoint_append_entries_batch = "/v1/raft/append_entries_batch";

/// @brief Accumulated client-side response -- status code plus the fully
///     read body. Proxygen delivers the body across one or more `onBody`
///     calls (`folly::IOBuf` chains), accumulated here into one contiguous
///     `std::string` at `onEOM`, the same "no zero-copy passthrough yet"
///     posture Beast's own `beast::flat_buffer`-based accumulation has --
///     Requirement 17.3's `IOBuf` zero-copy claim is about avoiding this
///     project's own accumulation for large bodies in a *future*
///     optimization, not something this first cut already exploits.
struct http_response {
    std::uint16_t status_code{0};
    std::string body;
    /// @brief The response's declared `Content-Type`, with any parameters
    ///     (`; charset=...`) already stripped -- empty when the peer sent no
    ///     such header, which the caller reads as "a peer that predates
    ///     negotiation" and answers with its own default rather than an error
    ///     (Requirement 6.4).
    ///
    ///     Lives on the shared struct, not in each caller, because Proxygen has
    ///     *two* client paths (the generic bridge and the Folly fast path) with
    ///     two separate transaction bridges. Reading the header in one place
    ///     that both fill is what stops the two paths from disagreeing about
    ///     what an absent or parameterised `Content-Type` means.
    std::string content_type;
    /// @brief The response's `Accept-Post` value, verbatim, or empty when the
    ///     peer sent none.
    ///
    ///     Only meaningful on a 415, where it is the rejecting server naming the
    ///     request media types it *would* have taken (W3C LDP 1.0 §7.1), so the
    ///     client's retry converges in one round trip rather than walking its
    ///     whole preference list.
    ///
    ///     Here for the same reason `content_type` is: two client paths, two
    ///     transaction bridges, and a header read in one of them only would make
    ///     a node's retry behaviour depend on which future backend it was
    ///     compiled with.
    std::string accept_post;
};

/// @brief One session's slot: the pointer `session_liveness_tracker` nulls
///     when that session dies, and the unit the pool hands around.
///
/// One per *session* rather than per target, which is what lets a dying
/// session null its own slot and never a live one -- the property
/// `session_liveness_tracker`'s compare-exchange was added to guarantee when
/// there was only one slot for the whole target.
///
/// `opened` is carried purely so a refusal can say how old the session it was
/// refused on is. That number is the difference between "the pool is reusing
/// sessions the peer tore down long ago" and "the peer is tearing sessions
/// down as fast as they are opened", and nothing else in proxygen's public
/// surface answers it: `getLatestIdleTime()` DCHECKs before the first
/// transaction, and `getNumTxnServed()` counts transactions, not time.
struct pooled_session {
    std::atomic<proxygen::HTTPUpstreamSession*> session;
    std::chrono::steady_clock::time_point opened{std::chrono::steady_clock::now()};

    explicit pooled_session(proxygen::HTTPUpstreamSession* initial) : session(initial) {}
};

using session_slot = std::shared_ptr<pooled_session>;

struct session_pool;

/// @brief One exclusive checkout of a pooled session, returned to the pool
///     when the last copy of the lease is destroyed.
///
/// Exclusivity is the whole point, and it is not a style preference. A
/// plaintext `HTTPUpstreamSession` speaks HTTP/1.1, whose
/// `getMaxConcurrentOutgoingStreams()` is 1, so a session already carrying a
/// transaction answers `newTransaction()` with `nullptr`. Handing one session
/// to every concurrent RPC for a target -- which is what a single
/// `session_slot` per target did -- means a multi-Raft leader replicating N
/// groups to the same peer gets one transaction and N-1 immediate failures,
/// each of which `error_handler` then re-arms with exponential backoff. That
/// storm is measured in `.kiro/specs/multi-raft-performance/` task 5: 0
/// occurrences for Beast and cpp-httplib against 27-176 per three-second
/// Proxygen smoke run, and 67-80% of AppendEntries never reaching a peer once
/// a sanitizer widens the overlap.
///
/// `isReusable()` is not a substitute for checkout. It answers "has this
/// session no open transactions", and between the check and the
/// `newTransaction()` sits a `.via(evb)` hop, so several RPCs pass it
/// together and all but one are still refused.
class session_checkout {
public:
    session_checkout(std::shared_ptr<session_pool> pool, folly::EventBase* evb, session_slot slot);
    ~session_checkout();

    session_checkout(const session_checkout&) = delete;
    auto operator=(const session_checkout&) -> session_checkout& = delete;
    session_checkout(session_checkout&&) = delete;
    auto operator=(session_checkout&&) -> session_checkout& = delete;

    /// @brief The checked-out session, or `nullptr` if it died between
    ///     checkout and use (its tracker nulls the slot from this same
    ///     `EventBase`, so this is a plain load, not a race).
    [[nodiscard]] auto session() const -> proxygen::HTTPUpstreamSession*;

    /// @brief How long ago this session was opened. Diagnostic only: it is
    ///     what a refusal reports, so a log line distinguishes a stale pooled
    ///     session from one the peer tore down within milliseconds of the
    ///     handshake.
    [[nodiscard]] auto session_age() const -> std::chrono::milliseconds;

private:
    std::shared_ptr<session_pool> _pool;
    folly::EventBase* _evb;
    session_slot _slot;
};

/// @brief A lease is shared rather than unique because it travels through a
///     future chain whose continuations are copyable closures under every
///     backend this transport compiles for.
using session_lease = std::shared_ptr<session_checkout>;

/// @brief Requirement 9: the pooled sessions for one target node, plus the
///     parameters needed to open another.
///
/// Needs no lock of its own, for the reason the single slot it replaces did
/// not: every task for a given target runs on that target's own pinned
/// `EventBase` (see `pooled_connection`), so every read and write below is
/// already serialized. It is *only* ever touched from that thread.
///
/// `established` counts idle **plus** checked-out **plus** in-flight connects,
/// which is what makes `capacity` (Requirement 9.4's
/// `connection_pool_size`, "an upper bound on simultaneously-open sessions")
/// an actual bound rather than a bound on idle ones. It also subsumes what
/// `connect_state` used to do: N concurrent RPCs to a cold target cannot each
/// start their own connect, because the first one to arrive has already
/// incremented `established` past the others' headroom check.
struct session_pool {
    std::vector<session_slot> idle;
    std::size_t established{0};
    std::size_t capacity{1};
    /// RPCs waiting for a session because `established == capacity`. Served in
    /// arrival order by `release_session`, which is the whole difference
    /// between this design and the one it replaces: a request that arrives
    /// while every session is busy waits for one instead of being failed and
    /// re-armed with a backoff.
    std::vector<kythira::promise_default<session_lease>> waiters;

    /// How to open another session for this target. Refreshed on every
    /// acquire, so a `reload_tls_material()` between two RPCs is picked up by
    /// the connect a later release starts on a waiter's behalf.
    /// Every address the target resolved to; a connect tries them in order
    /// and stops at the first that connects.
    std::vector<folly::SocketAddress> addrs;
    /// The host part of the target's URL: SNI on a TLS connect, and the
    /// identity the peer's certificate must carry (audit M15).
    std::string host;
    std::shared_ptr<folly::SSLContext> ssl_ctx;
    bool use_ssl{false};
    /// `enable_ssl_verification`: when false, the certificate's name is no
    /// more checked than its chain is.
    bool verify_peer_identity{false};
    std::chrono::milliseconds connection_timeout{5000};
};

/// @brief Check a session out of @p pool, opening one if there is headroom
///     and queueing behind the others if there is not.
///
/// Must be called on @p evb, the pool's pinned `EventBase` -- every caller
/// already arranges that, because that is also the only thread allowed to
/// touch a session.
inline auto acquire_session(const std::shared_ptr<session_pool>& pool, folly::EventBase* evb,
                            const std::vector<folly::SocketAddress>& addrs, const std::string& host,
                            std::shared_ptr<folly::SSLContext> ssl_ctx, bool use_ssl,
                            bool verify_peer_identity, std::chrono::milliseconds connection_timeout)
    -> kythira::future_default<session_lease>;

/// @brief Open a session to `pool->addrs[attempt]`, moving on to each later
///     address if that one fails. Must be called on @p evb.
inline auto start_connect(const std::shared_ptr<session_pool>& pool, folly::EventBase* evb,
                          kythira::promise_default<session_lease> promise, std::size_t attempt)
    -> void;

/// @brief Return @p slot to @p pool, handing it straight to the longest-waiting
///     RPC if there is one. Must be called on @p evb.
inline auto release_session(const std::shared_ptr<session_pool>& pool, folly::EventBase* evb,
                            const session_slot& slot) -> void;

/// @brief Bridges `proxygen::HTTPConnector::Callback` into a
///     `kythira::promise_default<proxygen::HTTPUpstreamSession*>`
///     (Requirement 14.1) -- the connect-step primitive, the direct analog
///     of Beast's `async_connect_kf`. Owns the `proxygen::HTTPConnector`
///     and its `proxygen::WheelTimerInstance` itself (both must outlive the
///     connect attempt -- `HTTPConnector`'s own header comment: "Whatever
///     object is passed here MUST outlive this connector"), and
///     self-deletes once the outcome is known (`spike-notes.md` Finding
///     1's confirmed-safe idiom -- every first-party Proxygen example
///     handler manages its own lifetime the same way, since
///     `HTTPTransaction`/`HTTPConnector` -- not this bridge's creator --
///     decide when its job is over).
///
/// Owns the pool bookkeeping for the connect it represents -- recording the
/// session into its own fresh `session_slot`, attaching the
/// `session_liveness_tracker`, and handing back a lease -- rather than leaving
/// that to a future continuation. `HTTPConnector` invokes
/// `connectSuccess`/`connectError` on the pinned `EventBase`, whereas a
/// continuation is not guaranteed to run there at all: under
/// `KYTHIRA_DEFAULT_FUTURE_BACKEND=boost` a promise-backed
/// `boost::future::then()` has policy `launch::none` and dispatches through
/// `future_async_continuation_shared_state`, which runs the continuation on a
/// **freshly spawned detached thread**. Doing this work here is what keeps it
/// on the one thread allowed to touch session lifetime state.
class connect_bridge : public proxygen::HTTPConnector::Callback {
public:
    /// @param attempt Index into `pool->addrs` this bridge is connecting to.
    connect_bridge(folly::EventBase* evb, std::chrono::milliseconds txn_timeout,
                   std::shared_ptr<session_pool> pool,
                   kythira::promise_default<session_lease> promise, std::size_t attempt = 0);

    [[nodiscard]] auto connector() -> proxygen::HTTPConnector& { return _connector; }

    auto connectSuccess(proxygen::HTTPUpstreamSession* session) -> void override;
    auto connectError(const folly::AsyncSocketException& ex) -> void override;

private:
    /// Gives back the headroom this connect held, fails @p error to the
    /// caller and to every RPC queued behind it, and deletes this bridge.
    auto fail(std::exception_ptr error) -> void;

    folly::EventBase* _evb;
    proxygen::WheelTimerInstance _wheel_timer;
    proxygen::HTTPConnector _connector;
    std::shared_ptr<session_pool> _pool;
    kythira::promise_default<session_lease> _promise;
    std::size_t _attempt;
};

/// @brief Bridges `proxygen::HTTPTransaction::Handler` into a
///     `kythira::promise_default<http_response>` (Requirement 14.1) -- the
///     send/receive-step primitive, the direct analog of Beast's
///     `async_write_kf`/`async_read_kf` pair (Proxygen's single
///     multi-callback handler interface covers what Beast needed two
///     primitives for). Self-deletes in `detachTransaction()`, matching
///     `connect_bridge`'s idiom -- `detachTransaction()` is `proxygen`'s own
///     documented terminal callback ("the `HTTPTransaction` object ...
///     will be invalid after this function completes").
class transaction_bridge : public proxygen::HTTPTransaction::Handler {
public:
    /// @param lease The session's checkout, held until `detachTransaction()`
    ///        deletes this bridge. That -- not the response future settling --
    ///        is when the session may be handed to another RPC: proxygen's
    ///        stream is still attached when `onEOM` fires, so a session
    ///        released there comes back reporting no room for a transaction
    ///        and is discarded, turning a pooled connection into a connection
    ///        per request.
    transaction_bridge(kythira::promise_default<http_response> promise, session_lease lease);

    auto setTransaction(proxygen::HTTPTransaction* txn) noexcept -> void override;
    auto detachTransaction() noexcept -> void override;
    auto onHeadersComplete(std::unique_ptr<proxygen::HTTPMessage> msg) noexcept -> void override;
    auto onBody(std::unique_ptr<folly::IOBuf> chain) noexcept -> void override;
    auto onTrailers(std::unique_ptr<proxygen::HTTPHeaders> trailers) noexcept -> void override;
    auto onEOM() noexcept -> void override;
    auto onUpgrade(proxygen::UpgradeProtocol protocol) noexcept -> void override;
    auto onError(const proxygen::HTTPException& error) noexcept -> void override;
    auto onEgressPaused() noexcept -> void override;
    auto onEgressResumed() noexcept -> void override;

private:
    auto fulfill_value() -> void;
    auto fulfill_exception(std::exception_ptr ex) -> void;

    kythira::promise_default<http_response> _promise;
    session_lease _lease;
    proxygen::HTTPTransaction* _txn{nullptr};
    http_response _response;
    bool _fulfilled{false};
};

/// @brief Same bridge shape as `transaction_bridge`, but fulfilling a raw
///     `folly::Promise<http_response>` directly -- the Folly fast path's
///     own handler (Requirement 16.2), never constructed on the generic
///     bridge path and vice versa.
class folly_transaction_bridge : public proxygen::HTTPTransaction::Handler {
public:
    /// @param lease Held to `detachTransaction()`, for the reason
    ///        `transaction_bridge`'s own constructor documents.
    folly_transaction_bridge(folly::Promise<http_response> promise, session_lease lease);

    auto setTransaction(proxygen::HTTPTransaction* txn) noexcept -> void override;
    auto detachTransaction() noexcept -> void override;
    auto onHeadersComplete(std::unique_ptr<proxygen::HTTPMessage> msg) noexcept -> void override;
    auto onBody(std::unique_ptr<folly::IOBuf> chain) noexcept -> void override;
    auto onTrailers(std::unique_ptr<proxygen::HTTPHeaders> trailers) noexcept -> void override;
    auto onEOM() noexcept -> void override;
    auto onUpgrade(proxygen::UpgradeProtocol protocol) noexcept -> void override;
    auto onError(const proxygen::HTTPException& error) noexcept -> void override;
    auto onEgressPaused() noexcept -> void override;
    auto onEgressResumed() noexcept -> void override;

private:
    auto fulfill_value() -> void;
    auto fulfill_exception(folly::exception_wrapper ex) -> void;

    folly::Promise<http_response> _promise;
    session_lease _lease;
    proxygen::HTTPTransaction* _txn{nullptr};
    http_response _response;
    bool _fulfilled{false};
};

/// @brief Registered as a session's `InfoCallback` so a lazily-detected
///     dead connection (Requirement 9.3) resets the pool's view of it back
///     to nullptr from the one thread ever allowed to touch session
///     lifetime state -- the session's own pinned `EventBase` (design.md's
///     Architecture section; `spike-notes.md` Finding 4). Self-deletes
///     once fired -- `onDestroy` is documented as a last-chance
///     notification before the session itself is gone.
///
/// Clears the slot only if it still holds *this* tracker's own session, hence
/// the `_session` member. With `session_slot` now allocated per session by
/// `connect_bridge` there is exactly one tracker per slot, so the guard should
/// never fire -- it stays because the failure it prevents (a dying session
/// nulling a slot holding a live one, after which the pool hands that slot out
/// as usable) is silent, and the check costs a compare-exchange on a path that
/// runs once per session death.
class session_liveness_tracker : public proxygen::HTTPSessionBase::InfoCallback {
public:
    session_liveness_tracker(session_slot slot, proxygen::HTTPUpstreamSession* session);
    auto onDestroy(const proxygen::HTTPSessionBase& session) -> void override;

private:
    session_slot _slot;
    proxygen::HTTPUpstreamSession* _session;
};

/// @brief One pooled connection's worth of state. `event_base` is chosen
///     once (via the client's shared `IOThreadPoolExecutorBase`) the first
///     time a given target node is seen, and pinned for that node's entire
///     lifetime (Requirement 21.3, `spike-notes.md` Finding 3) -- every
///     operation against `session`, on either the generic or fast path, is
///     issued via `event_base->runInEventBaseThread(...)`, never any other
///     thread, so Property 6's no-interleaving guarantee holds structurally
///     regardless of which path a given RPC takes. `sessions` is a
///     `shared_ptr` (not a plain member) so a `session_liveness_tracker`, an
///     in-flight connect, or an outstanding lease can safely outlive this
///     pool entry (the entry could be erased by a concurrent
///     `reload_tls_material()` while any of them is still in flight on
///     `event_base`'s thread).
struct pooled_connection {
    folly::EventBase* event_base{nullptr};
    /// Shared with every in-flight acquire/release for the same reason the
    /// single session slot it replaces was: this pool entry can be evicted
    /// (LRU, or `reload_tls_material()`) while a chain that named it is still
    /// running on `event_base`'s thread.
    std::shared_ptr<session_pool> sessions = std::make_shared<session_pool>();
    std::chrono::steady_clock::time_point last_used;
};

}  // namespace proxygen_detail

/// @brief `network_client` implementation backed by Proxygen's
///     `HTTPConnector`/`HTTPUpstreamSession`. Takes a caller-shared
///     `folly::IOThreadPoolExecutorBase&` and never owns one (Requirement
///     8.1) -- no progress happens on any in-flight operation without a
///     caller-run executor thread driving the relevant `EventBase`
///     (Property 1).
///
/// One pooled connection per target node, reused across RPCs (Requirement
/// 9) the same way `boost_beast_client`'s `_connections` map does --
/// `_connections_mutex` only guards the map's own structure, never a
/// connection's I/O (which is always routed through that connection's own
/// pinned `EventBase`, per `pooled_connection`'s own comment).
///
/// `NodeId` names the peers: the URL map's key, the capability cache's and
/// connection pool's key, every `send_*` target, and the id type the requests
/// carry. It defaults to `std::uint64_t`, so `proxygen_client<Types>` is the
/// numeric client it always was (.kiro/specs/cloud-composite-node-ids/,
/// Requirement 9.2). No id travels in a URL or a header -- every RPC posts to
/// a fixed path and the ids ride in the body -- so a textual id needs no
/// escaping, and TLS still binds each connection to the URL's host
/// (`peer_identity_error`), not to the peer's id.
template<typename Types, typename NodeId = std::uint64_t>
requires kythira::proxygen_future_default_transport_types<Types>
class proxygen_client {
public:
    using serializer_type = typename Types::serializer_type;
    using serializer_registry_type = typename Types::serializer_registry_type;
    using metrics_type = typename Types::metrics_type;
    using executor_type = typename Types::executor_type;
    template<typename T> using future_template = typename Types::template future_template<T>;
    using node_id_type = NodeId;

    proxygen_client(folly::IOThreadPoolExecutorBase& io_executor,
                    std::unordered_map<NodeId, std::string> node_id_to_url_map,
                    proxygen_client_config config, metrics_type metrics);
    ~proxygen_client();

    proxygen_client(const proxygen_client&) = delete;
    auto operator=(const proxygen_client&) -> proxygen_client& = delete;
    proxygen_client(proxygen_client&&) = delete;
    auto operator=(proxygen_client&&) -> proxygen_client& = delete;

    auto send_request_vote(const NodeId& target,
                           const kythira::request_vote_request<NodeId>& request,
                           std::chrono::milliseconds timeout)
        -> future_template<kythira::request_vote_response<>>;

    auto send_append_entries(const NodeId& target,
                             const kythira::append_entries_request<NodeId>& request,
                             std::chrono::milliseconds timeout)
        -> future_template<kythira::append_entries_response<>>;

    auto send_install_snapshot(const NodeId& target,
                               const kythira::install_snapshot_request<NodeId>& request,
                               std::chrono::milliseconds timeout)
        -> future_template<kythira::install_snapshot_response<>>;

    /// Satisfies `network_client_with_log_fetch`: a peer-to-peer catch-up
    /// fetch, sent to `/v1/raft/fetch_log_entries`.
    auto send_fetch_log_entries(const NodeId& target,
                                const kythira::fetch_log_entries_request<NodeId>& request,
                                std::chrono::milliseconds timeout)
        -> future_template<kythira::fetch_log_entries_response<NodeId>>;
    // Optional extensions (.kiro/specs/http-coap-pre-vote-timeout-now/). A
    // peer on a build without the route answers 404, and one without a
    // registered handler 501; both fail the future with
    // `rpc_not_implemented_exception`, which the core treats as "older peer".
    auto send_request_pre_vote(const NodeId& target,
                               const kythira::request_pre_vote_request<NodeId>& request,
                               std::chrono::milliseconds timeout)
        -> future_template<kythira::request_pre_vote_response<>>;

    auto send_timeout_now(const NodeId& target, const kythira::timeout_now_request<NodeId>& request,
                          std::chrono::milliseconds timeout)
        -> future_template<kythira::timeout_now_response<>>;

    // Batched AppendEntries (.kiro/specs/multi-raft-message-batching/), on
    // `/v1/raft/append_entries_batch`, offered when every serializer in the
    // registry can encode a batch. 404/501 fail the future with
    // `rpc_not_implemented_exception`, 413 with
    // `rpc_payload_too_large_exception`.
    using append_entries_batch_request_type =
        kythira::append_entries_batch_request<kythira::append_entries_request<NodeId>>;
    using append_entries_batch_response_type =
        kythira::append_entries_batch_response<kythira::append_entries_response<>>;
    static constexpr bool k_batches_append_entries =
        serializer_registry_type::template handles<append_entries_batch_request_type> &&
        serializer_registry_type::template handles<append_entries_batch_response_type>;

    auto send_append_entries_batch(const NodeId& target,
                                   const append_entries_batch_request_type& request,
                                   std::chrono::milliseconds timeout)
        -> future_template<append_entries_batch_response_type>
    requires k_batches_append_entries
    {
        return send_rpc<append_entries_batch_request_type, append_entries_batch_response_type>(
            target, proxygen_detail::proxygen_endpoint_append_entries_batch, request, timeout);
    }

    /// @brief Validates the configured TLS material, then retires the
    ///     current `folly::SSLContext` (kept alive, not destroyed -- an
    ///     in-flight `HTTPUpstreamSession` may still reference it, Property
    ///     7) so subsequently-established connections use a fresh one.
    auto reload_tls_material() -> void;
    auto enable_auto_reload(std::chrono::seconds poll_interval) -> void;
    auto disable_auto_reload() -> void;

    /// @brief Test-only escape hatch (design.md Property 12): runs the
    ///     generic bridge (Requirement 14) unconditionally, even under a
    ///     `Types` bundle for which `send_rpc`'s own `if constexpr`
    ///     dispatch (Requirement 16.1) would otherwise always select the
    ///     Folly fast path -- there is no way to reach this from
    ///     `send_request_vote`/`send_append_entries`/`send_install_snapshot`,
    ///     which always go through `send_rpc`'s ordinary dispatch and so
    ///     always honor Property 11 (fast path taken iff
    ///     `Types::future_template<T>` is `kythira::Future<T>` exactly).
    ///     This method exists so a test built under
    ///     `KYTHIRA_DEFAULT_FUTURE_BACKEND=folly` can assert that the fast
    ///     path and the generic bridge produce the same
    ///     externally-observable result for the same RPC, which is what
    ///     makes Requirement 17's benchmark comparison of the two paths a
    ///     fair one (same behavior, different cost) rather than two
    ///     different code paths that merely happen to both "work". Public,
    ///     not `private` + `friend`, for the same reason
    ///     `boost_beast_server::dispatch` is: reached from test code
    ///     outside this class, not from a nested template whose second
    ///     parameter would otherwise vary independently of `Types`.
    template<typename Request, typename Response>
    auto send_rpc_via_generic_bridge_for_test(const NodeId& target, std::string_view endpoint,
                                              const Request& request,
                                              std::chrono::milliseconds timeout)
        -> future_template<Response> {
        return send_rpc_generic_bridge<Request, Response>(
            target, endpoint, request, timeout,
            kythira::select_request_media_type(_registry, _capability_cache, target));
    }

private:
    folly::IOThreadPoolExecutorBase& _io_executor;
    serializer_type _serializer;
    /// Negotiation goes through the registry; `_serializer` stays because the
    /// surrounding code names it and the two agree for a single-serializer
    /// bundle. Same arrangement as `boost_beast_client`.
    serializer_registry_type _registry;
    /// What each peer last answered in. Advisory only -- the full `Accept` list
    /// still rides on every request, so a stale entry costs a re-choice and
    /// never a failed exchange. Carries its own mutex, which matters more here
    /// than for the other transports: both client paths touch it from an
    /// `EventBase` thread that is not the caller's.
    peer_capability_cache<NodeId> _capability_cache;
    std::unordered_map<NodeId, std::string> _node_id_to_url;
    proxygen_client_config _config;
    metrics_type _metrics;
    std::shared_ptr<folly::SSLContext> _ssl_ctx;
    mutable std::mutex _mutex;
    std::unordered_map<NodeId, proxygen_detail::pooled_connection> _connections;
    std::vector<std::shared_ptr<folly::SSLContext>> _retired_ssl_contexts;
    std::jthread _auto_reload_thread;
    std::optional<file_stamp> _last_reloaded_cert_stamp;

    auto validate_certificate_files() const -> void;
    auto build_ssl_context() -> std::shared_ptr<folly::SSLContext>;
    auto get_or_create_slot(const NodeId& target) -> proxygen_detail::pooled_connection&;
    auto resolve_target(const NodeId& target) const
        -> std::tuple<std::vector<folly::SocketAddress>, std::string, bool>;

    /// @param attempted Media types this peer has already refused with 415 for
    ///        this call (Requirement 7.3). Empty on first entry; the retry path
    ///        re-enters with it extended. The retry lives here, at the dispatch
    ///        point, rather than in either path body -- both paths would
    ///        otherwise need their own copy, which is exactly how Task 10a's
    ///        hardcoded `application/json` came to differ between them.
    /// @param chosen_media_type The encoding this attempt must use, empty on the
    ///        caller's first entry (where it comes from the cache or the
    ///        registry default instead). Passed in rather than re-derived from
    ///        @p attempted, because the retry path has *already* decided -- and
    ///        may have decided using the peer's `Accept-Post`, which is
    ///        information this function does not have. Re-deriving here silently
    ///        discarded that and walked the preference list blind; the only
    ///        symptom was one extra round trip, which nothing observed.
    template<typename Request, typename Response>
    auto send_rpc(NodeId target, std::string_view endpoint, const Request& request,
                  std::chrono::milliseconds timeout, std::vector<std::string> attempted = {},
                  std::string chosen_media_type = {}) -> future_template<Response>;

    /// @brief The generic (any-future-backend) bridge body (Requirement 14)
    ///     -- `send_rpc`'s `else` branch delegates here unconditionally;
    ///     this is also `send_rpc_via_generic_bridge_for_test`'s (public,
    ///     below) sole implementation, so there is exactly one copy of the
    ///     generic-bridge chain-composition logic regardless of which entry
    ///     point reaches it.
    /// @param content_type The request encoding, chosen once by `send_rpc` and
    ///        passed in rather than re-derived here. Both paths taking it as a
    ///        parameter is what makes it structurally impossible for them to
    ///        disagree about which encoding a given call used.
    template<typename Request, typename Response>
    auto send_rpc_generic_bridge(NodeId target, std::string_view endpoint, const Request& request,
                                 std::chrono::milliseconds timeout, const std::string& content_type)
        -> future_template<Response>;

    /// @brief Requirement 16: the Folly-native fast path, taken instead of
    ///     `send_rpc` above when `future_template<Response>` is
    ///     `kythira::Future<Response>` exactly (checked via `if constexpr`
    ///     in `send_rpc`'s own dispatch, not here -- see the `.cpp`-shaped
    ///     `_impl.hpp` for the `if constexpr` site). Constructs a raw
    ///     `folly::Promise<T>` -- no `kythira::promise_default<T>` on this
    ///     path at all (Requirement 16.2) -- and schedules continuations
    ///     via `.via(evb)` on the connection's own pinned `EventBase`
    ///     (Requirement 16.3), avoiding the cross-thread post the generic
    ///     bridge does not itself guarantee avoiding.
    template<typename Request, typename Response>
    auto send_rpc_folly_fast_path(NodeId target, std::string_view endpoint, const Request& request,
                                  std::chrono::milliseconds timeout,
                                  const std::string& content_type) -> kythira::Future<Response>;
};

/// @brief `network_server` implementation backed by
///     `proxygen::HTTPServer`. Unlike `proxygen_client`, owns a dedicated
///     thread to run `HTTPServer::start()`'s own blocking call on
///     (Requirement 5.1, `spike-notes.md` Finding 1) -- the same shape
///     `cpp_httplib_server`'s `_server_thread` already uses for
///     `httplib::Server::listen()`'s equally blocking call, not Beast's
///     caller-driven-loop model. Accepts an optional caller-shared
///     `std::shared_ptr<folly::IOThreadPoolExecutorBase>` (Requirement
///     8.2) -- when absent, `HTTPServer::start()` constructs its own,
///     matching `cpp_httplib_server`'s self-contained-by-default posture.
///
/// `NodeId` is the id type the decoded requests carry, defaulting to
/// `std::uint64_t` as for the client.
template<typename Types, typename NodeId = std::uint64_t>
requires kythira::proxygen_future_default_transport_types<Types>
class proxygen_server {
public:
    using serializer_type = typename Types::serializer_type;
    using serializer_registry_type = typename Types::serializer_registry_type;
    using metrics_type = typename Types::metrics_type;
    using executor_type = typename Types::executor_type;
    template<typename T> using future_template = typename Types::template future_template<T>;
    using node_id_type = NodeId;

    proxygen_server(std::string bind_address, std::uint16_t bind_port,
                    proxygen_server_config config, metrics_type metrics,
                    std::shared_ptr<folly::IOThreadPoolExecutorBase> io_executor = nullptr);
    ~proxygen_server();

    proxygen_server(const proxygen_server&) = delete;
    auto operator=(const proxygen_server&) -> proxygen_server& = delete;
    proxygen_server(proxygen_server&&) = delete;
    auto operator=(proxygen_server&&) -> proxygen_server& = delete;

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

    // Batched AppendEntries; see the client's note.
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
    [[nodiscard]] auto is_running() const -> bool;

    /// @brief Applies fresh TLS material to a *new*
    ///     `wangle::SSLContextConfig`, via
    ///     `proxygen::HTTPServer::updateTLSCredentials()`, without closing
    ///     the listener or dropping established connections (Property 7).
    auto reload_tls_material() -> void;
    auto enable_auto_reload(std::chrono::seconds poll_interval) -> void;
    auto disable_auto_reload() -> void;

    /// @brief Routes one parsed request to the matching registered
    ///     handler, serializes the response, and reports the HTTP status
    ///     to use. Public (not `private` + `friend`) for the same reason
    ///     `boost_beast_server::dispatch` is -- reached from
    ///     `proxygen_detail`'s `RequestHandler` implementation, a
    ///     free-standing class rather than a nested template whose second
    ///     parameter would otherwise vary independently of `Types`.
    ///
    ///     Takes the request's declared media type and its parsed `Accept`
    ///     list, and reports back the media type it actually encoded in. The
    ///     `RequestHandler` reads the headers (it owns the `HTTPMessage`) but
    ///     does not hold the registry, so header mechanics stay there and
    ///     negotiation policy stays here -- the same split
    ///     `boost_beast_server::dispatch` uses.
    ///
    ///     `response_media_type` is set on every path, including the error
    ///     ones, so the caller never has to decide what to label a body it did
    ///     not produce. Error bodies are plain text and say so.
    auto dispatch(std::string_view target, const std::vector<std::byte>& body,
                  const std::string& request_media_type, const std::vector<std::string>& accepted,
                  std::string& response_body, unsigned& status_code,
                  std::string& response_media_type) -> void;

    /// @brief The media type used when a peer declares none.
    ///
    /// A negotiating server has no single "success content type" -- it has
    /// whichever one this exchange settled on -- so the `RequestHandler` learns
    /// that from `dispatch` and asks for this one only to fill in for an absent
    /// request `Content-Type` (Requirement 4.1, 4.2).
    [[nodiscard]] auto default_media_type() const -> std::string;

    /// @brief This server's `Accept-Post` value -- every request media type it
    ///     can decode, in preference order -- or empty if it has none.
    ///
    /// Read by the `RequestHandler` when `dispatch` returns 415, so the peer's
    /// retry can converge in one round trip (W3C LDP 1.0 §7.1). Exposed here
    /// rather than returned from `dispatch` as an eighth out-parameter because
    /// the existing split puts negotiation *policy* in `dispatch` and header
    /// *mechanics* in the handler that owns the `HTTPMessage`, and an
    /// `Accept-Post` header is mechanics.
    [[nodiscard]] auto accept_post_header() const -> std::string;

    /// @brief Bracket a request's lifetime for `stop()`'s drain (Property
    ///     8) -- mirrors `boost_beast_server::register_session`/
    ///     `session_finished` exactly, adapted to Proxygen's
    ///     `RequestHandler`-per-request granularity rather than
    ///     Beast's whole-connection-session granularity (Proxygen's own
    ///     `HTTPServer` already owns the accept loop and per-connection
    ///     acceptor bookkeeping, so this feature's own drain only needs to
    ///     track requests actually in flight, not connections).
    auto register_request() -> std::size_t;
    auto request_finished(std::size_t request_id) -> void;

    /// @brief `max_request_body_size`, read by each request's handler.
    [[nodiscard]] auto max_request_body_size() const -> std::size_t {
        return _config.max_request_body_size;
    }

    /// @brief Counts a request refused with 413
    ///     (`proxygen_http.server.request_too_large`).
    auto note_request_too_large() -> void;

    /// @brief Connections held open right now. For tests and diagnostics.
    [[nodiscard]] auto live_connections() const -> std::size_t { return _gate->live(); }

private:
    std::string _bind_address;
    std::uint16_t _bind_port;
    proxygen_server_config _config;
    metrics_type _metrics;
    serializer_type _serializer;
    /// Decode and encode both route through here, so this server can answer a
    /// peer in a format it did not itself choose.
    serializer_registry_type _registry;
    std::shared_ptr<folly::IOThreadPoolExecutorBase> _io_executor;
    /// `max_concurrent_connections`, shared by every listener. A
    /// `shared_ptr` because each live session's slot keeps it alive.
    std::shared_ptr<http_detail::connection_gate> _gate;
    /// Hands out and takes back `_gate` slots as sessions come and go.
    /// Sessions hold it by raw pointer, so it is declared before
    /// `_http_server` and therefore destroyed after it (and its sessions).
    std::unique_ptr<proxygen::HTTPSessionBase::InfoCallback> _session_limiter;
    std::unique_ptr<proxygen::HTTPServer> _http_server;
    std::thread _server_thread;
    std::mutex _start_mutex;
    std::condition_variable _start_cv;
    bool _start_signaled{false};
    std::exception_ptr _start_error;
    std::atomic<bool> _running{false};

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

    std::mutex _requests_mutex;
    std::size_t _live_requests{0};
    std::size_t _next_request_id{0};
    std::mutex _drain_mutex;
    std::condition_variable _drain_cv;

    std::mutex _mutex;
    std::jthread _auto_reload_thread;
    std::optional<file_stamp> _last_reloaded_cert_stamp;

    auto validate_certificate_files() const -> void;
    auto build_ssl_context_config() -> wangle::SSLContextConfig;
};

}  // namespace kythira
