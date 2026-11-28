// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file tls_tcp_rpc.hpp
/// @brief Mutual-TLS-wrapped Raft RPC transport (`.kiro/specs/ca-cluster-rpc-mtls/`).
///
/// `tls_tcp_rpc_client`/`tls_tcp_rpc_server` satisfy the same
/// `kythira::network_client`/`network_server` concepts as `tcp_rpc_client`/
/// `tcp_rpc_server` (`tcp_rpc.hpp`, untouched by this file) and reuse that
/// header's wire framing (`[4-byte big-endian length][JSON payload]`),
/// `json_rpc_serializer`, and raw-socket connect/accept helpers — the only
/// thing that changes is what carries the framed bytes: an OpenSSL `SSL*`
/// per connection instead of a bare file descriptor.
///
/// Both classes are cheap-to-copy handles wrapping a `shared_ptr` to the
/// actual mutable transport state (`tls_detail::server_impl`/`client_impl`),
/// not move-only value types like `tcp_rpc_server`. This is deliberate, not
/// an arbitrary style choice: `kythira::node<Types>` stores its
/// `network_server_type`/`network_client_type` by value with no accessor
/// back to it (`raft.hpp`), but `ca_cluster_node`'s maintenance thread
/// (Requirements 5-7) needs to call `reload_identity()`/
/// `reload_trust_policy()` on the EXACT transport instance `node<Types>` is
/// actually using to accept/dial connections — not a logically-equivalent
/// but distinct copy. Keeping an independent handle copy in `main()`
/// (constructed before the other copy is handed to `node_config`) and
/// calling reload methods on it reconfigures the same underlying transport,
/// since both handles share one `impl`.
///
/// Trust decisions are deliberately NOT made via OpenSSL's own certificate-
/// chain verification machinery at the TLS layer. Both classes set
/// `SSL_VERIFY_PEER` (server: `| SSL_VERIFY_FAIL_IF_NO_PEER_CERT`) with a
/// permissive verify callback (`raft::testing::accept_any_peer_certificate`,
/// already used the same way by `ca_cluster_node`'s client-facing
/// `/v1/certificates/renew` route) that lets any *presented* certificate
/// through the handshake — `SSL_VERIFY_FAIL_IF_NO_PEER_CERT` alone already
/// rejects an *absent* one. The real decision — does this presented
/// certificate satisfy the currently active `tls_rpc_trust_policy`? — runs
/// immediately after the handshake, before any framed RPC payload is sent or
/// read, and is a plain in-process comparison (fingerprint match or
/// `X509_verify_cert` against a specific root), not something baked into a
/// per-connection `SSL_CTX*`. This is what makes `reload_trust_policy()` a
/// trivial member swap rather than an `SSL_CTX` reconfiguration: the
/// dual-trust window (`tls_rpc_trust_policy::either`) and cutover
/// (narrowing back to one accepted credential) are just different values of
/// one struct, read fresh on every new connection.
///
/// Compiled only when `KYTHIRA_HAS_OPENSSL` is defined (root
/// `CMakeLists.txt`, set on the `certificate_authority` target) — this file
/// cannot function without OpenSSL, unlike `ca_http_helpers.hpp`'s optional-
/// TLS degradation. `cert_chains_to_root()`/`accept_any_peer_certificate()`
/// (`ca_http_helpers.hpp`) and `sha256_fingerprint_hex_bare()`
/// (`ca_bootstrap_client.hpp`) are reused rather than reimplemented
/// (Requirement 1.5) — both are already unconditionally relied upon by
/// `cmd/ca_cluster_node/main.cpp` today under the same
/// `CPPHTTPLIB_OPENSSL_SUPPORT`/`KYTHIRA_HAS_OPENSSL` coupling this file
/// inherits.

#ifdef KYTHIRA_HAS_OPENSSL

#include <raft/ca_bootstrap_client.hpp>
#include <raft/ca_http_helpers.hpp>
#include <raft/exceptions.hpp>
#include <raft/executor_default.hpp>
#include <raft/fault_injection.hpp>
#include <raft/future_default.hpp>
#include <raft/json_serializer.hpp>
#include <raft/network.hpp>
#include <raft/tcp_rpc.hpp>
#include <raft/types.hpp>

#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#include <arpa/inet.h>
#include <unistd.h>

#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstdint>
#include <cstring>
#include <memory>
#include <mutex>
#include <map>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <thread>
#include <variant>
#include <vector>

namespace kythira {

// ── tls_rpc_trust_policy / tls_tcp_rpc_config (Requirement 1.3, 6) ─────────

/// Represents the set of credentials an RPC transport currently accepts from
/// a peer as a first-class value — the dual-trust window (Requirement 6.1)
/// is `either(fingerprint, root_pem)`, not a separate boolean-flag code
/// path; cutover (Requirement 6.2) is just replacing that value with
/// `ca_root_only(root_pem)`.
///
/// `NodeId` is the type peers are named by. A peer name is the reserved SAN
/// `raft::testing::peer_identity_name` gives for that type: a DNS SAN
/// ("ca-cluster-node-<n>") for a numeric id, a URI SAN
/// ("urn:kythira:node:<canonical text>") for a textual one
/// (`.kiro/specs/cloud-composite-node-ids/` Requirement 12.2). Only that
/// kind of SAN is ever matched, so a certificate carrying the right text as
/// the other kind is not a peer.
template<typename NodeId = std::uint64_t> struct basic_tls_rpc_trust_policy {
    using node_id_type = NodeId;

    std::optional<std::string> bootstrap_fingerprint_hex;  // Requirement 2.2
    std::optional<std::string> ca_root_pem;                // Requirement 6.2
    // When set, a certificate accepted via `ca_root_pem` must ALSO carry a
    // peer name (see above) from this set. Chaining to the root alone is not enough when
    // that root also signs ordinary client/service certificates (as
    // ca_cluster_node's does): without this, any certificate the CA ever
    // issued — to any API client — was a full Raft peer, able to send
    // InstallSnapshot/AppendEntries. ca_cluster_node fills it with the
    // reserved per-node peer names ("ca-cluster-node-<id>"), which only an
    // authenticated peer enrollment can obtain.
    std::optional<std::set<std::string>> required_peer_names;
    // When set, each peer name maps to the Raft node id it identifies, and a
    // CA-chained peer is bound to that id: the server drops any RPC whose
    // claimed sender (leader_id / candidate_id) is a different node, and the
    // client refuses a server that is not the node it dialled. Without this,
    // any one node's certificate could speak for every other node (forge a
    // leader's AppendEntries/InstallSnapshot, vote as someone else). The
    // shared bootstrap credential identifies no particular node, so a
    // connection accepted through it is not bound.
    std::optional<std::map<std::string, NodeId>> peer_node_ids;
    // Serials of CA-issued certificates that must no longer be accepted
    // through `ca_root_pem` (revoked peer identities). Chaining to the root
    // says nothing about revocation; without this, a revoked or leaked peer
    // certificate stayed a full Raft peer until it expired.
    std::set<std::uint64_t> revoked_serials;

    // false for a null `presented` (no certificate at all — server-side
    // SSL_VERIFY_FAIL_IF_NO_PEER_CERT already rejects this case at the TLS
    // layer, but the client-side connect path has no equivalent flag, so
    // this function is the single place both sides ultimately agree an
    // absent certificate is never acceptable). `untrusted` is the chain the
    // peer sent (SSL_get_peer_cert_chain): a peer certificate issued by an
    // intermediate CA verifies only through it (az-cold-start Requirement
    // 3.4, peer identities from the bootstrap intermediate).
    [[nodiscard]] auto accepts(X509* presented, STACK_OF(X509) * untrusted = nullptr) const
        -> bool {
        if (presented == nullptr) {
            return false;
        }
        if (bootstrap_fingerprint_hex.has_value()) {
            std::string observed;
            try {
                observed =
                    raft::testing::ca_bootstrap_detail::sha256_fingerprint_hex_bare(presented);
            } catch (const std::exception&) {
                observed.clear();
            }
            if (!observed.empty() && observed == *bootstrap_fingerprint_hex) {
                return true;
            }
        }
        if (ca_root_pem.has_value() &&
            raft::testing::cert_chains_to_root(presented, *ca_root_pem, untrusted)) {
            if (is_revoked(presented)) {
                return false;
            }
            return !required_peer_names.has_value() ||
                   raft::testing::cert_has_peer_name_in<NodeId>(presented, *required_peer_names);
        }
        return false;
    }

    /// Whether `presented`'s serial is in `revoked_serials`. A serial that is
    /// not a 64-bit value (this CA never issues one) counts as revoked while
    /// any revocation is in force, so it cannot dodge the check.
    [[nodiscard]] auto is_revoked(X509* presented) const -> bool {
        if (revoked_serials.empty()) {
            return false;
        }
        auto serial = raft::testing::cert_serial_u64(presented);
        return !serial.has_value() || revoked_serials.contains(*serial);
    }

    /// The Raft node id `presented` authenticates as, if it was accepted
    /// through the CA path and carries exactly one mapped peer name;
    /// std::nullopt when unbound (bootstrap credential, no map, or an
    /// ambiguous certificate naming several nodes — which is then refused
    /// by `binds()`).
    [[nodiscard]] auto authenticated_node_id(X509* presented,
                                             STACK_OF(X509) * untrusted = nullptr) const
        -> std::optional<NodeId> {
        if (presented == nullptr || !peer_node_ids.has_value() || !ca_root_pem.has_value() ||
            !raft::testing::cert_chains_to_root(presented, *ca_root_pem, untrusted) ||
            is_revoked(presented)) {
            return std::nullopt;
        }
        std::optional<NodeId> found;
        for (const auto& [name, id] : *peer_node_ids) {
            if (raft::testing::cert_has_peer_name_in<NodeId>(presented, {name})) {
                if (found.has_value() && *found != id) {
                    return std::nullopt;
                }
                found = id;
            }
        }
        return found;
    }

    /// Whether a connection presenting `presented` may act as node
    /// `claimed`: always true when this policy binds no identities or the
    /// certificate was accepted through the bootstrap fingerprint; otherwise
    /// the certificate must authenticate exactly as `claimed`.
    [[nodiscard]] auto binds(X509* presented, const NodeId& claimed,
                             STACK_OF(X509) * untrusted = nullptr) const -> bool {
        if (!peer_node_ids.has_value()) {
            return true;
        }
        if (auto id = authenticated_node_id(presented, untrusted)) {
            return *id == claimed;
        }
        // Not bound through the CA path: acceptable only if the certificate
        // was let in by the (identity-less) bootstrap fingerprint.
        if (bootstrap_fingerprint_hex.has_value() && presented != nullptr) {
            try {
                return raft::testing::ca_bootstrap_detail::sha256_fingerprint_hex_bare(presented) ==
                       *bootstrap_fingerprint_hex;
            } catch (const std::exception&) {
                return false;
            }
        }
        return false;
    }

    /// Returns a copy that requires CA-chained certificates to carry one of
    /// `ids`' names, and binds each such certificate to its node id (see
    /// `peer_node_ids`).
    [[nodiscard]] auto binding_peer_node_ids(std::map<std::string, NodeId> ids) const
        -> basic_tls_rpc_trust_policy {
        auto copy = *this;
        std::set<std::string> names;
        for (const auto& [name, id] : ids) {
            names.insert(name);
        }
        copy.required_peer_names = std::move(names);
        copy.peer_node_ids = std::move(ids);
        return copy;
    }

    /// Returns a copy that refuses CA-chained certificates with any of
    /// `serials` (see `revoked_serials`).
    [[nodiscard]] auto revoking_serials(std::set<std::uint64_t> serials) const
        -> basic_tls_rpc_trust_policy {
        auto copy = *this;
        copy.revoked_serials = std::move(serials);
        return copy;
    }

    /// Returns a copy that additionally requires CA-chained certificates to
    /// carry one of `names` as a peer name (see `required_peer_names`).
    [[nodiscard]] auto requiring_peer_names(std::set<std::string> names) const
        -> basic_tls_rpc_trust_policy {
        auto copy = *this;
        copy.required_peer_names = std::move(names);
        return copy;
    }
};

using tls_rpc_trust_policy = basic_tls_rpc_trust_policy<>;

template<typename NodeId = std::uint64_t>
[[nodiscard]] auto pinned_fingerprint(std::string hex) -> basic_tls_rpc_trust_policy<NodeId> {
    return basic_tls_rpc_trust_policy<NodeId>{
        std::move(hex), std::nullopt, std::nullopt, std::nullopt, {}};
}

template<typename NodeId = std::uint64_t>
[[nodiscard]] auto ca_root_only(std::string root_pem) -> basic_tls_rpc_trust_policy<NodeId> {
    return basic_tls_rpc_trust_policy<NodeId>{
        std::nullopt, std::move(root_pem), std::nullopt, std::nullopt, {}};
}

template<typename NodeId = std::uint64_t>
[[nodiscard]] auto either(std::string hex, std::string root_pem)
    -> basic_tls_rpc_trust_policy<NodeId> {
    return basic_tls_rpc_trust_policy<NodeId>{
        std::move(hex), std::move(root_pem), std::nullopt, std::nullopt, {}};
}

template<typename NodeId = std::uint64_t> struct basic_tls_tcp_rpc_config {
    std::string cert_path;  // this node's currently presented identity
    std::string key_path;
    basic_tls_rpc_trust_policy<NodeId> trust_policy;
    // Server only: connection caps and the request/reply deadlines, which
    // bound the TLS handshake too. tls_tcp_rpc_client ignores it.
    tcp_server_limits server_limits{};
};

using tls_tcp_rpc_config = basic_tls_tcp_rpc_config<>;

namespace tls_detail {

// SSL_read/SSL_write analogues of tcp_detail::read_all/write_all — same
// wire framing, over an SSL* instead of a raw fd.

inline auto write_all(SSL* ssl, const void* buf, std::size_t n) -> bool {
    const auto* p = static_cast<const char*>(buf);
    while (n > 0) {
        int w = SSL_write(ssl, p, static_cast<int>(n));
        if (w <= 0) {
            return false;
        }
        p += w;
        n -= static_cast<std::size_t>(w);
    }
    return true;
}

inline auto read_all(SSL* ssl, void* buf, std::size_t n) -> bool {
    auto* p = static_cast<char*>(buf);
    while (n > 0) {
        int r = SSL_read(ssl, p, static_cast<int>(n));
        if (r <= 0) {
            return false;
        }
        p += r;
        n -= static_cast<std::size_t>(r);
    }
    return true;
}

inline auto frame_send(SSL* ssl, std::string_view payload) -> bool {
    auto len = htonl(static_cast<std::uint32_t>(payload.size()));
    return write_all(ssl, &len, 4) && write_all(ssl, payload.data(), payload.size());
}

inline auto frame_recv(SSL* ssl) -> std::optional<std::string> {
    std::uint32_t net_len{};
    if (!read_all(ssl, &net_len, 4)) {
        return std::nullopt;
    }
    std::uint32_t len = ntohl(net_len);
    if (len == 0 || len > tcp_detail::k_max_frame_bytes) {
        return std::nullopt;
    }
    return tcp_detail::read_frame_body(
        len, [ssl](char* dst, std::size_t n) { return read_all(ssl, dst, n); });
}

// SSL_write()/SSL_read() ultimately call send()/recv() on the underlying
// fd, which raise SIGPIPE (default disposition: process termination) when
// writing to a connection the peer has already closed — e.g. this side is
// mid-write to a peer that just closed the socket after its own
// post-handshake trust-policy check rejected the connection (Requirement
// 1.2). The write already fails cleanly via this file's own `if (w <= 0)
// return false;` checks; the process should not die over it. Ignoring
// SIGPIPE process-wide is the standard mitigation for exactly this
// scenario and is idempotent to call from multiple constructors.
inline auto ignore_sigpipe_once() -> void {
    static bool done = [] {
        std::signal(SIGPIPE, SIG_IGN);
        return true;
    }();
    (void)done;
}

// Loads `cert_path`/`key_path` into `ctx`, throwing std::runtime_error
// (naming both paths) on any failure — shared by server construction/
// reload_identity() and each client call's per-connection SSL_CTX* setup.
inline auto load_identity(SSL_CTX* ctx, const std::string& cert_path, const std::string& key_path,
                          const char* who) -> void {
    if (SSL_CTX_use_certificate_chain_file(ctx, cert_path.c_str()) != 1 ||
        SSL_CTX_use_PrivateKey_file(ctx, key_path.c_str(), SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_check_private_key(ctx) != 1) {
        throw std::runtime_error(std::string(who) + ": failed to load identity cert/key: " +
                                 cert_path + " / " + key_path);
    }
}

struct ssl_conn_guard {
    SSL* ssl;
    ~ssl_conn_guard() {
        if (ssl != nullptr) {
            SSL_shutdown(ssl);
            SSL_free(ssl);
        }
    }
};

struct x509_guard {
    X509* cert;
    ~x509_guard() {
        if (cert != nullptr) {
            X509_free(cert);
        }
    }
};

struct fd_guard {
    int fd;
    ~fd_guard() {
        if (fd >= 0) {
            ::close(fd);
        }
    }
};

// ── client_impl (Requirement 1.1, 1.2) ──────────────────────────────────────
//
// Same per-call-connect model as tcp_rpc_client: one TCP connection, one TLS
// handshake, one RPC, then closed. The SSL_CTX* itself, however, is a
// single long-lived object (constructed once, updated only by
// reload_identity()) rather than rebuilt per call: SSL_CTX_use_certificate_
// chain_file()/SSL_CTX_use_PrivateKey_file() read and parse the identity
// files from disk every time they're called, and doing that on every
// single RPC — at this project's default 50ms heartbeat cadence, to
// potentially several peers — is disk I/O and X.509 parsing on the
// critical path of Raft's own liveness timers. A real 3-node cluster
// under ordinary CI host contention measurably could not sustain
// elections with per-call SSL_CTX construction (confirmed during this
// spec's implementation: heartbeats routinely missed their timeout,
// driving terms into the hundreds). Requirement 1.3's "reload" still holds
// exactly as documented — reload_identity() updates the *next* call's
// identity — it just does so by mutating the shared SSL_CTX* in place
// (mirroring tls_tcp_rpc_server's own reload_identity()) instead of
// discarding and rebuilding one every time.
//
// Like tcp_rpc_client::call() (tcp_rpc.hpp), the actual connect/handshake/
// send/recv sequence runs on a private thread pool rather than inline on
// the calling thread — a node broadcasting RequestVote/AppendEntries to
// multiple peers in a loop (node<Types>::start_election(),
// replicate_to_followers()) needs to actually reach all of them
// concurrently; a peer that's gone away can otherwise stall every
// subsequent peer in that same broadcast round, since SO_SNDTIMEO/
// SO_RCVTIMEO don't bound connect()'s own blocking time on Linux. A
// private pool, not folly::getGlobalCPUExecutor(): the global CPU executor
// aborts unless folly::init() ran first, which plain Boost.Test unit
// tests exercising this class directly never do.
template<typename NodeId> class client_impl {
public:
    using serializer_t = json_rpc_serializer<std::vector<std::byte>>;
    using config_t = basic_tls_tcp_rpc_config<NodeId>;
    using policy_t = basic_tls_rpc_trust_policy<NodeId>;

    static constexpr std::size_t k_rpc_thread_pool_size = 8;

    // The same cap as tcp_rpc_client::k_max_inflight_per_endpoint, for the
    // same reason: a peer that has gone away holds a pool thread for up to
    // the RPC timeout per call (longer while its name fails to resolve), and
    // the leader keeps sending it a heartbeat every interval. Without a cap
    // those calls take the whole pool and RPCs to live peers queue behind
    // them until they time out, so a two-of-three majority stops committing.
    static constexpr std::size_t k_max_inflight_per_endpoint = 2;

    explicit client_impl(config_t config)
        : _config(config),
          _executor(std::make_shared<kythira::executor_default>(k_rpc_thread_pool_size)),
          _inflight(std::make_shared<tcp_detail::inflight_limiter>(k_max_inflight_per_endpoint)) {
        ignore_sigpipe_once();
        // Not a member initializer: kept next to the null check and the
        // cleanup that frees it if configuring the context throws.
        // NOLINTNEXTLINE(cppcoreguidelines-prefer-member-initializer)
        _ctx = SSL_CTX_new(TLS_client_method());
        if (_ctx == nullptr) {
            throw std::runtime_error("tls_tcp_rpc_client: SSL_CTX_new failed");
        }
        SSL_CTX_set_verify(_ctx, SSL_VERIFY_PEER, raft::testing::accept_any_peer_certificate);
        try {
            load_identity(_ctx, config.cert_path, config.key_path, "tls_tcp_rpc_client");
        } catch (...) {
            SSL_CTX_free(_ctx);
            _ctx = nullptr;
            throw;
        }
    }

    ~client_impl() {
        if (_ctx != nullptr) {
            SSL_CTX_free(_ctx);
        }
    }

    client_impl(const client_impl&) = delete;
    auto operator=(const client_impl&) -> client_impl& = delete;
    client_impl(client_impl&&) = delete;
    auto operator=(client_impl&&) -> client_impl& = delete;

    // See tcp_rpc_client::note_peer_seen.
    void note_peer_seen(const NodeId& id, const sockaddr_storage& from, socklen_t len) {
        tcp_detail::learn_peer_address(_peers, id, from, len);
    }

    void add_peer(NodeId id, std::string host, std::uint16_t port) {
        _peers.add_peer(std::move(id), std::move(host), port);
    }

    auto reload_identity(std::string cert_path, std::string key_path) -> void {
        std::lock_guard<std::mutex> lock(_ctx_mu);
        load_identity(_ctx, cert_path, key_path, "tls_tcp_rpc_client");
        _config.cert_path = std::move(cert_path);
        _config.key_path = std::move(key_path);
    }

    auto reload_trust_policy(policy_t policy) -> void {
        std::lock_guard<std::mutex> lock(_ctx_mu);
        _config.trust_policy = std::move(policy);
    }

    template<typename Resp, typename Deser>
    auto call(const NodeId& target, const std::vector<std::byte>& payload,
              std::chrono::milliseconds timeout, Deser deser) -> future_default<Resp> {
        auto peer = _peers.lookup(target);
        if (!peer) {
            return future_factory_default::makeExceptionalFuture<Resp>(std::make_exception_ptr(
                network_exception("tls_tcp_rpc_client: unknown peer " +
                                  node_id_traits<NodeId>::to_text(target))));
        }

        auto endpoint = peer->first + ':' + std::to_string(peer->second);
        if (!_inflight->try_acquire(endpoint)) {
            return future_factory_default::makeExceptionalFuture<Resp>(std::make_exception_ptr(
                network_exception("tls_tcp_rpc_client: too many RPCs in flight to " + endpoint)));
        }
        // Released by the dispatched task before it settles the call, or
        // here if the task never runs.
        struct slot {
            std::shared_ptr<tcp_detail::inflight_limiter> limiter;
            std::string endpoint;
            slot(std::shared_ptr<tcp_detail::inflight_limiter> l, std::string e)
                : limiter(std::move(l)), endpoint(std::move(e)) {}
            slot(slot&& o) noexcept
                : limiter(std::move(o.limiter)), endpoint(std::move(o.endpoint)) {}
            slot(const slot&) = delete;
            auto operator=(const slot&) -> slot& = delete;
            auto operator=(slot&&) -> slot& = delete;
            ~slot() { release(); }
            void release() {
                if (limiter) {
                    limiter->release(endpoint);
                    limiter.reset();
                }
            }
        };
        slot held{_inflight, std::move(endpoint)};

        // SSL_new() and the trust-policy snapshot stay synchronous, still
        // under _ctx_mu exactly as before — only the blocking network I/O
        // that follows (connect/handshake/send/recv) moves to the
        // background, since that's what a slow/dead peer stalls.
        SSL* raw_ssl = nullptr;
        policy_t policy_snapshot;
        {
            std::lock_guard<std::mutex> lock(_ctx_mu);
            raw_ssl = SSL_new(_ctx);
            policy_snapshot = _config.trust_policy;
        }
        if (raw_ssl == nullptr) {
            return future_factory_default::makeExceptionalFuture<Resp>(
                std::make_exception_ptr(network_exception("tls_tcp_rpc_client: SSL_new failed")));
        }

        promise_default<Resp> promise;
        auto future = promise.getFuture();

        std::string host = peer->first;
        std::uint16_t port = peer->second;

        _executor->submit([promise = std::move(promise), raw_ssl, host, port, payload, timeout,
                           policy_snapshot, deser, target, held = std::move(held)]() mutable {
            // The in-flight slot is released BEFORE the promise is settled,
            // as in tcp_rpc_client::call_endpoint: a caller whose .get() had
            // already returned could otherwise issue its next call while the
            // slot was still held and be refused with "too many RPCs in
            // flight".
            auto slot_for_this_call = std::move(held);
            auto outcome = [&]() -> std::variant<Resp, std::exception_ptr> {
                try {
                    // The socket's guard is declared first so that it is
                    // destroyed last: SSL_shutdown() in ssl_conn_guard writes
                    // a close_notify record to the fd, so the fd must still
                    // be open, and still this connection's, when it runs.
                    // The other way round closed the socket first and then
                    // wrote 24 bytes to whatever file another thread had
                    // just opened under the same number: it overwrote the
                    // start of iam_node's Raft log, which lost index 1 and
                    // stalled apply after a restart.
                    fd_guard fdg{-1};
                    ssl_conn_guard sslg{raw_ssl};

                    const int fd = tcp_detail::connect_to(host, port, timeout);
                    if (fd < 0) {
                        return std::make_exception_ptr(network_exception(
                            "tls_tcp_rpc_client: connect failed to " + host + ":" +
                            std::to_string(port) + ": " + std::strerror(errno)));
                    }
                    fdg.fd = fd;

                    SSL_set_fd(raw_ssl, fd);
                    if (SSL_connect(raw_ssl) != 1) {
                        return std::make_exception_ptr(network_exception(
                            "tls_tcp_rpc_client: TLS handshake failed connecting to " + host + ":" +
                            std::to_string(port)));
                    }

                    X509* presented = SSL_get1_peer_certificate(raw_ssl);
                    STACK_OF(X509)* chain = SSL_get_peer_cert_chain(raw_ssl);
                    // The server must also BE the node we dialled, not merely
                    // some cluster member (an on-path node answering for
                    // another).
                    bool trusted = policy_snapshot.accepts(presented, chain) &&
                                   policy_snapshot.binds(presented, target, chain);
                    if (presented != nullptr) {
                        X509_free(presented);
                    }
                    if (!trusted) {
                        return std::make_exception_ptr(network_exception(
                            "tls_tcp_rpc_client: peer certificate rejected by trust policy: " +
                            host + ":" + std::to_string(port)));
                    }

                    if (!frame_send(raw_ssl, tcp_detail::bytes_to_str(payload))) {
                        return std::make_exception_ptr(
                            network_exception("tls_tcp_rpc_client: send failed"));
                    }

                    auto resp = frame_recv(raw_ssl);
                    if (!resp) {
                        return std::make_exception_ptr(
                            network_exception("tls_tcp_rpc_client: recv failed"));
                    }
                    return deser(tcp_detail::str_to_bytes(*resp));
                } catch (...) {
                    return std::current_exception();
                }
            }();
            slot_for_this_call.release();

            if (auto* error = std::get_if<std::exception_ptr>(&outcome)) {
                promise.setException(*error);
            } else {
                promise.setValue(std::move(std::get<Resp>(outcome)));
            }
        });

        return future;
    }

private:
    tcp_detail::peer_registry<NodeId> _peers;
    SSL_CTX* _ctx{nullptr};
    std::mutex _ctx_mu;  // guards _ctx's loaded identity AND _config.trust_policy
    config_t _config;
    std::shared_ptr<kythira::executor_default> _executor;
    std::shared_ptr<tcp_detail::inflight_limiter> _inflight;
};

// ── server_impl (Requirement 1.1, 1.2) ──────────────────────────────────────
//
// Owns one long-lived SSL_CTX* (identity reloaded in place via
// reload_identity(), Requirement 1.3/6.2/7.2); the trust policy is re-read
// fresh from _config on every accepted connection, so reload_trust_policy()
// never touches the SSL_CTX* at all.
template<typename NodeId> class server_impl {
public:
    using rv_fn = std::function<request_vote_response<>(const request_vote_request<NodeId>&)>;
    using pv_fn =
        std::function<request_pre_vote_response<>(const request_pre_vote_request<NodeId>&)>;
    using tn_fn = std::function<timeout_now_response<>(const timeout_now_request<NodeId>&)>;
    using ae_fn = std::function<append_entries_response<>(const append_entries_request<NodeId>&)>;
    using is_fn =
        std::function<install_snapshot_response<>(const install_snapshot_request<NodeId>&)>;
    using fl_fn =
        std::function<fetch_log_entries_response<NodeId>(const fetch_log_entries_request<NodeId>&)>;
    // Called with the node an RPC comes from and the address it came from,
    // once the certificate has bound the connection to that node.
    using peer_seen_fn =
        std::function<void(const NodeId& node_id, const sockaddr_storage& from, socklen_t len)>;
    using serializer_t = json_rpc_serializer<std::vector<std::byte>>;
    using config_t = basic_tls_tcp_rpc_config<NodeId>;
    using policy_t = basic_tls_rpc_trust_policy<NodeId>;

    server_impl(std::uint16_t port, config_t config, std::vector<tcp_detail::bind_endpoint> binds)
        : _port(port),
          _binds(std::move(binds)),
          _conns(
              tcp_detail::connection_tracker::create(config.server_limits, "tls_tcp_rpc_server")),
          _config(std::move(config)) {
        ignore_sigpipe_once();
        // Not a member initializer; see client_impl.
        // NOLINTNEXTLINE(cppcoreguidelines-prefer-member-initializer)
        _ctx = SSL_CTX_new(TLS_server_method());
        if (_ctx == nullptr) {
            throw std::runtime_error("tls_tcp_rpc_server: SSL_CTX_new failed");
        }
        SSL_CTX_set_verify(_ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT,
                           raft::testing::accept_any_peer_certificate);
        try {
            load_identity(_ctx, _config.cert_path, _config.key_path, "tls_tcp_rpc_server");
        } catch (...) {
            SSL_CTX_free(_ctx);
            _ctx = nullptr;
            throw;
        }
    }

    ~server_impl() {
        stop();
        if (_ctx != nullptr) {
            SSL_CTX_free(_ctx);
        }
    }

    server_impl(const server_impl&) = delete;
    auto operator=(const server_impl&) -> server_impl& = delete;
    server_impl(server_impl&&) = delete;
    auto operator=(server_impl&&) -> server_impl& = delete;

    void register_request_vote_handler(rv_fn h) { _rv = std::move(h); }
    // Satisfies kythira::network_server_with_pre_vote (include/raft/network.hpp).
    void register_request_pre_vote_handler(pv_fn h) { _pv = std::move(h); }
    // Satisfies kythira::network_server_with_timeout_now (leadership transfer).
    void register_timeout_now_handler(tn_fn h) { _tn = std::move(h); }
    void register_append_entries_handler(ae_fn h) { _ae = std::move(h); }
    void register_install_snapshot_handler(is_fn h) { _is = std::move(h); }
    // Satisfies kythira::network_server_with_log_fetch (peer-to-peer catch-up).
    void register_fetch_log_entries_handler(fl_fn h) { _fl = std::move(h); }
    // See tcp_rpc_server::set_peer_seen_handler. Here the sender is the node
    // the connection's certificate binds it to, so the address is trusted.
    void set_peer_seen_handler(peer_seen_fn h) { _peer_seen = std::move(h); }

    void start() {
        if (_running.exchange(true)) {
            return;
        }
        std::lock_guard lock(_listen_mu);
        try {
            _listen_fds = tcp_detail::open_listeners(_binds, _port, "tls_tcp_rpc_server");
        } catch (...) {
            _running = false;
            throw;
        }
        _conns->start_reaper();
        for (int fd : _listen_fds) {
            _accept_threads.emplace_back([this, fd] {
                tcp_detail::run_accept_loop(
                    fd, _running, *_conns, _backoff,
                    [this](tcp_detail::connection_tracker::ticket t) {
                        std::thread(
                            [this](tcp_detail::connection_tracker::ticket t) {
                                handle(std::move(t));
                            },
                            std::move(t))
                            .detach();
                    });
            });
        }
    }

    // Same order as tcp_rpc_server::stop(): once this returns, no
    // connection thread touches this object (Requirement 5 of
    // .kiro/specs/tcp-rpc-server-hardening/).
    void stop() {
        if (!_running.exchange(false)) {
            return;
        }
        _backoff.wake();
        std::lock_guard lock(_listen_mu);
        for (int fd : _listen_fds) {
            ::shutdown(fd, SHUT_RDWR);
        }
        for (auto& t : _accept_threads) {
            if (t.joinable()) {
                t.join();
            }
        }
        _accept_threads.clear();
        for (int fd : _listen_fds) {
            ::close(fd);
        }
        _listen_fds.clear();
        _conns->shutdown_and_drain();
    }

    [[nodiscard]] bool is_running() const noexcept { return _running.load(); }

    [[nodiscard]] auto connection_stats() const -> tcp_server_connection_stats {
        return _conns->stats();
    }

    // Requirement 1.3/6.2/7.2: applied to the live SSL_CTX*, no listener
    // restart. Requirement 6.2's "already-established connections SHALL NOT
    // be forcibly dropped" holds structurally: reloading the certificate
    // chain/key on an SSL_CTX* only affects handshakes started afterward
    // (OpenSSL caches nothing about this change into already-completed SSL*
    // sessions).
    auto reload_identity(std::string cert_path, std::string key_path) -> void {
        std::lock_guard<std::mutex> lock(_ctx_mu);
        load_identity(_ctx, cert_path, key_path, "tls_tcp_rpc_server");
        _config.cert_path = std::move(cert_path);
        _config.key_path = std::move(key_path);
    }

    auto reload_trust_policy(policy_t policy) -> void {
        std::lock_guard<std::mutex> lock(_ctx_mu);
        _config.trust_policy = std::move(policy);
    }

private:
    using phase = tcp_detail::connection_tracker::phase;

    // Runs on the connection's own thread; `t` closes the socket and frees
    // its slot when this returns. The TLS handshake, the trust-policy check
    // and the request read all count against the request deadline, which the
    // tracker's reaper enforces by shutting the socket down, so a peer that
    // stalls mid-handshake or trickles bytes cannot hold this thread (see
    // .kiro/specs/tcp-rpc-server-hardening/).
    void handle(tcp_detail::connection_tracker::ticket t) {
        const int fd = t.fd();
        SSL* raw_ssl = nullptr;
        policy_t policy_snapshot;
        {
            std::lock_guard<std::mutex> lock(_ctx_mu);
            raw_ssl = SSL_new(_ctx);
            policy_snapshot = _config.trust_policy;
        }
        if (raw_ssl == nullptr) {
            return;
        }

        SSL_set_fd(raw_ssl, fd);
        if (SSL_accept(raw_ssl) != 1) {
            SSL_free(raw_ssl);
            return;
        }
        ssl_conn_guard guard{raw_ssl};

        // Requirement 1.2: reject before any RPC payload is exchanged if the
        // presented certificate fails the currently active trust policy —
        // SSL_VERIFY_FAIL_IF_NO_PEER_CERT already handled the "no
        // certificate at all" case during the handshake above.
        X509* presented = SSL_get1_peer_certificate(raw_ssl);
        // Owned by the connection, which outlives this handler.
        STACK_OF(X509)* chain = SSL_get_peer_cert_chain(raw_ssl);
        bool trusted = policy_snapshot.accepts(presented, chain);
        // Captured now, while the certificate is in hand: the node this
        // connection may speak for (see tls_rpc_trust_policy::binds).
        auto sender_ok = [&policy_snapshot, presented, chain](const NodeId& claimed) {
            return policy_snapshot.binds(presented, claimed, chain);
        };
        x509_guard presented_guard{presented};
        if (!trusted) {
            return;
        }

        auto data = frame_recv(raw_ssl);
        if (!data.has_value()) {
            return;
        }
        t.enter(phase::handler);

        std::string type = tcp_detail::extract_type_field(*data);
        auto bytes = tcp_detail::str_to_bytes(*data);
        try {
            std::vector<std::byte> resp;
            // Each RPC is dropped unless its claimed sender is the node this
            // connection authenticated as.
            if (type == "request_vote_request" && _rv) {
                auto req = _ser.template deserialize_request_vote_request<NodeId>(bytes);
                if (!sender_ok(req.candidate_id())) {
                    return;
                }
                peer_seen(req.candidate_id(), fd);
                resp = _ser.serialize(_rv(req));
            } else if (type == "request_pre_vote_request" && _pv) {
                auto req = _ser.template deserialize_request_pre_vote_request<NodeId>(bytes);
                if (!sender_ok(req.candidate_id())) {
                    return;
                }
                peer_seen(req.candidate_id(), fd);
                resp = _ser.serialize(_pv(req));
            } else if (type == "timeout_now_request" && _tn) {
                auto req = _ser.template deserialize_timeout_now_request<NodeId>(bytes);
                if (!sender_ok(req.leader_id())) {
                    return;
                }
                peer_seen(req.leader_id(), fd);
                resp = _ser.serialize(_tn(req));
            } else if (type == "append_entries_request" && _ae) {
                auto req = _ser.template deserialize_append_entries_request<NodeId>(bytes);
                if (!sender_ok(req.leader_id())) {
                    return;
                }
                peer_seen(req.leader_id(), fd);
                resp = _ser.serialize(_ae(req));
            } else if (type == "install_snapshot_request" && _is) {
                auto req = _ser.template deserialize_install_snapshot_request<NodeId>(bytes);
                if (!sender_ok(req.leader_id())) {
                    return;
                }
                peer_seen(req.leader_id(), fd);
                resp = _ser.serialize(_is(req));
            } else if (type == "fetch_log_entries_request" && _fl) {
                auto req = _ser.template deserialize_fetch_log_entries_request<NodeId>(bytes);
                if (!sender_ok(req.requester_id())) {
                    return;
                }
                peer_seen(req.requester_id(), fd);
                resp = _ser.serialize(_fl(req));
            } else {
                return;
            }
            t.enter(phase::reply);
            frame_send(raw_ssl, tcp_detail::bytes_to_str(resp));
        } catch (...) {
        }
    }

    void peer_seen(const NodeId& node_id, int fd) const {
        if (!_peer_seen) {
            return;
        }
        sockaddr_storage from{};
        socklen_t len = sizeof(from);
        if (::getpeername(fd, reinterpret_cast<sockaddr*>(&from), &len) == 0) {
            _peer_seen(node_id, from, len);
        }
    }

    std::uint16_t _port;
    std::vector<tcp_detail::bind_endpoint> _binds;
    std::mutex _listen_mu;  // guards _listen_fds/_accept_threads across start()/stop()
    std::vector<int> _listen_fds;
    std::atomic<bool> _running{false};
    std::vector<std::thread> _accept_threads;
    tcp_detail::accept_backoff _backoff;
    std::shared_ptr<tcp_detail::connection_tracker> _conns;

    SSL_CTX* _ctx{nullptr};
    std::mutex _ctx_mu;  // guards _ctx's loaded identity AND _config
    config_t _config;

    rv_fn _rv;
    pv_fn _pv;
    tn_fn _tn;
    ae_fn _ae;
    is_fn _is;
    fl_fn _fl;
    peer_seen_fn _peer_seen;
    serializer_t _ser;
};

}  // namespace tls_detail

// ── tls_tcp_rpc_client / tls_tcp_rpc_server (public handles) ───────────────
//
// See this file's top-of-file comment for why these are copyable
// shared_ptr-backed handles rather than move-only value types.

//
// `NodeId` is the type peers are named by, as for basic_tcp_rpc_client; the
// trust policy binds certificates to ids of that type (see
// basic_tls_rpc_trust_policy). The unprefixed names are the numeric
// instantiations.

template<typename NodeId = std::uint64_t> class basic_tls_tcp_rpc_client {
public:
    using node_id_type = NodeId;
    using config_type = basic_tls_tcp_rpc_config<NodeId>;
    using trust_policy_type = basic_tls_rpc_trust_policy<NodeId>;

    explicit basic_tls_tcp_rpc_client(config_type config)
        : _impl(std::make_shared<tls_detail::client_impl<NodeId>>(std::move(config))) {}

    void add_peer(NodeId id, std::string host, std::uint16_t port) {
        _impl->add_peer(std::move(id), std::move(host), port);
    }

    void note_peer_seen(const NodeId& id, const sockaddr_storage& from, socklen_t len) {
        _impl->note_peer_seen(id, from, len);
    }

    // See tcp_rpc_client::peer_seen_handler(); shares the implementation, so
    // it outlives any copy of this handle.
    [[nodiscard]] auto peer_seen_handler() const
        -> std::function<void(const NodeId&, const sockaddr_storage&, socklen_t)> {
        return [impl = _impl](const NodeId& id, const sockaddr_storage& from, socklen_t len) {
            impl->note_peer_seen(id, from, len);
        };
    }

    auto reload_identity(std::string cert_path, std::string key_path) -> void {
        _impl->reload_identity(std::move(cert_path), std::move(key_path));
    }

    auto reload_trust_policy(trust_policy_type policy) -> void {
        _impl->reload_trust_policy(std::move(policy));
    }

    // Each Raft send evaluates the same raft/network/* failpoint the
    // simulator transport does (simulator_network.hpp), so a fault enabled
    // in chaos_node fails the send here rather than being accepted and
    // changing nothing. A no-op unless the binary is built with FIU_ENABLE.
    auto send_request_vote(const NodeId& target, const request_vote_request<NodeId>& req,
                           std::chrono::milliseconds timeout)
        -> future_default<request_vote_response<>> {
        fiu_do_on("raft/network/send_request_vote",
                  return future_factory_default::makeExceptionalFuture<request_vote_response<>>(
                      std::make_exception_ptr(network_exception("chaos: send_request_vote"))););
        return _impl->template call<request_vote_response<>>(
            target, _ser.serialize(req), timeout, [this](const std::vector<std::byte>& d) {
                return _ser.deserialize_request_vote_response(d);
            });
    }

    // Satisfies kythira::network_client_with_pre_vote (include/raft/network.hpp).
    auto send_request_pre_vote(const NodeId& target, const request_pre_vote_request<NodeId>& req,
                               std::chrono::milliseconds timeout)
        -> future_default<request_pre_vote_response<>> {
        fiu_do_on("raft/network/send_request_pre_vote",
                  return future_factory_default::makeExceptionalFuture<request_pre_vote_response<>>(
                      std::make_exception_ptr(network_exception("chaos: send_request_pre_vote"))););
        return _impl->template call<request_pre_vote_response<>>(
            target, _ser.serialize(req), timeout, [this](const std::vector<std::byte>& d) {
                return _ser.deserialize_request_pre_vote_response(d);
            });
    }

    // Satisfies kythira::network_client_with_timeout_now (leadership transfer,
    // Ongaro's dissertation §3.10).
    auto send_timeout_now(const NodeId& target, const timeout_now_request<NodeId>& req,
                          std::chrono::milliseconds timeout)
        -> future_default<timeout_now_response<>> {
        fiu_do_on("raft/network/send_timeout_now",
                  return future_factory_default::makeExceptionalFuture<timeout_now_response<>>(
                      std::make_exception_ptr(network_exception("chaos: send_timeout_now"))););
        return _impl->template call<timeout_now_response<>>(
            target, _ser.serialize(req), timeout, [this](const std::vector<std::byte>& d) {
                return _ser.deserialize_timeout_now_response(d);
            });
    }

    // Satisfies kythira::network_client_with_log_fetch
    // (`.kiro/specs/peer2peer-log-replication/` Requirement 5.2).
    auto send_fetch_log_entries(const NodeId& target, const fetch_log_entries_request<NodeId>& req,
                                std::chrono::milliseconds timeout)
        -> future_default<fetch_log_entries_response<NodeId>> {
        return _impl->template call<fetch_log_entries_response<NodeId>>(
            target, _ser.serialize(req), timeout, [this](const std::vector<std::byte>& d) {
                return _ser.template deserialize_fetch_log_entries_response<NodeId>(d);
            });
    }

    auto send_append_entries(const NodeId& target, const append_entries_request<NodeId>& req,
                             std::chrono::milliseconds timeout)
        -> future_default<append_entries_response<>> {
        fiu_do_on("raft/network/send_append_entries",
                  return future_factory_default::makeExceptionalFuture<append_entries_response<>>(
                      std::make_exception_ptr(network_exception("chaos: send_append_entries"))););
        return _impl->template call<append_entries_response<>>(
            target, _ser.serialize(req), timeout, [this](const std::vector<std::byte>& d) {
                return _ser.deserialize_append_entries_response(d);
            });
    }

    auto send_install_snapshot(const NodeId& target, const install_snapshot_request<NodeId>& req,
                               std::chrono::milliseconds timeout)
        -> future_default<install_snapshot_response<>> {
        fiu_do_on("raft/network/send_install_snapshot",
                  return future_factory_default::makeExceptionalFuture<install_snapshot_response<>>(
                      std::make_exception_ptr(network_exception("chaos: send_install_snapshot"))););
        return _impl->template call<install_snapshot_response<>>(
            target, _ser.serialize(req), timeout, [this](const std::vector<std::byte>& d) {
                return _ser.deserialize_install_snapshot_response(d);
            });
    }

private:
    std::shared_ptr<tls_detail::client_impl<NodeId>> _impl;
    json_rpc_serializer<std::vector<std::byte>> _ser;
};

template<typename NodeId = std::uint64_t> class basic_tls_tcp_rpc_server {
    using impl_t = tls_detail::server_impl<NodeId>;

public:
    using node_id_type = NodeId;
    using config_type = basic_tls_tcp_rpc_config<NodeId>;
    using trust_policy_type = basic_tls_rpc_trust_policy<NodeId>;

    basic_tls_tcp_rpc_server(std::uint16_t port, config_type config)
        : _impl(
              std::make_shared<impl_t>(port, std::move(config), tcp_detail::ipv4_any_endpoint())) {}

    // Listens on `bind_address` only instead of every IPv4 interface: an IPv4
    // or IPv6 literal, or a host name whose addresses all belong to this host
    // (see tcp_detail::resolve_bind_addresses). Throws std::invalid_argument
    // otherwise.
    basic_tls_tcp_rpc_server(std::uint16_t port, config_type config,
                             const std::string& bind_address)
        : _impl(std::make_shared<impl_t>(
              port, std::move(config),
              tcp_detail::resolve_bind_addresses(bind_address, "tls_tcp_rpc_server"))) {}

    void register_request_vote_handler(typename impl_t::rv_fn h) {
        _impl->register_request_vote_handler(std::move(h));
    }
    void set_peer_seen_handler(typename impl_t::peer_seen_fn h) {
        _impl->set_peer_seen_handler(std::move(h));
    }
    void register_request_pre_vote_handler(typename impl_t::pv_fn h) {
        _impl->register_request_pre_vote_handler(std::move(h));
    }
    // Satisfies kythira::network_server_with_timeout_now (leadership transfer,
    // Ongaro's dissertation §3.10).
    void register_timeout_now_handler(typename impl_t::tn_fn h) {
        _impl->register_timeout_now_handler(std::move(h));
    }
    void register_append_entries_handler(typename impl_t::ae_fn h) {
        _impl->register_append_entries_handler(std::move(h));
    }
    void register_install_snapshot_handler(typename impl_t::is_fn h) {
        _impl->register_install_snapshot_handler(std::move(h));
    }
    // Satisfies kythira::network_server_with_log_fetch (peer-to-peer catch-up).
    void register_fetch_log_entries_handler(typename impl_t::fl_fn h) {
        _impl->register_fetch_log_entries_handler(std::move(h));
    }

    void start() { _impl->start(); }
    void stop() { _impl->stop(); }
    [[nodiscard]] bool is_running() const noexcept { return _impl->is_running(); }
    [[nodiscard]] auto connection_stats() const -> tcp_server_connection_stats {
        return _impl->connection_stats();
    }

    auto reload_identity(std::string cert_path, std::string key_path) -> void {
        _impl->reload_identity(std::move(cert_path), std::move(key_path));
    }

    auto reload_trust_policy(trust_policy_type policy) -> void {
        _impl->reload_trust_policy(std::move(policy));
    }

private:
    std::shared_ptr<impl_t> _impl;
};

using tls_tcp_rpc_client = basic_tls_tcp_rpc_client<>;
using tls_tcp_rpc_server = basic_tls_tcp_rpc_server<>;

// ── Concept assertions ────────────────────────────────────────────────────

static_assert(kythira::network_client<tls_tcp_rpc_client>,
              "tls_tcp_rpc_client must satisfy network_client");
static_assert(kythira::network_server<tls_tcp_rpc_server>,
              "tls_tcp_rpc_server must satisfy network_server");
static_assert(kythira::network_client_with_pre_vote<tls_tcp_rpc_client>,
              "tls_tcp_rpc_client must satisfy network_client_with_pre_vote");
static_assert(kythira::network_server_with_pre_vote<tls_tcp_rpc_server>,
              "tls_tcp_rpc_server must satisfy network_server_with_pre_vote");

// The optional leadership-transfer extension (Ongaro's dissertation §3.10),
// without which the multi-Raft placement driver's `transfer_leader` operator
// and `scatter` are unavailable on this transport.
static_assert(kythira::network_client_with_timeout_now<tls_tcp_rpc_client>,
              "tls_tcp_rpc_client must satisfy network_client_with_timeout_now");
static_assert(kythira::network_server_with_timeout_now<tls_tcp_rpc_server>,
              "tls_tcp_rpc_server must satisfy network_server_with_timeout_now");

// The optional peer-to-peer catch-up extension. The server drops a fetch whose
// requester_id is not the node this connection authenticated as, like every
// other RPC here.
static_assert(kythira::network_client_with_log_fetch<tls_tcp_rpc_client>,
              "tls_tcp_rpc_client must satisfy network_client_with_log_fetch");
static_assert(kythira::network_server_with_log_fetch<tls_tcp_rpc_server>,
              "tls_tcp_rpc_server must satisfy network_server_with_log_fetch");

// Textual node ids (`.kiro/specs/cloud-composite-node-ids/` task 6.2): the
// same concepts, checked against `std::string` targets.
static_assert(kythira::network_client<basic_tls_tcp_rpc_client<std::string>, std::string>);
static_assert(kythira::network_server<basic_tls_tcp_rpc_server<std::string>, std::string>);
static_assert(
    kythira::network_client_with_pre_vote<basic_tls_tcp_rpc_client<std::string>, std::string>);
static_assert(
    kythira::network_server_with_pre_vote<basic_tls_tcp_rpc_server<std::string>, std::string>);
static_assert(
    kythira::network_client_with_timeout_now<basic_tls_tcp_rpc_client<std::string>, std::string>);
static_assert(
    kythira::network_server_with_timeout_now<basic_tls_tcp_rpc_server<std::string>, std::string>);
static_assert(
    kythira::network_client_with_log_fetch<basic_tls_tcp_rpc_client<std::string>, std::string>);
static_assert(
    kythira::network_server_with_log_fetch<basic_tls_tcp_rpc_server<std::string>, std::string>);

}  // namespace kythira

#endif  // KYTHIRA_HAS_OPENSSL
