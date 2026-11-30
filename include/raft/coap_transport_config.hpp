// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// The CoAP transport's *library-neutral* configuration and message-tracking
// types, shared by every CoAP backend.
//
// WHY THIS FILE EXISTS
// --------------------
// These declarations used to live in coap_transport.hpp, which includes
// <coap3/coap.h> whenever LIBCOAP_AVAILABLE is defined. That is fine for the
// libcoap-backed coap_client/coap_server, but it makes the header unusable
// from the libnyoci-backed backend (coap_transport_libnyoci_impl.hpp): the two
// C libraries' headers cannot coexist in one translation unit. libcoap spells
// the option numbers as object-like macros (`#define COAP_OPTION_IF_MATCH 1`)
// while libnyoci spells them as enumerators (`COAP_OPTION_IF_MATCH = 1,`), so
// including libcoap first macro-expands the middle of libnyoci's enum into
// `1 = 1,` and the parse dies. There is no include order that fixes it.
//
// So anything both backends need — the config structs a caller fills in, and
// the promise-bridging record a pending request is tracked by — lives here,
// free of any libcoap type, and coap_transport.hpp includes it. That keeps one
// definition of coap_client_config/coap_server_config across backends, which
// is the point: a caller must be able to hand the same config to either one
// (.kiro/specs/coap-transport-libnyoci/ Requirement 1).
//
// What deliberately did NOT move: block_transfer_state (it holds a
// coap_session_t*), coap_error_info (it is keyed by coap_pdu_code_t), and the
// *_transport_types bundles — all still in coap_transport.hpp, because they
// are either libcoap-shaped or of no interest to another backend.

#include <raft/coap_security.hpp>
// For edhoc_transport, named by both configs' edhoc_transport_factory. Also
// libcoap-free, so it does not compromise this header's neutrality.
#include <raft/coap_edhoc.hpp>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <functional>
#include <memory>
#include <string>
#include <vector>

namespace kythira {

/// Whether one RPC's request travels as CoAP CON or follows the client's
/// configuration. Raft retries most RPCs itself, so most may follow
/// `coap_client_config::use_confirmable_messages`; two must not.
/// InstallSnapshot is large and rare with no cheap retry above it, and
/// TimeoutNow is one rare message whose loss costs a full election timeout
/// (.kiro/specs/coap-transport-multi-raft/ Requirements 3.4, 6.4).
enum class coap_message_reliability {
    per_config,
    always_confirmable,
};

/// Per-Raft-group OSCORE Security Contexts
/// (.kiro/specs/coap-transport-multi-raft/ Requirement 4, tasks 9-11).
///
/// Off by default, so OSCORE traffic is exactly what it was: one Security
/// Context per credential set, no `kid context` on the wire. On, every request
/// that names a Raft group (`request.group_id()`) is protected under a context
/// whose ID Context is `group_id || boot_nonce`, derived from the configured
/// credentials with one HKDF per group (raft/oscore_group_contexts.hpp). Each
/// group then has its own keys, Sender Sequence Number and 64-entry replay
/// window, so one busy group cannot push another's Partial IVs out of a shared
/// window, and a restart never reissues a Partial IV under a key it already
/// used.
struct coap_oscore_group_config {
    bool enabled{false};
    /// Server side, required when enabled: whether this node hosts a group. A
    /// `kid context` naming any other group is refused before any key is
    /// derived, so a stranger cannot make the server do HKDF work, or hold
    /// state, for groups that do not exist here (Requirement 4.8).
    std::function<bool(std::uint64_t)> hosts_group;
    /// Server side: live recipient contexts per peer credential, evicted least
    /// recently used first.
    std::size_t max_recipient_contexts_per_peer{4096};
    /// Server side: a recipient context unused this long is dropped, long
    /// enough that a peer restarting under a new boot nonce does not lose
    /// in-flight messages under its old one.
    std::chrono::seconds recipient_idle_ttl{std::chrono::minutes{10}};
    /// Client side: the boot nonce mixed into this node's ID Contexts. Empty
    /// means the process's own (oscore::process_boot_nonce()), which is right
    /// for one node per process. Several nodes in one process, as in tests,
    /// must each set their own: nodes sharing credentials and a boot nonce
    /// derive the same sender keys and would reuse nonces with each other.
    std::vector<std::byte> boot_nonce;
};

/// One OSCORE-protected request in flight on the libcoap backend: the context
/// that protected it and what verifying its response needs. Defined in
/// raft/coap_security_impl.hpp, which is the only header that may name the
/// OSCORE types alongside libcoap's.
struct oscore_exchange;

// Message tracking structures - using callbacks to work with generic future types
struct pending_message {
    std::string token;
    std::uint16_t message_id;
    std::chrono::steady_clock::time_point send_time;
    std::chrono::milliseconds timeout;
    /// When the caller's per-RPC timeout runs out: send time plus `timeout`,
    /// fixed at construction. Unlike `send_time` and `timeout`, which the
    /// retransmission bookkeeping rewrites, this never moves. `max()` when
    /// `timeout` is not positive or too large to add, meaning no deadline.
    std::chrono::steady_clock::time_point deadline;
    std::size_t retransmission_count{0};
    /// Takes the media type the response actually arrived in alongside the
    /// bytes, because only `handle_response` can see the PDU's Content-Format
    /// option and only this callback knows the `Response` type to decode into.
    /// Passing it explicitly keeps that one fact from becoming mutable state
    /// shared between the two (Requirement 6.4).
    std::function<void(std::vector<std::byte>, const std::string&)> resolve_callback;
    std::function<void(std::exception_ptr)> reject_callback;
    std::vector<std::byte> original_payload;
    std::string target_endpoint;
    std::string resource_path;
    bool is_confirmable{true};
    /// Set when the request went out OSCORE-protected; its response must then
    /// verify under the same context, and a plaintext success is refused.
    std::shared_ptr<oscore_exchange> oscore;

    pending_message(std::string tok, std::uint16_t msg_id, std::chrono::milliseconds to,
                    std::function<void(std::vector<std::byte>, const std::string&)> resolve_cb,
                    std::function<void(std::exception_ptr)> reject_cb,
                    std::vector<std::byte> payload, std::string endpoint, std::string path,
                    bool confirmable)
        : token(std::move(tok)),
          message_id(msg_id),
          send_time(std::chrono::steady_clock::now()),
          timeout(to),
          deadline(deadline_after(send_time, to)),
          resolve_callback(std::move(resolve_cb)),
          reject_callback(std::move(reject_cb)),
          original_payload(std::move(payload)),
          target_endpoint(std::move(endpoint)),
          resource_path(std::move(path)),
          is_confirmable(confirmable) {}

    static auto deadline_after(std::chrono::steady_clock::time_point start,
                               std::chrono::milliseconds span)
        -> std::chrono::steady_clock::time_point {
        constexpr auto never = std::chrono::steady_clock::time_point::max();
        if (span <= std::chrono::milliseconds::zero() ||
            span >= std::chrono::duration_cast<std::chrono::milliseconds>(never - start)) {
            return never;
        }
        return start + span;
    }
};

struct received_message_info {
    std::uint16_t message_id;
    std::chrono::steady_clock::time_point received_time;

    received_message_info(std::uint16_t msg_id)
        : message_id(msg_id), received_time(std::chrono::steady_clock::now()) {}
};

// How the libcoap client's I/O thread waits between passes
// (coap-client-event-driven-io spec, Requirement 6.1).
//  - automatic: readiness when libcoap exposes an epoll descriptor
//    (coap_context_get_coap_fd() >= 0), paced otherwise.
//  - readiness: wait in poll() on that descriptor and a wake eventfd;
//    construction fails if libcoap has no epoll descriptor.
//  - paced: drain, then sleep io_paced_interval -- the pre-spec loop plus the
//    drain. Forcing it is how the suite exercises the fallback on a build
//    that has epoll.
// Only the libcoap backend reads it; libnyoci and cantcoap have their own
// loops (Requirement 9.4).
enum class coap_io_wait_mode {
    automatic,
    readiness,
    paced
};

// Configuration structures
struct coap_client_config {
    bool enable_dtls{false};
    bool enable_block_transfer{true};
    std::size_t max_block_size{1024};
    std::size_t max_sessions{100};
    std::chrono::milliseconds session_timeout{30000};
    std::chrono::milliseconds ack_timeout{2000};
    std::chrono::milliseconds ack_random_factor_ms{1000};
    std::size_t max_retransmit{4};
    bool use_confirmable_messages{true};
    std::size_t max_retransmissions{4};
    std::chrono::milliseconds retransmission_timeout{2000};
    double exponential_backoff_factor{2.0};

    // DTLS configuration
    std::string cert_file;
    std::string key_file;
    std::string ca_file;
    std::string psk_identity;
    std::vector<std::byte> psk_key;
    bool verify_peer_cert{true};
    std::vector<std::string> cipher_suites;      // Allowed cipher suites for DTLS
    bool enable_session_resumption{true};        // Enable DTLS session resumption
    certificate_revocation_config revocation{};  // CRL checking of the server's cert

    // Multicast configuration
    bool enable_multicast{false};
    std::string multicast_address{"224.0.1.187"};
    std::uint16_t multicast_port{5683};

    // Performance optimization settings
    bool enable_session_reuse{true};
    bool enable_connection_pooling{true};
    std::size_t connection_pool_size{10};
    bool enable_concurrent_processing{true};
    std::size_t max_concurrent_requests{50};
    bool enable_memory_optimization{false};
    std::size_t memory_pool_size{1024 * 1024};      // 1MB
    std::size_t memory_pool_block_size{4096};       // 4KB blocks
    bool enable_periodic_pool_reset{false};         // Enable periodic memory pool reset
    std::chrono::seconds pool_reset_interval{300};  // Reset interval (5 minutes default)
    bool enable_serialization_caching{false};
    std::size_t serialization_cache_size{100};
    std::size_t max_cache_entries{100};
    std::chrono::milliseconds cache_ttl{60000};  // 1 minute
    bool enable_certificate_validation{true};

    // I/O thread wait and drain (coap-client-event-driven-io spec, design
    // §2 and §5). Tuning knobs with safe defaults, deliberately not Kconfig
    // symbols.
    coap_io_wait_mode io_wait_mode{coap_io_wait_mode::automatic};
    // coap_io_process(NO_WAIT) steps per pass at most. Each step reads one
    // datagram per ready socket, so this bounds one pass while leaving
    // plenty of headroom over the ~15 replies a 5 ms backlog held at the
    // multi-Raft matrix's rates.
    std::size_t io_drain_budget{64};
    // Longest readiness-mode wait when nothing is due. A safety net only:
    // libcoap's own timers and open multicast windows are already in the
    // timeout, so this mostly sets the idle wake rate (10/s).
    std::chrono::milliseconds io_max_wait{100};
    // Paced-mode sleep between passes; 5 ms is the pre-spec loop's pacing,
    // so paced mode is never slower than it was.
    std::chrono::milliseconds io_paced_interval{5};

    // Explicit channel-security mode (coap-transport-security spec). Left at
    // its default (mode == none), the legacy DTLS fields above continue to
    // drive behavior via translate_legacy_fields() (Requirement 8). Setting
    // security.mode explicitly selects one of the five coap_auth_mode
    // values without any field inference (Requirement 1.2).
    coap_security_config security{};

    // Required when security.mode == oscore and its oscore_credentials
    // have bootstrap_method == edhoc: constructs the edhoc_transport used
    // to carry EDHOC's messages to/from the peer (Requirement 5.2). Left
    // null, EDHOC bootstrap fails construction with
    // coap_credential_bootstrap_error (Requirement 5.4) rather than
    // guessing at a transport.
    std::function<std::unique_ptr<edhoc_transport>()> edhoc_transport_factory;

    // Per-group OSCORE contexts; see coap_oscore_group_config. Only `enabled`
    // matters on a client.
    coap_oscore_group_config oscore_groups{};
};

struct coap_server_config {
    bool enable_dtls{false};
    bool enable_block_transfer{true};
    std::size_t max_block_size{1024};
    std::size_t max_concurrent_sessions{100};
    std::chrono::milliseconds session_timeout{30000};
    // Largest request body accepted, after Block1 reassembly. The default fits
    // the largest InstallSnapshot chunk a node sends with default settings: a
    // full 1 MB `snapshot_chunk_size` plus a 1 MiB format-1 manifest, base64
    // in JSON, about 2.7 MB (file-install-snapshot Requirement 2.3). It was
    // 64 KiB, which refused any default snapshot chunk on every CoAP backend.
    // Worst-case reassembly memory is this times `max_concurrent_sessions`;
    // constrained deployments lower both, and `snapshot_chunk_size` with them.
    std::size_t max_request_size{4 * 1024 * 1024};
    // Most members a batched AppendEntries may carry. A larger batch is
    // answered 4.13 before any member reaches a group, and the sender resends
    // its members one by one (.kiro/specs/multi-raft-message-batching/
    // Requirement 5.4). Matches `batching_config::_max_messages`' default and
    // the HTTP servers' `max_append_entries_batch_members`.
    std::size_t max_append_entries_batch_members{256};
    // Bytes of sent replies the cantcoap server keeps so it can answer a
    // retransmitted request whose reply was lost (RFC 7252 Section 4.5). 0
    // disables replay. libcoap and libnyoci ignore this: they replay inside the
    // library. See .kiro/specs/coap-cantcoap-duplicate-replay/ for the sizing.
    std::size_t duplicate_reply_cache_bytes{16 * 1024 * 1024};

    // DTLS configuration
    std::string cert_file;
    std::string key_file;
    std::string ca_file;
    std::string psk_identity;
    std::vector<std::byte> psk_key;
    bool verify_peer_cert{true};
    std::vector<std::string> cipher_suites;      // Allowed cipher suites for DTLS
    bool enable_session_resumption{true};        // Enable DTLS session resumption
    certificate_revocation_config revocation{};  // CRL checking of client certs

    // Multicast configuration
    bool enable_multicast{false};
    std::string multicast_address{"224.0.1.187"};  // CoAP multicast address
    std::uint16_t multicast_port{5683};

    // Performance optimization settings
    bool enable_concurrent_processing{true};
    std::size_t max_concurrent_requests{100};
    bool enable_memory_optimization{false};
    std::size_t memory_pool_size{1024 * 1024};      // 1MB
    std::size_t memory_pool_block_size{4096};       // 4KB blocks
    bool enable_periodic_pool_reset{false};         // Enable periodic memory pool reset
    std::chrono::seconds pool_reset_interval{300};  // Reset interval (5 minutes default)
    bool enable_serialization_caching{false};
    std::size_t serialization_cache_size{100};

    // Explicit channel-security mode (coap-transport-security spec). See
    // coap_client_config::security for the same semantics.
    coap_security_config security{};

    // See coap_client_config::edhoc_transport_factory for the same
    // semantics (Requirement 5.2).
    std::function<std::unique_ptr<edhoc_transport>()> edhoc_transport_factory;

    // Per-group OSCORE contexts; see coap_oscore_group_config.
    coap_oscore_group_config oscore_groups{};
};

/// Retransmission tuned for Raft-rate traffic, where the consensus layer
/// retries on its own schedule and CON would duplicate it
/// (.kiro/specs/coap-transport-multi-raft/ Requirement 6).
///
/// Why it exists: Raft already re-sends AppendEntries every heartbeat, so a
/// confirmable heartbeat duplicates a reliability mechanism one layer up. And
/// the defaults' 2000 ms ACK timeout against a ~50 ms heartbeat and a
/// 150-300 ms election timeout leave the transport still retransmitting a
/// message the consensus layer abandoned several elections ago. So the profile
/// sends NON, and for the RPCs that stay CON (InstallSnapshot and TimeoutNow,
/// see coap_message_reliability) it retransmits twice from a 1 s ACK timeout
/// rather than four times from 2 s.
///
/// Opt-in, and never inferred: a deployment with few groups on a lossy link is
/// better served by the RFC 7252 defaults, which are unchanged, and "many
/// groups" and "reliable link" are independent facts the transport cannot
/// tell apart. Start from this and override fields as for any other config.
[[nodiscard]] inline auto raft_rate_profile() -> coap_client_config {
    coap_client_config config;
    config.use_confirmable_messages = false;
    // 1 s is the shortest ACK timeout libcoap accepts:
    // coap_session_set_ack_timeout() ignores a value whose integer part is 0
    // and keeps its 2 s default, so the 250 ms this profile first asked for
    // never reached the wire. With max_retransmit 2 the CON RPCs give up after
    // about 1 + 2 + 4 s (each scaled by libcoap's random factor), against
    // the defaults' 2 + 4 + 8 + 16 + 32 s.
    config.ack_timeout = std::chrono::milliseconds{1000};
    config.ack_random_factor_ms = std::chrono::milliseconds{125};
    config.max_retransmit = 2;
    config.retransmission_timeout = std::chrono::milliseconds{250};
    config.max_retransmissions = 2;
    return config;
}

// True for the security modes that put the channel itself under DTLS. The
// libcoap backend still keys its endpoints and sessions on the legacy
// enable_dtls flag, so it raises that flag for these modes itself; without
// that, a config that set only security.mode = dtls_psk ran in the clear,
// while cantcoap and libnyoci (which key on the mode) ran DTLS, and the two
// sides of a cross-backend pair never agreed.
[[nodiscard]] inline constexpr auto is_dtls_channel_mode(coap_auth_mode mode) -> bool {
    return mode == coap_auth_mode::dtls_psk || mode == coap_auth_mode::dtls_pki ||
           mode == coap_auth_mode::dtls_rpk;
}

// ── legacy field translation (coap-transport-security Requirement 8) ──────
// Reproduces today's setup_dtls_context() field-inference exactly when
// security.mode is left at its default (coap_auth_mode::none): cert_file
// populated selects dtls_pki, psk_identity populated selects dtls_psk,
// neither selects none. When security.mode is explicitly set, the legacy
// fields must be empty (Requirement 2.3) — populating both is rejected as a
// configuration error rather than guessed at.
//
// Lives here rather than in coap_security_impl.hpp (its original home)
// because it is a pure function of the config structs above and touches no
// libcoap type, and every CoAP backend has to reach the same verdict about a
// given config — including the ones that cannot include coap_security_impl.hpp
// at all. coap_security_impl.hpp still re-exports it by including this header.
template<typename LegacyConfig>
inline auto translate_legacy_fields(const LegacyConfig& cfg) -> coap_security_config {
    const bool legacy_pki = !cfg.cert_file.empty();
    const bool legacy_psk = !cfg.psk_identity.empty();

    if (cfg.security.mode != coap_auth_mode::none) {
        if (legacy_pki || legacy_psk) {
            throw coap_security_config_error(
                "both security.mode and legacy DTLS fields (cert_file/psk_identity) are "
                "set; populate only one");
        }
        // The legacy cipher_suites field would otherwise be dropped here
        // without a word, leaving the handshake on the backend's defaults.
        if (!cfg.cipher_suites.empty()) {
            throw coap_security_config_error(
                "cipher_suites is a legacy DTLS field and is ignored when security.mode is "
                "set; put the suites in pki_credentials::cipher_suites instead");
        }
        return cfg.security;
    }

    if (legacy_pki) {
        pki_credentials creds;
        creds.cert_file = cfg.cert_file;
        creds.key_file = cfg.key_file;
        creds.ca_file = cfg.ca_file;
        creds.verify_peer_cert = cfg.verify_peer_cert;
        creds.cipher_suites = cfg.cipher_suites;
        creds.revocation = cfg.revocation;
        return coap_security_config{coap_auth_mode::dtls_pki, creds, std::nullopt};
    }
    if (legacy_psk) {
        // DTLS-PSK runs on each backend's fixed PSK suite list (libcoap
        // offers no hook to change it on the server side), so a restriction
        // here could not be honoured everywhere. Refuse it rather than
        // silently negotiating something the operator ruled out.
        if (!cfg.cipher_suites.empty()) {
            throw coap_security_config_error(
                "cipher_suites applies only to certificate-based DTLS (cert_file / dtls_pki); "
                "it cannot be combined with psk_identity");
        }
        psk_credentials creds{cfg.psk_identity, cfg.psk_key};
        return coap_security_config{coap_auth_mode::dtls_psk, creds, std::nullopt};
    }
    return coap_security_config{coap_auth_mode::none, std::monostate{}, std::nullopt};
}

}  // namespace kythira
