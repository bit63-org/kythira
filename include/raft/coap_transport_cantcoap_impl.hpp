// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once
//
// Alternate CoAP backend: cantcoap (staropram/cantcoap).
// ---------------------------------------------------------------------------
// coap_cantcoap_client<Types> / coap_cantcoap_server<Types> are a *third*
// implementation of the same kythira::network_client / kythira::network_server
// concepts (include/raft/network.hpp) that the libcoap-backed
// coap_client/coap_server and the libnyoci-backed pair already satisfy. See
// .kiro/specs/coap-transport-cantcoap/ for the spec and
// doc/coap_library_alternatives.md for the three-way comparison.
//
// BUILD, DON'T BRIDGE
// -------------------
// This is the opposite end of the cost curve from the libnyoci backend.
// cantcoap is a CoAP *message codec* and nothing else: `CoapPDU` builds and
// parses one RFC 7252 message. There is no socket, no message layer, no
// retransmission, no duplicate detection, no block-wise state machine and no
// DTLS. All of that lives here.
//
// What keeps that honest is how much of it kythira already had. The socket and
// timer loop are genuinely new; everything above them is existing scaffolding
// wired together:
//
//   PDU encode/parse   cantcoap's CoapPDU
//   UDP socket + loop  new here (socket/recvfrom/sendto + a timer tick)
//   retransmit/dedup   pending_message, coap_exchange_table (which also keeps
//                      each sent reply, so the server answers a retransmitted
//                      request by replaying it, as RFC 7252 Section 4.5 asks)
//   block-wise         block_option (coap_block_option.hpp) + our own sequencing
//   OSCORE             oscore::security_context (raft/oscore.hpp)
//   EDHOC bootstrap    coap_edhoc_bootstrap.hpp over /.well-known/edhoc
//   DTLS               OpenSSL over our own socket (coap_cantcoap_dtls.hpp)
//
// So "own the stack" really means "own the socket and the timer, and wire up
// the pieces" -- not "reimplement CoAP".
//
// WHY THIS FILE DOES NOT INCLUDE raft/coap_transport.hpp
// ------------------------------------------------------
// The same reason the libnyoci backend cannot: libcoap spells the CoAP option
// numbers as object-like macros (`#define COAP_OPTION_IF_MATCH 1`) and cantcoap
// as enumerators (`COAP_OPTION_IF_MATCH=1,` inside class CoapPDU). Being
// class-scoped does not help -- macros substitute anywhere -- so including
// libcoap first rewrites the middle of cantcoap's enum into `1=1,`. Verified,
// not assumed. The shared, library-neutral declarations therefore come from
// raft/coap_transport_config.hpp.
//
// THREADING MODEL
// ---------------
// One UDP socket and one std::jthread per client and per server. The thread
// polls the socket with a bounded timeout, so the same loop that receives
// datagrams also drives retransmission and expiry -- no second timer thread and
// no lock ordering between them. Public methods only touch state under
// `_mutex`; everything else happens on the loop.
//
// Gating mirrors LIBCOAP_AVAILABLE: this file compiles to a stub unless
// CANTCOAP_AVAILABLE is defined, keeping its full concept surface either way so
// the conformance static_asserts hold in a build without cantcoap.
//
#include <raft/types.hpp>
#include <raft/composite_node_id.hpp>
#include <raft/network.hpp>
// coap_client_config / coap_server_config / pending_message /
// received_message_info / translate_legacy_fields(). NOT
// raft/coap_transport.hpp -- see above.
#include <raft/coap_transport_config.hpp>
#include <raft/transport_conformance_types.hpp>
#include <raft/coap_exchange_table.hpp>
#include <raft/coap_block_option.hpp>
#include <raft/coap_block1_assembly.hpp>
#include <raft/coap_cantcoap_dtls.hpp>
#include <raft/coap_edhoc_bootstrap.hpp>
#include <raft/coap_exceptions.hpp>
#include <raft/coap_security.hpp>
#include <raft/coap_ace_oauth.hpp>
#include <raft/coap_utils.hpp>
#include <raft/oscore.hpp>
#include <raft/peer_capability_cache.hpp>
#include <raft/serializer_registry.hpp>
#include <raft/future_default.hpp>
#include <concepts/future.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <random>
#include <stdexcept>
#include <stop_token>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_map>
#include <utility>
#include <variant>
#include <vector>

// The POSIX socket headers are included unconditionally, unlike <cantcoap.h>.
// This adapter supplies its own UDP socket, so `sockaddr_in6` and friends name
// the transport's own state rather than anything cantcoap declares — and
// `pending_exchange` below stores a `peer_address` whether or not the codec was
// found. Guarding these caused a build that has no cantcoap to compile only by
// accident, via a transitive include from folly; the stdexec future backend
// pulls in no folly and failed outright.
#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#ifdef CANTCOAP_AVAILABLE
#include <cantcoap.h>
#endif

namespace kythira {

// The CoAP resource each RPC is POSTed to. Identical to the paths the libcoap
// and libnyoci backends use, so all three interoperate on the wire.
inline constexpr const char* cantcoap_request_vote_path = "/raft/request_vote";
inline constexpr const char* cantcoap_append_entries_path = "/raft/append_entries";
inline constexpr const char* cantcoap_install_snapshot_path = "/raft/install_snapshot";
inline constexpr const char* cantcoap_timeout_now_path = "/raft/timeout_now";
inline constexpr const char* cantcoap_fetch_log_entries_path = "/raft/fetch_log_entries";
inline constexpr const char* cantcoap_request_pre_vote_path = "/raft/request_pre_vote";
inline constexpr const char* cantcoap_append_entries_batch_path = "/raft/append_entries_batch";

/// How long the loop blocks in poll() before servicing timers. Bounds both
/// retransmission granularity and how quickly stop() is noticed.
inline constexpr int cantcoap_poll_interval_ms = 20;

/// Largest datagram this backend will read. CoAP over UDP is expected to fit a
/// single unfragmented datagram; anything larger is what block-wise is for.
inline constexpr std::size_t cantcoap_max_datagram = 1500;

namespace cantcoap_detail {

/// Decide what to do about `config`'s security (Requirement 6).
///
/// The same finding as the libnyoci backend, reached independently:
/// `coap_security_provider`'s whole interface is expressed in libcoap types, so
/// it cannot be reused from a backend that cannot include a libcoap header.
/// What this backend has instead is every datagram on both sides of its own
/// socket, and both security layers are built on that:
///
/// - OSCORE (and the EDHOC bootstrap that derives its context) is object
///   security over CoAP message bytes, `raft/oscore.hpp`, written for the
///   libnyoci backend and inherited here unchanged.
/// - DTLS is OpenSSL driven over the same socket through a datagram BIO,
///   `coap_cantcoap_dtls.hpp`, sitting between recvfrom()/sendto() and the
///   CoAP message layer.
enum class channel {
    plain,
    oscore,
    dtls
};

template<typename Config>
[[nodiscard]] inline auto plan_security(const Config& config, const char* role)
    -> std::pair<channel, coap_security_config> {
    coap_security_config effective = kythira::translate_legacy_fields(config);
    if (effective.oscore_dtls) {
        // This backend runs OSCORE over plain UDP only. Ignoring the DTLS
        // layer would quietly drop the outer protection that was asked for.
        throw coap_security_error(
            std::string(
                "OSCORE over DTLS (security.oscore_dtls) was requested for this cantcoap CoAP ") +
            role + ", but only the libcoap backend provides it.");
    }
    // The same ACE step, in the same place, as the libcoap constructors: it
    // decides the credentials every check below looks at.
    kythira::resolve_ace_bootstrap(effective);
    kythira::validate_oscore_sequence_state(effective);
    if (effective.mode == coap_auth_mode::oscore &&
        !std::holds_alternative<oscore_credentials>(effective.credentials)) {
        throw coap_security_config_error(
            "security.mode == oscore requires oscore_credentials in security.credentials");
    }
    if (const auto* pki = std::get_if<pki_credentials>(&effective.credentials);
        pki != nullptr && effective.mode == coap_auth_mode::dtls_pki) {
        kythira::validate_pki_peer_policy(*pki);
    }
    switch (effective.mode) {
        case coap_auth_mode::none:
            return {channel::plain, std::move(effective)};
        case coap_auth_mode::oscore:
#ifndef LAKERS_AVAILABLE
            if (std::holds_alternative<oscore_credentials>(effective.credentials) &&
                std::get<oscore_credentials>(effective.credentials).bootstrap_method ==
                    oscore_bootstrap::edhoc) {
                // The bootstrap is implemented (see coap_edhoc_bootstrap.hpp),
                // but the handshake itself needs lakers. Refusing beats
                // silently behaving as if static credentials had been supplied.
                throw coap_security_error(
                    std::string("the EDHOC bootstrap was requested for this ") + role +
                    ", but this build has no lakers. Rebuild with the vcpkg 'edhoc' feature, or "
                    "supply static OSCORE credentials.");
            }
#endif
            (void)role;
            return {channel::oscore, std::move(effective)};
        case coap_auth_mode::dtls_psk:
        case coap_auth_mode::dtls_pki:
        case coap_auth_mode::dtls_rpk:
            // Credentials are checked, and key material loaded, when the
            // dtls_layer is built: at construction for a client and in start()
            // for a server, matching where each opens its socket.
            return {channel::dtls, std::move(effective)};
    }
    throw coap_security_config_error("unknown coap_auth_mode");
}

/// True when `config` asks for an OSCORE context derived by EDHOC rather than
/// supplied.
[[nodiscard]] inline auto wants_edhoc(const coap_security_config& config) -> bool {
    return config.mode == coap_auth_mode::oscore &&
           std::holds_alternative<oscore_credentials>(config.credentials) &&
           std::get<oscore_credentials>(config.credentials).bootstrap_method ==
               oscore_bootstrap::edhoc;
}

#ifdef CANTCOAP_AVAILABLE

/// An owned UDP socket. Exists so the destructor cannot forget the close(),
/// which matters here because this backend opens the socket itself rather than
/// handing that job to a library.
class udp_socket {
public:
    udp_socket() = default;
    udp_socket(const udp_socket&) = delete;
    auto operator=(const udp_socket&) -> udp_socket& = delete;
    udp_socket(udp_socket&& other) noexcept : _fd(other._fd), _family(other._family) {
        other._fd = -1;
    }
    auto operator=(udp_socket&& other) noexcept -> udp_socket& {
        if (this != &other) {
            close();
            _fd = other._fd;
            _family = other._family;
            other._fd = -1;
        }
        return *this;
    }
    ~udp_socket() { close(); }

    /// Binds an AF_INET6 socket with IPV6_V6ONLY off, so one socket serves both
    /// families and a v4 peer arrives as a v4-mapped address.
    ///
    /// Falls back to a plain AF_INET socket when the kernel has no IPv6 at all
    /// (EAFNOSUPPORT: booted with ipv6.disable=1, or a container runtime that
    /// strips it). Without the fallback the backend could not open a socket on
    /// such a host even to talk to 127.0.0.1.
    auto open(std::uint16_t port) -> void {
        _family = AF_INET6;
        _fd = ::socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP);
        if (_fd < 0 && errno == EAFNOSUPPORT) {
            _family = AF_INET;
            _fd = ::socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        }
        if (_fd < 0) {
            throw coap_network_error("failed to create a UDP socket for the cantcoap backend");
        }
        int reuse = 1;
        ::setsockopt(_fd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));

        int bound = -1;
        if (_family == AF_INET6) {
            int off = 0;
            ::setsockopt(_fd, IPPROTO_IPV6, IPV6_V6ONLY, &off, sizeof(off));
            sockaddr_in6 addr{};
            addr.sin6_family = AF_INET6;
            addr.sin6_addr = in6addr_any;
            addr.sin6_port = htons(port);
            bound = ::bind(_fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
        } else {
            sockaddr_in addr{};
            addr.sin_family = AF_INET;
            addr.sin_addr.s_addr = htonl(INADDR_ANY);
            addr.sin_port = htons(port);
            bound = ::bind(_fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
        }
        if (bound != 0) {
            close();
            throw coap_network_error("failed to bind a UDP socket to port " + std::to_string(port));
        }
    }

    [[nodiscard]] auto bound_port() const -> std::uint16_t {
        sockaddr_storage addr{};
        socklen_t length = sizeof(addr);
        if (_fd < 0 || ::getsockname(_fd, reinterpret_cast<sockaddr*>(&addr), &length) != 0) {
            return 0;
        }
        if (addr.ss_family == AF_INET6) {
            return ntohs(reinterpret_cast<const sockaddr_in6&>(addr).sin6_port);
        }
        return ntohs(reinterpret_cast<const sockaddr_in&>(addr).sin_port);
    }

    /// One datagram out to `peer`.
    /// False when the kernel refuses it outright (no route to that family).
    auto send_to(const peer_address& peer, const void* data, std::size_t length) const -> bool {
        return ::sendto(_fd, data, length, 0, peer.as_sockaddr(), peer.length) >= 0;
    }

    /// One datagram in, with its source. Returns the byte count, or <= 0.
    auto receive_from(std::uint8_t* buffer, std::size_t capacity, peer_address& from) const
        -> ssize_t {
        from.length = sizeof(from.storage);
        return ::recvfrom(_fd, buffer, capacity, 0, reinterpret_cast<sockaddr*>(&from.storage),
                          &from.length);
    }

    [[nodiscard]] auto fd() const -> int { return _fd; }
    [[nodiscard]] auto family() const -> int { return _family; }
    [[nodiscard]] auto valid() const -> bool { return _fd >= 0; }

    auto close() -> void {
        if (_fd >= 0) {
            ::close(_fd);
            _fd = -1;
        }
    }

private:
    int _fd{-1};
    int _family{AF_INET6};
};

/// Resolve "coap://host:port" (or "host:port") to every address this
/// backend's socket can sendto(), in getaddrinfo()'s preference order,
/// duplicates dropped. On the usual AF_INET6 socket, v4 results are mapped
/// into v6; on the AF_INET fallback socket only v4 results are usable.
[[nodiscard]] inline auto resolve_endpoint(const std::string& endpoint, int family = AF_INET6)
    -> std::vector<peer_address> {
    std::string rest = endpoint;
    for (const auto* scheme : {"coaps://", "coap://"}) {
        if (rest.rfind(scheme, 0) == 0) {
            rest.erase(0, std::strlen(scheme));
            break;
        }
    }
    while (!rest.empty() && rest.back() == '/') {
        rest.pop_back();
    }

    std::string host = rest;
    std::string port = "5683";
    if (!rest.empty() && rest.front() == '[') {
        // Bracketed IPv6 literal: [::1]:5683
        const auto end = rest.find(']');
        if (end == std::string::npos) {
            throw coap_network_error("malformed IPv6 endpoint: " + endpoint);
        }
        host = rest.substr(1, end - 1);
        if (end + 1 < rest.size() && rest[end + 1] == ':') {
            port = rest.substr(end + 2);
        }
    } else if (const auto colon = rest.rfind(':');
               colon != std::string::npos && rest.find(':') == colon) {
        host = rest.substr(0, colon);
        port = rest.substr(colon + 1);
    }

    addrinfo hints{};
    hints.ai_socktype = SOCK_DGRAM;
    if (family == AF_INET6) {
        hints.ai_family = AF_INET6;
        // V4MAPPED|ALL so a v4-only host still resolves into the v6 socket's family.
        hints.ai_flags = AI_V4MAPPED | AI_ALL;
    } else {
        hints.ai_family = AF_INET;
    }

    addrinfo* results = nullptr;
    if (::getaddrinfo(host.c_str(), port.c_str(), &hints, &results) != 0 || results == nullptr) {
        throw coap_network_error("failed to resolve CoAP endpoint: " + endpoint);
    }
    std::vector<peer_address> out;
    for (const addrinfo* ai = results; ai != nullptr; ai = ai->ai_next) {
        peer_address one;
        one.length =
            static_cast<socklen_t>(std::min<std::size_t>(sizeof(one.storage), ai->ai_addrlen));
        std::memcpy(&one.storage, ai->ai_addr, one.length);
        const auto key = one.key();
        const bool seen = std::any_of(
            out.begin(), out.end(), [&](const peer_address& prior) { return prior.key() == key; });
        if (!seen) {
            out.push_back(one);
        }
    }
    ::freeaddrinfo(results);
    if (out.empty()) {
        throw coap_network_error("failed to resolve CoAP endpoint: " + endpoint);
    }
    return out;
}

/// Add one CoAP option holding a minimum-length big-endian unsigned integer,
/// which is how RFC 7252 encodes Content-Format, Accept and the block options.
inline auto add_uint_option(CoapPDU& pdu, std::uint16_t number, std::uint32_t value) -> void {
    std::array<std::uint8_t, 4> bytes{
        static_cast<std::uint8_t>((value >> 24U) & 0xFFU),
        static_cast<std::uint8_t>((value >> 16U) & 0xFFU),
        static_cast<std::uint8_t>((value >> 8U) & 0xFFU),
        static_cast<std::uint8_t>(value & 0xFFU),
    };
    std::size_t first = 0;
    while (first < 4 && bytes[first] == 0) {
        ++first;
    }
    pdu.addOption(number, static_cast<std::uint16_t>(4 - first), bytes.data() + first);
}

[[nodiscard]] inline auto read_uint_option(const CoapPDU::CoapOption& option) -> std::uint32_t {
    std::uint32_t value = 0;
    for (std::uint16_t i = 0; i < option.optionValueLength; ++i) {
        value = (value << 8U) | static_cast<std::uint32_t>(option.optionValuePointer[i]);
    }
    return value;
}

/// Everything this backend needs out of an inbound PDU, read once so the rest
/// of the code never touches cantcoap's raw option list.
struct parsed_options {
    std::optional<std::uint16_t> content_format;
    std::vector<std::uint16_t> accepted_formats;
    std::optional<block_option> block1;
    std::optional<block_option> block2;
};

[[nodiscard]] inline auto scan_options(CoapPDU& pdu) -> parsed_options {
    parsed_options out;
    CoapPDU::CoapOption* options = pdu.getOptions();
    if (options == nullptr) {
        return out;
    }
    const int count = pdu.getNumOptions();
    for (int i = 0; i < count; ++i) {
        const auto& option = options[i];
        switch (option.optionNumber) {
            case CoapPDU::COAP_OPTION_CONTENT_FORMAT:
                out.content_format = static_cast<std::uint16_t>(read_uint_option(option));
                break;
            case CoapPDU::COAP_OPTION_ACCEPT:
                out.accepted_formats.push_back(
                    static_cast<std::uint16_t>(read_uint_option(option)));
                break;
            case CoapPDU::COAP_OPTION_BLOCK1:
                out.block1 = block_option::parse(read_uint_option(option));
                break;
            case CoapPDU::COAP_OPTION_BLOCK2:
                out.block2 = block_option::parse(read_uint_option(option));
                break;
            default:
                break;
        }
    }
    // getOptions() hands back a malloc'd array that the caller owns.
    std::free(options);
    return out;
}

/// Add the Uri-Path options for "/raft/append_entries" one segment at a time.
///
/// Not CoapPDU::setURI(): that also emits Uri-Host and Uri-Port, which this
/// backend has no use for (the peer address is already known from the socket)
/// and which would only add bytes to every datagram.
inline auto add_uri_path(CoapPDU& pdu, const std::string& path) -> void {
    std::size_t start = 0;
    while (start < path.size()) {
        if (path[start] == '/') {
            ++start;
            continue;
        }
        const auto end = path.find('/', start);
        const auto segment =
            path.substr(start, end == std::string::npos ? std::string::npos : end - start);
        pdu.addOption(CoapPDU::COAP_OPTION_URI_PATH, static_cast<std::uint16_t>(segment.size()),
                      reinterpret_cast<std::uint8_t*>(const_cast<char*>(segment.data())));
        if (end == std::string::npos) {
            break;
        }
        start = end + 1;
    }
}

/// Reassemble "/a/b" from an inbound PDU's Uri-Path options.
[[nodiscard]] inline auto read_uri_path(CoapPDU& pdu) -> std::string {
    std::string path;
    CoapPDU::CoapOption* options = pdu.getOptions();
    if (options == nullptr) {
        return path;
    }
    const int count = pdu.getNumOptions();
    for (int i = 0; i < count; ++i) {
        if (options[i].optionNumber == CoapPDU::COAP_OPTION_URI_PATH) {
            path.push_back('/');
            path.append(reinterpret_cast<const char*>(options[i].optionValuePointer),
                        options[i].optionValueLength);
        }
    }
    std::free(options);
    return path;
}

/// Whether `pdu` carries option `number` at all. Used to tell an OSCORE
/// message (option 9) from the unprotected EDHOC traffic that precedes one.
[[nodiscard]] inline auto has_option(CoapPDU& pdu, std::uint16_t number) -> bool {
    CoapPDU::CoapOption* options = pdu.getOptions();
    if (options == nullptr) {
        return false;
    }
    bool found = false;
    const int count = pdu.getNumOptions();
    for (int i = 0; i < count && !found; ++i) {
        found = options[i].optionNumber == number;
    }
    std::free(options);
    return found;
}

/// The token of a parsed PDU, for the duplicate-detection key.
[[nodiscard]] inline auto token_of(CoapPDU& pdu) -> std::string {
    return {reinterpret_cast<const char*>(pdu.getTokenPointer()),
            static_cast<std::size_t>(pdu.getTokenLength())};
}

#endif  // CANTCOAP_AVAILABLE

}  // namespace cantcoap_detail

// ---------------------------------------------------------------------------
// Client
// ---------------------------------------------------------------------------
//
// `NodeId` is the type peers are named by and the requests carry
// (.kiro/specs/cloud-composite-node-ids/, Requirement 9.2): the endpoint map,
// the peer capability cache and every `send_*` target use it. It defaults to
// `std::uint64_t`, so `coap_cantcoap_client<Types>` is the numeric client.
// Node ids never travel in a Uri-Path, Uri-Query or other option -- the
// resource is fixed per RPC and the ids ride in the serialized body -- so no
// id ever needs percent-encoding here.
template<typename Types, typename NodeId = std::uint64_t>
requires kythira::transport_types<Types>
class coap_cantcoap_client {
public:
    using node_id_type = NodeId;
    template<typename T> using future_template = typename Types::template future_template<T>;
    template<typename T> using promise_template = typename Types::template promise_template<T>;
    using serializer_type = typename Types::serializer_type;
    using serializer_registry_type = typename Types::serializer_registry_type;
    using metrics_type = typename Types::metrics_type;
    using executor_type = typename Types::executor_type;

    coap_cantcoap_client(std::unordered_map<NodeId, std::string> node_id_to_endpoint_map,
                         kythira::coap_client_config config, metrics_type metrics)
        : _registry{},
          _node_id_to_endpoint{std::move(node_id_to_endpoint_map)},
          _config{std::move(config)},
          _metrics{std::move(metrics)} {
        kythira::coap_utils::validate_registry_content_formats(_registry);
        const auto [selected, security] = cantcoap_detail::plan_security(_config, "client");
        if (selected == cantcoap_detail::channel::oscore) {
            _security = security;
            if (cantcoap_detail::wants_edhoc(security)) {
                // Left null on purpose: the context is derived by the EDHOC
                // handshake on first use (ensure_edhoc_context).
                _edhoc_bootstrap = true;
            } else {
                _oscore = std::make_shared<oscore::security_context>(
                    std::get<oscore_credentials>(security.credentials));
            }
        }
#ifdef CANTCOAP_AVAILABLE
        // Port 0: the client only originates requests, so any source port will
        // do. Opening here rather than lazily means a bind failure surfaces at
        // construction instead of on the first RPC.
        _socket.open(0);
        if (selected == cantcoap_detail::channel::dtls) {
            // Loads every credential now, so bad key material fails the
            // constructor rather than the first handshake.
            _dtls = std::make_unique<cantcoap_detail::dtls_layer>(
                security, coap_security_role::client,
                [this](const cantcoap_detail::peer_address& peer, const std::uint8_t* data,
                       std::size_t length) { _socket.send_to(peer, data, length); });
        }
        _thread = std::jthread([this](std::stop_token stop) { run_loop(stop); });
#endif
    }

    ~coap_cantcoap_client() {
#ifdef CANTCOAP_AVAILABLE
        if (_thread.joinable()) {
            _thread.request_stop();
            _thread.join();
        }
        if (_dtls) {
            // The loop has stopped, so this thread is now the only one that
            // touches the DTLS sessions. close_notify lets each server free its
            // half now rather than when the session is evicted.
            _dtls->close_all();
            _dtls.reset();
        }
        _socket.close();
#endif
        // Whatever the loop did not reject on its way out, reject here: no
        // future may outlive the client unresolved (Requirement 7.3).
        reject_all("cantcoap CoAP client destroyed with the request in flight");
    }

    coap_cantcoap_client(const coap_cantcoap_client&) = delete;
    auto operator=(const coap_cantcoap_client&) -> coap_cantcoap_client& = delete;
    coap_cantcoap_client(coap_cantcoap_client&&) = delete;
    auto operator=(coap_cantcoap_client&&) -> coap_cantcoap_client& = delete;

    // --- network_client concept surface ---

    auto send_request_vote(const NodeId& target,
                           const kythira::request_vote_request<NodeId>& request,
                           std::chrono::milliseconds timeout = std::chrono::milliseconds{5000})
        -> future_template<kythira::request_vote_response<>> {
        return send_rpc<kythira::request_vote_request<NodeId>, kythira::request_vote_response<>>(
            target, cantcoap_request_vote_path, request, timeout);
    }

    auto send_append_entries(const NodeId& target,
                             const kythira::append_entries_request<NodeId>& request,
                             std::chrono::milliseconds timeout = std::chrono::milliseconds{5000})
        -> future_template<kythira::append_entries_response<>> {
        return send_rpc<kythira::append_entries_request<NodeId>,
                        kythira::append_entries_response<>>(target, cantcoap_append_entries_path,
                                                            request, timeout);
    }

    auto send_install_snapshot(const NodeId& target,
                               const kythira::install_snapshot_request<NodeId>& request,
                               std::chrono::milliseconds timeout = std::chrono::milliseconds{30000})
        -> future_template<kythira::install_snapshot_response<>> {
        return send_rpc<kythira::install_snapshot_request<NodeId>,
                        kythira::install_snapshot_response<>>(
            target, cantcoap_install_snapshot_path, request, timeout,
            coap_message_reliability::always_confirmable);
    }

    /// Leadership transfer (Requirement 3). Always sent confirmable, whatever
    /// `use_confirmable_messages` says, exactly as the libcoap client does.
    auto send_timeout_now(const NodeId& target, const kythira::timeout_now_request<NodeId>& request,
                          std::chrono::milliseconds timeout = std::chrono::milliseconds{5000})
        -> future_template<kythira::timeout_now_response<>> {
        return send_rpc<kythira::timeout_now_request<NodeId>, kythira::timeout_now_response<>>(
            target, cantcoap_timeout_now_path, request, timeout,
            coap_message_reliability::always_confirmable);
    }

    /// Peer-to-peer catch-up (network_client_with_log_fetch). Follows
    /// `use_confirmable_messages` like AppendEntries; a large response comes
    /// back block-wise.
    auto send_fetch_log_entries(const NodeId& target,
                                const kythira::fetch_log_entries_request<NodeId>& request,
                                std::chrono::milliseconds timeout = std::chrono::milliseconds{5000})
        -> future_template<kythira::fetch_log_entries_response<NodeId>> {
        return send_rpc<kythira::fetch_log_entries_request<NodeId>,
                        kythira::fetch_log_entries_response<NodeId>>(
            target, cantcoap_fetch_log_entries_path, request, timeout);
    }

    /// PreVote (.kiro/specs/http-coap-pre-vote-timeout-now/ Requirement 5).
    /// RequestVote's reliability, not TimeoutNow's forced CON, as on libcoap.
    auto send_request_pre_vote(const NodeId& target,
                               const kythira::request_pre_vote_request<NodeId>& request,
                               std::chrono::milliseconds timeout = std::chrono::milliseconds{5000})
        -> future_template<kythira::request_pre_vote_response<>> {
        return send_rpc<kythira::request_pre_vote_request<NodeId>,
                        kythira::request_pre_vote_response<>>(
            target, cantcoap_request_pre_vote_path, request, timeout);
    }

    /// Batched AppendEntries (.kiro/specs/multi-raft-message-batching/), as
    /// on libcoap and libnyoci: offered only when every serializer in the
    /// registry can encode a batch; 4.04 and 5.01 fail the future with
    /// rpc_not_implemented_exception, 4.13 with
    /// rpc_payload_too_large_exception. Not offered under OSCORE (including
    /// an EDHOC-derived context): the future fails with
    /// rpc_not_implemented_exception without sending.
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
        // _edhoc_bootstrap is fixed at construction, and without it only the
        // constructor ever sets _oscore, so this needs no lock.
        if (_edhoc_bootstrap || _oscore) {
            promise_template<append_entries_batch_response_type> promise;
            auto future = promise.getFuture();
            promise.setException(std::make_exception_ptr(
                kythira::rpc_not_implemented_for(std::string{"append_entries_batch"}, target)));
            return future;
        }
        return send_rpc<append_entries_batch_request_type, append_entries_batch_response_type>(
            target, cantcoap_append_entries_batch_path, request, timeout);
    }

    [[nodiscard]] auto bound_port() const -> std::uint16_t {
#ifdef CANTCOAP_AVAILABLE
        return _socket.bound_port();
#else
        return 0;
#endif
    }

    [[nodiscard]] static constexpr auto backend_available() -> bool {
#ifdef CANTCOAP_AVAILABLE
        return true;
#else
        return false;
#endif
    }

private:
    /// One in-flight exchange. Holds the reused `pending_message` (Requirement
    /// 4.1) plus the transport state cantcoap cannot supply: the exact datagram
    /// to retransmit, the peer address, the retransmission deadline, and the
    /// block-wise cursor.
    struct pending_exchange {
        std::unique_ptr<pending_message> message;
        std::vector<std::byte> datagram;  //!< exactly what was sent, resent verbatim
        /// Every address the endpoint resolved to. Sends go to
        /// `peers[peer_index]`; a send the kernel refuses, or a
        /// retransmission, moves on to the next one, so a name with an
        /// unreachable first address still gets through.
        std::vector<cantcoap_detail::peer_address> peers;
        std::size_t peer_index{0};

        [[nodiscard]] auto current_peer() const -> const cantcoap_detail::peer_address& {
            return peers[peer_index];
        }
        std::chrono::steady_clock::time_point deadline;
        std::chrono::milliseconds backoff{0};
        std::size_t retransmissions{0};
        std::chrono::steady_clock::time_point expiry;

        // Block-wise cursors and the reassembly buffer.
        std::string resource_path;
        std::string request_media_type;
        std::vector<std::uint16_t> accept_formats;
        std::vector<std::byte> full_request;
        std::uint32_t request_block{0};
        std::uint32_t response_block{0};
        std::uint32_t block_size{0};
        std::vector<std::byte> accumulated;
        std::optional<std::uint16_t> response_format;
        bool settled{false};
        /// Raw mode: the body is POSTed verbatim with no Content-Format, no
        /// Accept and no OSCORE, and the response body is handed back as is.
        /// Used only for the EDHOC bootstrap, which by definition runs before a
        /// Security Context exists -- and which authenticates on its own, so
        /// carrying it in the clear is the design rather than a gap.
        bool raw{false};
        /// The OSCORE context this exchange is protected under, captured when
        /// it starts. Pinned per exchange so that a context replaced by a fresh
        /// EDHOC handshake mid-flight cannot be used to verify a response that
        /// was protected under the old one.
        std::shared_ptr<oscore::security_context> context;
        /// What verifying this exchange's response needs, when OSCORE is on.
        oscore::request_binding binding;
    };

    /// POST `payload` verbatim to `resource_path` on `target` and hand back the
    /// response body. No serializer, no negotiation, no OSCORE -- this exists
    /// for the EDHOC bootstrap, which runs before any Security Context does.
    [[nodiscard]] auto post_raw(const NodeId& target, const std::string& resource_path,
                                std::vector<std::byte> payload, std::chrono::milliseconds timeout)
        -> std::vector<std::byte> {
#ifdef CANTCOAP_AVAILABLE
        const auto endpoint = _node_id_to_endpoint.find(target);
        if (endpoint == _node_id_to_endpoint.end()) {
            throw coap_network_error("no CoAP endpoint configured for node " +
                                     node_id_traits<NodeId>::to_text(target));
        }
        auto promise = std::make_shared<promise_template<std::vector<std::byte>>>();
        auto future = promise->getFuture();

        auto exchange = std::make_unique<pending_exchange>();
        exchange->raw = true;
        exchange->peers = cantcoap_detail::resolve_endpoint(endpoint->second, _socket.family());
        exchange->resource_path = resource_path;
        exchange->full_request = std::move(payload);
        exchange->block_size = 1024;
        const auto token = next_token();
        exchange->message = std::make_unique<pending_message>(
            token, 0, timeout,
            [promise](std::vector<std::byte> body, const std::string&) {
                promise->setValue(std::move(body));
            },
            [promise](std::exception_ptr error) { promise->setException(error); },
            exchange->full_request, endpoint->second, resource_path, true);
        exchange->expiry = std::chrono::steady_clock::now() + timeout;
        {
            const std::lock_guard lock(_mutex);
            if (_shutting_down) {
                throw coap_transport_error("cantcoap CoAP client is shutting down");
            }
            _pending.emplace(token, std::move(exchange));
            _to_start.push_back(token);
        }
        return std::move(future).get();
#else
        (void)target;
        (void)resource_path;
        (void)payload;
        (void)timeout;
        throw coap_transport_error("cantcoap CoAP backend unavailable");
#endif
    }

    /// Run the EDHOC handshake against `target` and install the OSCORE context
    /// it derives.
    ///
    /// Lazy, and deliberately so: the peer may not be listening when this
    /// client is constructed, and a constructor is the wrong place to block on
    /// the network. The first RPC pays for the handshake; the rest reuse the
    /// context. Guarded so concurrent first calls run it once. A handshake
    /// that fails throws, and leaves no context, so the next RPC tries again.
    auto ensure_edhoc_context(const NodeId& target) -> void {
        const std::lock_guard bootstrap(_bootstrap_mutex);
        {
            const std::lock_guard lock(_mutex);
            if (_oscore) {
                return;
            }
        }
        const auto& creds = std::get<oscore_credentials>(_security.credentials);
        edhoc_initiator_transport transport{[this, target](const std::vector<std::byte>& message) {
            return post_raw(target, edhoc_well_known_path, message,
                            std::chrono::seconds{edhoc_step_timeout});
        }};
        auto derived = run_edhoc_handshake(creds.edhoc, transport);
        // run_edhoc_handshake() supplies sender/recipient ids, master secret and
        // salt; the AEAD choice stays whatever the config asked for.
        derived.aead_algorithm = creds.aead_algorithm;
        auto context = std::make_shared<oscore::security_context>(derived);
        const std::lock_guard lock(_mutex);
        _oscore = std::move(context);
    }

    template<typename Request, typename Response>
    auto send_rpc(const NodeId& target, const std::string& resource_path, const Request& request,
                  std::chrono::milliseconds timeout,
                  coap_message_reliability reliability = coap_message_reliability::per_config)
        -> future_template<Response> {
        auto promise = std::make_shared<promise_template<Response>>();
        auto future = promise->getFuture();

#ifdef CANTCOAP_AVAILABLE
        try {
            const auto endpoint = _node_id_to_endpoint.find(target);
            if (endpoint == _node_id_to_endpoint.end()) {
                throw coap_network_error("no CoAP endpoint configured for node " +
                                         node_id_traits<NodeId>::to_text(target));
            }
            const std::string media_type =
                kythira::select_request_media_type(_registry, _capability_cache, target);
            const auto format = kythira::coap_utils::media_type_to_coap_content_format(media_type);
            if (!format) {
                throw coap_unsupported_content_format_error(media_type);
            }

            auto exchange = std::make_unique<pending_exchange>();
            exchange->peers = cantcoap_detail::resolve_endpoint(endpoint->second, _socket.family());
            exchange->resource_path = resource_path;
            exchange->request_media_type = media_type;
            exchange->full_request = _registry.encode_with(media_type, request);
            exchange->block_size = static_cast<std::uint32_t>(
                _config.enable_block_transfer &&
                        kythira::coap_utils::is_valid_block_size(_config.max_block_size)
                    ? _config.max_block_size
                    : 1024);
            for (const auto& accepted : _registry.preferred_media_types()) {
                if (const auto accepted_format =
                        kythira::coap_utils::media_type_to_coap_content_format(accepted)) {
                    exchange->accept_formats.push_back(
                        static_cast<std::uint16_t>(*accepted_format));
                }
            }

            const auto token = next_token();
            exchange->message = std::make_unique<pending_message>(
                token, 0, timeout,
                [promise, this, target, media_type](std::vector<std::byte> body,
                                                    const std::string& response_media_type) {
                    try {
                        Response response =
                            _registry.template decode_with<Response>(response_media_type, body);
                        // What the peer accepted, not what it answered in; see
                        // `peer_capability_cache.hpp`.
                        _capability_cache.record(target, media_type);
                        promise->setValue(std::move(response));
                    } catch (const std::exception& e) {
                        promise->setException(std::make_exception_ptr(coap_transport_error(
                            "failed to deserialize CoAP response: " + std::string(e.what()))));
                    }
                },
                // A 4.04/5.01 on an extension RPC means an older peer, not a
                // failure, and a 4.13 on a batch means "resend one by one"; see
                // coap_detail::map_extension_failure.
                [promise, target, resource_path](std::exception_ptr error) {
                    promise->setException(coap_detail::map_extension_failure(
                        std::move(error), resource_path, target));
                },
                exchange->full_request, endpoint->second, resource_path,
                reliability == coap_message_reliability::always_confirmable ||
                    _config.use_confirmable_messages);
            exchange->expiry = std::chrono::steady_clock::now() + timeout;

            if (_edhoc_bootstrap) {
                // First RPC (or the first after the peer forgot the context)
                // pays for the handshake. Blocks this caller, not the loop.
                ensure_edhoc_context(target);
            }

            {
                const std::lock_guard lock(_mutex);
                if (_shutting_down) {
                    throw coap_transport_error("cantcoap CoAP client is shutting down");
                }
                exchange->context = _oscore;
                if (_edhoc_bootstrap && !exchange->context) {
                    throw coap_security_error(
                        "the EDHOC-derived OSCORE context was dropped before the request could "
                        "be protected; the next request will bootstrap again");
                }
                _pending.emplace(token, std::move(exchange));
            }
            // Building and sending happen on the loop thread so that every
            // socket write, and every mutation of the pending map, has a single
            // owner. Requirement 7.4 without a second lock.
            {
                const std::lock_guard lock(_mutex);
                _to_start.push_back(token);
            }

            auto request_metric = _metrics;
            request_metric.set_metric_name("coap.client.request.sent");
            request_metric.add_dimension("resource_path", resource_path);
            request_metric.add_dimension("target_node_id", node_id_traits<NodeId>::to_text(target));
            request_metric.add_dimension("media_type", media_type);
            request_metric.add_one();
            request_metric.emit();
        } catch (...) {
            promise->setException(std::current_exception());
        }
#else
        (void)target;
        (void)resource_path;
        (void)request;
        (void)timeout;
        promise->setException(std::make_exception_ptr(coap_transport_error(
            "cantcoap CoAP backend unavailable: rebuild with the vcpkg 'coap-cantcoap' feature so "
            "CANTCOAP_AVAILABLE is defined")));
#endif
        return std::move(future);
    }

    /// Eight bytes: the counter's low 32 bits through this client's secret
    /// permutation, which keeps tokens unique among outstanding requests (a
    /// collision needs 2^32 requests in flight), then 32 fresh random bits.
    /// Neither half is guessable by an off-path attacker (RFC 7252 5.3.1).
    [[nodiscard]] auto next_token() -> std::string {
        const auto unique =
            _token_scrambler(static_cast<std::uint32_t>(_token_counter.fetch_add(1)));
        const auto salt = static_cast<std::uint32_t>(std::random_device{}());
        const std::uint64_t value = (static_cast<std::uint64_t>(unique) << 32U) | salt;
        std::string token(8, '\0');
        for (int i = 0; i < 8; ++i) {
            token[static_cast<std::size_t>(i)] =
                static_cast<char>((value >> (8 * (7 - i))) & 0xFFU);
        }
        return token;
    }

    auto reject_all(const std::string& reason) -> void {
        std::unordered_map<std::string, std::unique_ptr<pending_exchange>> pending;
        {
            const std::lock_guard lock(_mutex);
            _shutting_down = true;
            pending.swap(_pending);
        }
        for (auto& [token, exchange] : pending) {
            if (exchange && !exchange->settled && exchange->message) {
                exchange->settled = true;
                exchange->message->reject_callback(
                    std::make_exception_ptr(coap_transport_error(reason)));
            }
        }
    }

#ifdef CANTCOAP_AVAILABLE
    // ---- the one thread that touches the socket ----

    auto run_loop(std::stop_token stop) -> void {
        std::vector<std::uint8_t> buffer(cantcoap_max_datagram);
        while (!stop.stop_requested()) {
            start_queued();
            run_deferred_settlements();

            pollfd fds{};
            fds.fd = _socket.fd();
            fds.events = POLLIN;
            const int ready = ::poll(&fds, 1, cantcoap_poll_interval_ms);
            if (ready > 0 && (fds.revents & POLLIN) != 0) {
                cantcoap_detail::peer_address from;
                const auto received = _socket.receive_from(buffer.data(), buffer.size(), from);
                if (received > 0 && _dtls) {
                    // Decrypt first: what comes out is ordinary CoAP, handled
                    // exactly as a plaintext datagram would be.
                    for (auto& plain :
                         _dtls->receive(from, buffer.data(), static_cast<std::size_t>(received))) {
                        handle_datagram(reinterpret_cast<std::uint8_t*>(plain.data()),
                                        static_cast<int>(plain.size()), from);
                    }
                } else if (received > 0) {
                    handle_datagram(buffer.data(), static_cast<int>(received), from);
                }
            }
            if (_dtls) {
                _dtls->service_timers();
                reject_failed_handshakes();
            }
            service_timers();
            run_deferred_settlements();
        }
        run_deferred_settlements();
        reject_all("cantcoap CoAP client stopped with the request in flight");
    }

    auto start_queued() -> void {
        std::vector<std::string> tokens;
        {
            const std::lock_guard lock(_mutex);
            tokens.swap(_to_start);
        }
        for (const auto& token : tokens) {
            const std::lock_guard lock(_mutex);
            const auto it = _pending.find(token);
            if (it == _pending.end()) {
                continue;
            }
            transmit_locked(*it->second, token);
        }
    }

    /// Build the current block's PDU, remember it verbatim for retransmission,
    /// and send it. Called with `_mutex` held.
    auto transmit_locked(pending_exchange& exchange, const std::string& token) -> void {
        try {
            exchange.datagram = build_request(exchange, token);
        } catch (...) {
            settle_reject(exchange, std::current_exception());
            return;
        }
        send_to_peer(exchange);
        exchange.retransmissions = 0;
        // RFC 7252 Section 4.2: the first retransmission waits ACK_TIMEOUT
        // scaled by a random factor in [1, ACK_RANDOM_FACTOR), and each
        // subsequent one doubles it.
        exchange.backoff = initial_backoff();
        exchange.deadline = std::chrono::steady_clock::now() + exchange.backoff;
    }

    [[nodiscard]] auto initial_backoff() -> std::chrono::milliseconds {
        const auto base = _config.ack_timeout.count() > 0 ? _config.ack_timeout.count() : 2000;
        const auto jitter = _config.ack_random_factor_ms.count();
        if (jitter <= 0) {
            return std::chrono::milliseconds{base};
        }
        std::uniform_int_distribution<long long> distribution(0, jitter);
        return std::chrono::milliseconds{base + distribution(_rng)};
    }

    /// Fail every exchange waiting on a peer whose DTLS handshake just failed,
    /// at once and with the reason, rather than letting each run out its
    /// timeout against a session that will never exist.
    auto reject_failed_handshakes() -> void {
        const auto failures = _dtls->take_failures();
        if (failures.empty()) {
            return;
        }
        const std::lock_guard lock(_mutex);
        for (const auto& [peer, reason] : failures) {
            const auto key = peer.key();
            for (auto it = _pending.begin(); it != _pending.end();) {
                if (it->second && it->second->current_peer().key() == key) {
                    settle_reject(*it->second, std::make_exception_ptr(coap_security_error(
                                                   "DTLS handshake with " + peer.to_string() +
                                                   " failed: " + reason)));
                    it = _pending.erase(it);
                } else {
                    ++it;
                }
            }
        }
    }

    [[nodiscard]] auto build_request(pending_exchange& exchange, const std::string& token)
        -> std::vector<std::byte> {
        CoapPDU pdu;
        pdu.setVersion(1);
        pdu.setType(exchange.message->is_confirmable ? CoapPDU::COAP_CONFIRMABLE
                                                     : CoapPDU::COAP_NON_CONFIRMABLE);
        pdu.setCode(CoapPDU::COAP_POST);
        pdu.setMessageID(next_message_id());
        exchange.message->message_id = pdu.getMessageID();
        pdu.setToken(reinterpret_cast<std::uint8_t*>(const_cast<char*>(token.data())),
                     static_cast<std::uint8_t>(token.size()));

        // Options must be added in ascending number order; cantcoap does not
        // sort them for us.
        cantcoap_detail::add_uri_path(pdu, exchange.resource_path);  // 11
        if (!exchange.raw) {
            // No Content-Format or Accept on a raw (EDHOC) exchange: the body
            // is an opaque blob, exactly as the libnyoci backend sends it.
            const auto format = *kythira::coap_utils::media_type_to_coap_content_format(
                exchange.request_media_type);
            cantcoap_detail::add_uint_option(pdu, CoapPDU::COAP_OPTION_CONTENT_FORMAT,
                                             static_cast<std::uint32_t>(format));  // 12
            for (const auto accepted : exchange.accept_formats) {
                cantcoap_detail::add_uint_option(pdu, CoapPDU::COAP_OPTION_ACCEPT,
                                                 accepted);  // 17
            }
        }
        if (exchange.response_block > 0) {
            block_option block;
            block.block_number = exchange.response_block;
            block.more_blocks = false;
            block.block_size = exchange.block_size;
            cantcoap_detail::add_uint_option(pdu, CoapPDU::COAP_OPTION_BLOCK2,
                                             block.encode());  // 23
        }

        // Block1: split the body when it exceeds one block (Requirement 5.1).
        const std::size_t offset =
            static_cast<std::size_t>(exchange.request_block) * exchange.block_size;
        const std::size_t remaining =
            offset < exchange.full_request.size() ? exchange.full_request.size() - offset : 0;
        const std::size_t chunk = std::min<std::size_t>(exchange.block_size, remaining);
        const bool more = (offset + chunk) < exchange.full_request.size();
        if (more || exchange.request_block > 0) {
            block_option block;
            block.block_number = exchange.request_block;
            block.more_blocks = more;
            block.block_size = exchange.block_size;
            cantcoap_detail::add_uint_option(pdu, CoapPDU::COAP_OPTION_BLOCK1,
                                             block.encode());  // 27
        }
        if (chunk > 0) {
            pdu.setPayload(reinterpret_cast<std::uint8_t*>(exchange.full_request.data() + offset),
                           static_cast<int>(chunk));
        }

        auto bytes = to_bytes(pdu);
        if (exchange.context && !exchange.raw) {
            bytes = protect(bytes, exchange);
        }
        return bytes;
    }

    /// OSCORE-protect an outbound request. The PDU cantcoap just built *is* the
    /// inner message, so it only has to be re-read through the neutral codec --
    /// which is the whole reason raft/oscore.hpp works on message bytes.
    [[nodiscard]] auto protect(const std::vector<std::byte>& plain, pending_exchange& exchange)
        -> std::vector<std::byte> {
        const auto inner = oscore::parse_message(plain);
        const auto outer = exchange.context->protect_request(inner, exchange.binding);
        return oscore::serialize_message(outer);
    }

    [[nodiscard]] static auto to_bytes(CoapPDU& pdu) -> std::vector<std::byte> {
        const auto* start = reinterpret_cast<const std::byte*>(pdu.getPDUPointer());
        return {start, start + pdu.getPDULength()};
    }

    auto send_datagram(const std::vector<std::byte>& bytes,
                       const cantcoap_detail::peer_address& peer) -> bool {
        if (_dtls) {
            // The layer owns the socket writes from here: a handshake that
            // never completes surfaces through take_failures(), not here.
            _dtls->send(peer, bytes);
            return true;
        }
        return _socket.send_to(peer, bytes.data(), bytes.size());
    }

    /// Send the exchange's datagram to its current address, moving on
    /// through the rest when the kernel refuses one outright (no route, as
    /// for an IPv6 address on a host without IPv6). Lost datagrams are left
    /// to the retransmission timer.
    auto send_to_peer(pending_exchange& exchange) -> void {
        for (std::size_t tried = 0; tried < exchange.peers.size(); ++tried) {
            if (send_datagram(exchange.datagram, exchange.peers[exchange.peer_index])) {
                return;
            }
            exchange.peer_index = (exchange.peer_index + 1) % exchange.peers.size();
        }
    }

    [[nodiscard]] auto next_message_id() -> std::uint16_t {
        return static_cast<std::uint16_t>(_message_id_counter.fetch_add(1));
    }

    auto handle_datagram(std::uint8_t* data, int length, const cantcoap_detail::peer_address& from)
        -> void {
        std::vector<std::byte> bytes(reinterpret_cast<std::byte*>(data),
                                     reinterpret_cast<std::byte*>(data) + length);
        std::optional<oscore::request_binding> binding_for_response;

        // Parse first to recover the token, then verify: the binding needed to
        // verify is per-exchange, and the token is what identifies it.
        CoapPDU probe(data, length);
        if (probe.validate() != 1) {
            return;  // Malformed: drop, stay alive (Requirement 6.4).
        }
        std::string token(reinterpret_cast<const char*>(probe.getTokenPointer()),
                          static_cast<std::size_t>(probe.getTokenLength()));

        const std::lock_guard lock(_mutex);
        const auto it = _pending.find(token);
        if (it == _pending.end()) {
            return;  // No such exchange, or already settled: nothing to do.
        }
        auto& exchange = *it->second;

        std::vector<std::byte> plain = bytes;
        if (exchange.context && !exchange.raw) {
            try {
                const auto outer = oscore::parse_message(bytes);
                const auto inner = exchange.context->unprotect_response(outer, exchange.binding);
                plain = oscore::serialize_message(inner);
            } catch (const std::exception&) {
                if (_edhoc_bootstrap &&
                    static_cast<int>(probe.getCode()) == CoapPDU::COAP_UNAUTHORIZED &&
                    !cantcoap_detail::has_option(probe, oscore::coap_option_oscore)) {
                    // An unprotected 4.01 is how an EDHOC-bootstrapped server
                    // says it holds no context matching ours -- it restarted,
                    // or bootstrapped again with someone else. Drop the context
                    // so the next request runs the handshake again, and fail
                    // this one now rather than at its timeout.
                    //
                    // Unauthenticated, so an on-path attacker can force a
                    // re-handshake with it; that attacker could equally drop
                    // every datagram, so it gains nothing it did not have.
                    if (_oscore == exchange.context) {
                        _oscore.reset();
                    }
                    settle_reject(exchange,
                                  std::make_exception_ptr(coap_client_error(
                                      CoapPDU::COAP_UNAUTHORIZED,
                                      "CoAP request to " + exchange.message->target_endpoint +
                                          ": the peer holds no matching OSCORE context; the "
                                          "next request will run the EDHOC bootstrap again")));
                    _pending.erase(token);
                }
                return;  // Undecryptable: drop (Requirement 6.4).
            }
        }
        CoapPDU pdu(reinterpret_cast<std::uint8_t*>(plain.data()), static_cast<int>(plain.size()));
        if (pdu.validate() != 1) {
            return;
        }
        if (is_duplicate(from.key(), pdu.getMessageID(), token)) {
            return;  // Requirement 4.4.
        }
        handle_response_locked(exchange, token, pdu);
    }

    auto handle_response_locked(pending_exchange& exchange, const std::string& token, CoapPDU& pdu)
        -> void {
        const auto options = cantcoap_detail::scan_options(pdu);
        const auto code = pdu.getCode();

        // 2.31 Continue: the server took this request block and wants the next.
        if (static_cast<int>(code) == 0x5F && options.block1 && options.block1->more_blocks) {
            ++exchange.request_block;
            transmit_locked(exchange, token);
            return;
        }
        if (code >= CoapPDU::COAP_BAD_REQUEST) {
            settle_reject(exchange, exception_for_code(code, exchange.message->target_endpoint));
            _pending.erase(token);
            return;
        }

        if (!exchange.response_format && options.content_format) {
            exchange.response_format = options.content_format;
        }
        const auto* payload = pdu.getPayloadPointer();
        const auto payload_length = pdu.getPayloadLength();
        if (payload != nullptr && payload_length > 0) {
            const auto* start = reinterpret_cast<const std::byte*>(payload);
            exchange.accumulated.insert(exchange.accumulated.end(), start, start + payload_length);
        }

        // Block2: a response arriving in slices (Requirement 5.1).
        if (options.block2 && options.block2->more_blocks) {
            exchange.response_block = options.block2->block_number + 1;
            exchange.block_size = options.block2->block_size;
            // The request body is already delivered; the continuation only asks.
            exchange.full_request.clear();
            exchange.request_block = 0;
            transmit_locked(exchange, token);
            return;
        }

        std::string media_type = exchange.request_media_type;
        if (exchange.response_format && !exchange.raw) {
            const auto resolved = kythira::coap_utils::registry_media_type_for_content_format(
                _registry, kythira::coap_utils::parse_content_format(*exchange.response_format));
            if (!resolved) {
                settle_reject(
                    exchange,
                    std::make_exception_ptr(coap_unsupported_content_format_error(
                        "CoAP Content-Format " + std::to_string(*exchange.response_format))));
                _pending.erase(token);
                return;
            }
            media_type = *resolved;
        }
        if (!exchange.settled) {
            exchange.settled = true;
            _deferred_settlements.emplace_back(
                [resolve = exchange.message->resolve_callback,
                 body = std::move(exchange.accumulated),
                 media_type]() mutable { resolve(std::move(body), media_type); });
        }
        _pending.erase(token);
    }

    // Every exchange is settled with `_mutex` held, but its callback runs
    // only once the lock is released (run_deferred_settlements): settling
    // fulfils the caller's promise, and a future backend that runs
    // continuations inline -- Folly's, with no executor attached -- then runs
    // the caller's continuation right here. node<Types> answers a failed
    // AppendEntries by sending the next one from that continuation, which
    // re-enters send_rpc() and takes `_mutex` again on this same thread.
    // Called on the loop thread only, as is every caller of these two.
    auto settle_reject(pending_exchange& exchange, std::exception_ptr error) -> void {
        if (!exchange.settled) {
            exchange.settled = true;
            _deferred_settlements.emplace_back(
                [reject = exchange.message->reject_callback, error] { reject(error); });
        }
    }

    auto run_deferred_settlements() -> void {
        std::vector<std::function<void()>> settlements;
        {
            const std::lock_guard lock(_mutex);
            settlements.swap(_deferred_settlements);
        }
        for (auto& settle : settlements) {
            settle();
        }
    }

    [[nodiscard]] static auto exception_for_code(CoapPDU::Code code, const std::string& endpoint)
        -> std::exception_ptr {
        const auto value = static_cast<std::uint8_t>(code);
        const std::string context = "CoAP request to " + endpoint;
        if (value >= CoapPDU::COAP_INTERNAL_SERVER_ERROR) {
            return std::make_exception_ptr(coap_server_error(value, context + ": server error"));
        }
        return std::make_exception_ptr(coap_client_error(value, context + ": client error"));
    }

    /// Requirement 4.4: suppress an exchange seen recently. Keyed on (peer,
    /// Message ID, token), not the Message ID alone: one socket talks to every
    /// server, and each numbers its separate responses independently.
    [[nodiscard]] auto is_duplicate(const std::string& peer, std::uint16_t message_id,
                                    std::string_view token) -> bool {
        return _seen.check_and_record(peer, message_id, token);
    }

    /// Retransmission with exponential backoff, and expiry (Requirements 4.1,
    /// 4.2). Runs on every loop tick, so it needs no timer thread.
    auto service_timers() -> void {
        std::vector<std::pair<std::string, std::exception_ptr>> to_reject;
        {
            const std::lock_guard lock(_mutex);
            const auto now = std::chrono::steady_clock::now();
            for (auto& [token, exchange] : _pending) {
                if (!exchange || exchange->settled) {
                    continue;
                }
                if (now >= exchange->expiry) {
                    forget_dtls_sessions(*exchange);
                    to_reject.emplace_back(
                        token, std::make_exception_ptr(coap_timeout_error(
                                   "CoAP request to " + exchange->message->target_endpoint +
                                   " timed out")));
                    continue;
                }
                if (!exchange->message->is_confirmable || now < exchange->deadline) {
                    continue;
                }
                if (exchange->retransmissions >= _config.max_retransmit) {
                    forget_dtls_sessions(*exchange);
                    to_reject.emplace_back(
                        token, std::make_exception_ptr(coap_timeout_error(
                                   "CoAP request to " + exchange->message->target_endpoint +
                                   " exhausted " + std::to_string(_config.max_retransmit) +
                                   " retransmissions")));
                    continue;
                }
                ++exchange->retransmissions;
                exchange->message->retransmission_count = exchange->retransmissions;
                exchange->backoff *= 2;
                exchange->deadline = now + exchange->backoff;
                // No reply yet: the current address may be unreachable, so
                // the retransmission tries the next one.
                exchange->peer_index = (exchange->peer_index + 1) % exchange->peers.size();
                send_to_peer(*exchange);
            }
            for (auto& [token, error] : to_reject) {
                if (const auto it = _pending.find(token); it != _pending.end()) {
                    settle_reject(*it->second, error);
                    _pending.erase(it);
                }
            }
        }
    }

    /// An exchange that went unanswered over DTLS may mean the server lost its
    /// half of the session (it restarted without a close_notify reaching us).
    /// No record we send on this session can then ever be read, so forget it:
    /// the next request handshakes afresh instead of failing forever. Every
    /// address the exchange rotated through is forgotten, since any of them
    /// may hold the stale session.
    auto forget_dtls_sessions(const pending_exchange& exchange) -> void {
        if (_dtls) {
            for (const auto& peer : exchange.peers) {
                _dtls->reset(peer);
            }
        }
    }
#endif  // CANTCOAP_AVAILABLE

    serializer_type _serializer;
    serializer_registry_type _registry;
    peer_capability_cache<NodeId> _capability_cache;
    std::unordered_map<NodeId, std::string> _node_id_to_endpoint;
    kythira::coap_client_config _config;
    metrics_type _metrics;
    coap_security_config _security{};
    /// Guarded by `_mutex`: replaced by the EDHOC bootstrap from a caller's
    /// thread, read on the loop thread.
    std::shared_ptr<oscore::security_context> _oscore;
    /// Set when the OSCORE context is to be derived by EDHOC rather than
    /// configured.
    bool _edhoc_bootstrap{false};
    /// Serialises EDHOC bootstraps, so concurrent first RPCs run one handshake.
    std::mutex _bootstrap_mutex;
    /// Callbacks of exchanges settled under `_mutex`, run by the loop once it
    /// is released; see settle_reject(). Guarded by `_mutex`.
    std::vector<std::function<void()>> _deferred_settlements;
    /// Set in DTLS mode. Touched only on the loop thread (and by the destructor
    /// once the loop has stopped).
    std::unique_ptr<cantcoap_detail::dtls_layer> _dtls;

    mutable std::mutex _mutex;
    std::unordered_map<std::string, std::unique_ptr<pending_exchange>> _pending;
    std::vector<std::string> _to_start;
    coap_exchange_table _seen;
    bool _shutting_down{false};
    std::atomic<std::uint64_t> _token_counter{1};
    const coap_utils::token_scrambler _token_scrambler;
    /// RFC 7252 Section 4.4: the initial Message ID SHOULD be randomized, so
    /// a restarted client does not replay the IDs its predecessor used.
    std::atomic<std::uint16_t> _message_id_counter{
        static_cast<std::uint16_t>(std::random_device{}())};
    std::mt19937 _rng{std::random_device{}()};

#ifdef CANTCOAP_AVAILABLE
    cantcoap_detail::udp_socket _socket;
    std::jthread _thread;
#endif
};

// ---------------------------------------------------------------------------
// Server
// ---------------------------------------------------------------------------
//
// `NodeId` is the type the requests' node ids are decoded into
// (.kiro/specs/cloud-composite-node-ids/, Requirement 9.2); it defaults to
// `std::uint64_t`, so `coap_cantcoap_server<Types>` is the numeric server.
template<typename Types, typename NodeId = std::uint64_t>
requires kythira::transport_types<Types>
class coap_cantcoap_server {
public:
    using node_id_type = NodeId;
    template<typename T> using future_template = typename Types::template future_template<T>;
    using serializer_type = typename Types::serializer_type;
    using serializer_registry_type = typename Types::serializer_registry_type;
    using metrics_type = typename Types::metrics_type;
    using executor_type = typename Types::executor_type;
    using address_type = std::string;
    using port_type = std::uint16_t;

    coap_cantcoap_server(std::string bind_address, std::uint16_t bind_port,
                         kythira::coap_server_config config, metrics_type metrics)
        : _registry{},
          _bind_address{std::move(bind_address)},
          _bind_port{bind_port},
          _actual_bound_port{bind_port},
          _config{std::move(config)},
          _metrics{std::move(metrics)},
          _seen{coap_exchange_lifetime,
                coap_reply_cache_limits{_config.duplicate_reply_cache_bytes}} {
        kythira::coap_utils::validate_registry_content_formats(_registry);
        auto [selected, security] = cantcoap_detail::plan_security(_config, "server");
        // Not member initializers: all four derive from plan_security(), which
        // reads the already-initialised _config.
        // NOLINTBEGIN(cppcoreguidelines-prefer-member-initializer)
        _secure = selected == cantcoap_detail::channel::oscore;
        _dtls_requested = selected == cantcoap_detail::channel::dtls;
        // When EDHOC is asked for, the context arrives when a peer runs the
        // handshake against /.well-known/edhoc. Until then this server serves
        // that resource and nothing else.
        _edhoc_bootstrap = _secure && cantcoap_detail::wants_edhoc(security);
        _security = std::move(security);
        // NOLINTEND(cppcoreguidelines-prefer-member-initializer)
    }

    ~coap_cantcoap_server() { stop(); }

    coap_cantcoap_server(const coap_cantcoap_server&) = delete;
    auto operator=(const coap_cantcoap_server&) -> coap_cantcoap_server& = delete;
    coap_cantcoap_server(coap_cantcoap_server&&) = delete;
    auto operator=(coap_cantcoap_server&&) -> coap_cantcoap_server& = delete;

    // --- network_server concept surface ---

    auto register_request_vote_handler(std::function<kythira::request_vote_response<>(
                                           const kythira::request_vote_request<NodeId>&)>
                                           handler) -> void {
        const std::lock_guard lock(_mutex);
        _request_vote_handler = std::move(handler);
    }

    auto register_append_entries_handler(std::function<kythira::append_entries_response<>(
                                             const kythira::append_entries_request<NodeId>&)>
                                             handler) -> void {
        const std::lock_guard lock(_mutex);
        _append_entries_handler = std::move(handler);
    }

    auto register_install_snapshot_handler(std::function<kythira::install_snapshot_response<>(
                                               const kythira::install_snapshot_request<NodeId>&)>
                                               handler) -> void {
        const std::lock_guard lock(_mutex);
        _install_snapshot_handler = std::move(handler);
    }

    /// Optional extension (network_server_with_timeout_now). Until one is
    /// registered, `/raft/timeout_now` answers 5.01 Not Implemented.
    auto register_timeout_now_handler(
        std::function<kythira::timeout_now_response<>(const kythira::timeout_now_request<NodeId>&)>
            handler) -> void {
        if (!handler) {
            throw std::invalid_argument("timeout_now handler must not be empty");
        }
        const std::lock_guard lock(_mutex);
        _timeout_now_handler = std::move(handler);
    }

    /// Optional extension (network_server_with_log_fetch). Until one is
    /// registered, `/raft/fetch_log_entries` answers 5.01 Not Implemented.
    auto register_fetch_log_entries_handler(
        std::function<kythira::fetch_log_entries_response<NodeId>(
            const kythira::fetch_log_entries_request<NodeId>&)>
            handler) -> void {
        if (!handler) {
            throw std::invalid_argument("fetch_log_entries handler must not be empty");
        }
        const std::lock_guard lock(_mutex);
        _fetch_log_entries_handler = std::move(handler);
    }

    /// Optional extension (network_server_with_pre_vote). Until one is
    /// registered, `/raft/request_pre_vote` answers 5.01 Not Implemented.
    auto register_request_pre_vote_handler(std::function<kythira::request_pre_vote_response<>(
                                               const kythira::request_pre_vote_request<NodeId>&)>
                                               handler) -> void {
        if (!handler) {
            throw std::invalid_argument("request_pre_vote handler must not be empty");
        }
        const std::lock_guard lock(_mutex);
        _request_pre_vote_handler = std::move(handler);
    }

    /// Batched AppendEntries; see the client's note. `/raft/append_entries_batch`
    /// answers 5.01 until a handler is registered, 4.13 to a batch over
    /// `max_append_entries_batch_members` before any member runs, and 4.04
    /// to a request protected with OSCORE.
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
        if (!handler) {
            throw std::invalid_argument("append_entries_batch handler must not be empty");
        }
        const std::lock_guard lock(_mutex);
        _append_entries_batch_handler = std::move(handler);
    }

    auto start() -> void {
        if (_running.load()) {
            return;
        }
#ifdef CANTCOAP_AVAILABLE
        if (_secure && !_edhoc_bootstrap) {
            set_oscore(std::make_shared<oscore::security_context>(
                std::get<oscore_credentials>(_security.credentials)));
        }
        if (_dtls_requested) {
            // Key material is loaded here, before any socket exists, so a
            // server with unusable credentials never starts listening.
            _dtls = std::make_unique<cantcoap_detail::dtls_layer>(
                _security, coap_security_role::server,
                [this](const cantcoap_detail::peer_address& peer, const std::uint8_t* data,
                       std::size_t length) { _socket.send_to(peer, data, length); });
        }
        // One AF_INET6 socket with IPV6_V6ONLY off, so v4 peers arrive
        // v4-mapped. _bind_address is recorded for parity with the other
        // backends and for diagnostics; this binds the wildcard, as they do.
        try {
            _socket.open(_bind_port);
        } catch (...) {
            _dtls.reset();
            throw;
        }
        _actual_bound_port = _socket.bound_port();
        _running.store(true);
        _thread = std::jthread([this](std::stop_token stop) { run_loop(stop); });
#else
        throw coap_transport_error(
            "cantcoap CoAP backend unavailable: rebuild with the vcpkg 'coap-cantcoap' feature so "
            "CANTCOAP_AVAILABLE is defined");
#endif
    }

    auto stop() -> void {
#ifdef CANTCOAP_AVAILABLE
        // Wake an EDHOC responder first: the loop may be blocked handing it a
        // message, and only the responder giving up releases it.
        if (const auto channel = current_edhoc_channel()) {
            channel->abandon();
        }
        if (_thread.joinable()) {
            _thread.request_stop();
            _thread.join();
        }
        if (_edhoc_thread.joinable()) {
            _edhoc_thread.join();
        }
        {
            const std::lock_guard lock(_edhoc_mutex);
            _edhoc_channel.reset();
        }
        if (_dtls) {
            // close_notify while the socket is still open: it is what tells
            // each client to handshake again with whatever listens here next.
            _dtls->close_all();
            _dtls.reset();
        }
        _socket.close();
        set_oscore(nullptr);
        {
            const std::lock_guard lock(_mutex);
            _block1_assembly.clear();
            _outer_block1.clear();
            _block2_responses.clear();
            _seen.clear();
        }
#endif
        _running.store(false);
    }

    [[nodiscard]] auto is_running() const -> bool { return _running.load(); }

    /// The UDP port actually bound by start(). Differs from the constructor's
    /// port when that was 0 (ephemeral); before start() it reports the
    /// requested port unchanged, matching the other backends.
    [[nodiscard]] auto bound_port() const -> port_type { return _actual_bound_port; }

    /// What the server did with duplicate requests
    /// (.kiro/specs/coap-cantcoap-duplicate-replay/ Requirement 5.2).
    struct duplicate_reply_stats {
        /// Duplicates answered by resending the stored reply.
        std::uint64_t replayed;
        /// Duplicates dropped because no reply was stored for them: still being
        /// handled, non-confirmable, answered with nothing, or the reply had
        /// expired or been evicted.
        std::uint64_t dropped_without_reply;
        /// Stored replies evicted to stay within duplicate_reply_cache_bytes.
        std::uint64_t evicted;
    };

    [[nodiscard]] auto duplicate_stats() const -> duplicate_reply_stats {
        const std::lock_guard lock(_mutex);
        return {_duplicates_replayed.load(), _duplicates_dropped.load(), _seen.replies().evicted};
    }

    [[nodiscard]] static constexpr auto backend_available() -> bool {
#ifdef CANTCOAP_AVAILABLE
        return true;
#else
        return false;
#endif
    }

private:
#ifdef CANTCOAP_AVAILABLE
    auto run_loop(std::stop_token stop) -> void {
        std::vector<std::uint8_t> buffer(cantcoap_max_datagram);
        while (!stop.stop_requested()) {
            pollfd fds{};
            fds.fd = _socket.fd();
            fds.events = POLLIN;
            const int ready = ::poll(&fds, 1, cantcoap_poll_interval_ms);
            if (_dtls) {
                // Handshake retransmission; the datagram path below never
                // throws out of the DTLS layer, so neither does this.
                _dtls->service_timers();
                (void)_dtls->take_failures();  // nobody to tell on this side
            }
            if (ready <= 0 || (fds.revents & POLLIN) == 0) {
                continue;
            }
            cantcoap_detail::peer_address from;
            const auto received = _socket.receive_from(buffer.data(), buffer.size(), from);
            if (received <= 0) {
                continue;
            }
            // Every failure below is a drop, never a throw out of the loop: a
            // malformed or undecryptable datagram must not take the server down
            // (Requirement 6.4, and the robustness test that checks it).
            try {
                if (_dtls) {
                    for (auto& plain :
                         _dtls->receive(from, buffer.data(), static_cast<std::size_t>(received))) {
                        handle_datagram(reinterpret_cast<std::uint8_t*>(plain.data()),
                                        static_cast<int>(plain.size()), from);
                    }
                } else {
                    handle_datagram(buffer.data(), static_cast<int>(received), from);
                }
            } catch (const std::exception&) {
                // Swallowed deliberately; the peer sees a timeout, we stay up.
            }
        }
    }

    /// The message layer: duplicate detection on the outer message, then
    /// serve() for anything new.
    ///
    /// The check runs before OSCORE and EDHOC on purpose. A retransmitted
    /// OSCORE request repeats its Partial IV, so a check after verification is
    /// never reached: the replay window rejects the copy first. And the reply
    /// stored is the one finish_reply() sent, already OSCORE-protected, so a
    /// replay sends the same ciphertext again instead of encrypting a second
    /// time under one nonce. An EDHOC message is never handed to the responder
    /// twice; a lost message_2 is answered by resending it.
    auto handle_datagram(std::uint8_t* data, int length, const cantcoap_detail::peer_address& from)
        -> void {
        CoapPDU outer(data, length);
        if (outer.validate() != 1) {
            return;  // Malformed: no Message ID to key on, nothing to answer.
        }
        if (outer.getType() == CoapPDU::COAP_ACKNOWLEDGEMENT ||
            outer.getType() == CoapPDU::COAP_RESET) {
            return;  // This server sends no confirmable messages to be acknowledged.
        }
        const auto peer = from.key();
        const auto message_id = outer.getMessageID();
        const auto token = cantcoap_detail::token_of(outer);
        const bool confirmable = outer.getType() == CoapPDU::COAP_CONFIRMABLE;

        coap_duplicate_lookup lookup;
        {
            const std::lock_guard lock(_mutex);
            lookup = _seen.classify(peer, message_id, token);
        }
        switch (lookup.kind) {
            case coap_duplicate_kind::replay:
                // Outside _mutex: a DTLS send takes the layer's own locks. The
                // shared pointer keeps the bytes alive past a concurrent eviction.
                // Count before sending: a peer that reads duplicate_stats() as
                // soon as the replayed reply reaches it must already see it.
                ++_duplicates_replayed;
                transmit(from, *lookup.reply);
                return;
            case coap_duplicate_kind::drop:
                ++_duplicates_dropped;
                return;
            case coap_duplicate_kind::fresh:
                break;
        }

        // serve() runs inline on this thread, so the one reply it sends, if
        // any, lands here. Only a confirmable request's reply is kept: the
        // answer to a non-confirmable one is not repeated (RFC 7252 Section
        // 4.5), and a request answered with nothing stays recorded so its
        // copies are dropped rather than handled again.
        _sent_reply.reset();
        const auto keep_reply = [&] {
            if (confirmable && _sent_reply) {
                const std::lock_guard lock(_mutex);
                _seen.attach_reply(peer, message_id, token, std::move(*_sent_reply));
            }
            _sent_reply.reset();
        };
        try {
            serve(data, length, from);
        } catch (...) {
            keep_reply();
            throw;
        }
        keep_reply();
    }

    /// Everything above the message layer, for a request seen for the first
    /// time: EDHOC routing, OSCORE verification, Block1 and the handlers.
    auto serve(std::uint8_t* data, int length, const cantcoap_detail::peer_address& from) -> void {
        std::vector<std::byte> plain(reinterpret_cast<std::byte*>(data),
                                     reinterpret_cast<std::byte*>(data) + length);
        oscore::request_binding binding;

        // Snapshot once: the EDHOC responder thread may install a new context
        // at any moment, and one request must be verified and answered under
        // the same one.
        _reply_context = current_oscore();

        if (_edhoc_bootstrap) {
            CoapPDU probe(data, length);
            if (probe.validate() != 1) {
                return;
            }
            if (!cantcoap_detail::has_option(probe, oscore::coap_option_oscore)) {
                // EDHOC runs before any Security Context exists, so its
                // messages arrive unprotected. That is the *only* thing an
                // OSCORE server answers in the clear, and only on this one
                // resource; any other plaintext request gets an unprotected
                // 4.01, as RFC 8613 Section 8.2 asks.
                _reply_context = nullptr;
                if (cantcoap_detail::read_uri_path(probe) == edhoc_well_known_path) {
                    handle_edhoc_request(probe, from);
                } else {
                    send_error(probe, from, binding, CoapPDU::COAP_UNAUTHORIZED);
                }
                return;
            }
            if (!_reply_context) {
                // Protected, but under a context this server does not hold --
                // the client bootstrapped with an earlier incarnation of it.
                // The unprotected 4.01 is what makes it bootstrap again.
                send_error(probe, from, binding, CoapPDU::COAP_UNAUTHORIZED);
                return;
            }
        }

        if (_reply_context) {
            try {
                auto outer = oscore::parse_message(plain);
                if (const auto block1 = oscore::find_block_option(outer, 27)) {
                    // Outer Block1: the client split the protected message
                    // itself, as libcoap's does, so no single block of it
                    // verifies. RFC 8613 Section 4.1.3.4.2 has the receiver
                    // reassemble first and verify the whole; the outer
                    // replies until then are unprotected.
                    block1_result taken;
                    {
                        const std::lock_guard lock(_mutex);
                        taken = _outer_block1.offer(
                            from.key(), block1->number, block1->more, block1->size(), outer.payload,
                            _config.max_request_size, _config.max_concurrent_sessions);
                    }
                    if (taken.outcome != block1_outcome::complete) {
                        CoapPDU probe(data, length);
                        _reply_context = nullptr;
                        if (taken.outcome == block1_outcome::more) {
                            block_option echo;
                            echo.block_number = block1->number;
                            echo.more_blocks = true;
                            echo.block_size = static_cast<std::uint32_t>(block1->size());
                            send_continue(probe, from, binding, echo);
                        } else {
                            send_error(probe, from, binding,
                                       taken.outcome == block1_outcome::incomplete
                                           ? static_cast<CoapPDU::Code>(0x88)  // 4.08
                                       : taken.outcome == block1_outcome::too_large
                                           ? CoapPDU::COAP_REQUEST_ENTITY_TOO_LARGE
                                           : CoapPDU::COAP_SERVICE_UNAVAILABLE);
                        }
                        return;
                    }
                    // Block1, Size1 and Request-Tag describe the transfer, not
                    // the request, and are not covered by the AEAD.
                    std::erase_if(outer.options, [](const oscore::coap_option& option) {
                        return option.number == 27 || option.number == 60 || option.number == 292;
                    });
                    outer.payload = std::move(taken.body);
                    outer.has_payload = !outer.payload.empty();
                }
                const auto inner = _reply_context->unprotect_request(outer, binding);
                plain = oscore::serialize_message(inner);
            } catch (const std::exception&) {
                if (_edhoc_bootstrap) {
                    // Same reasoning as above: the client's context is not
                    // this one, so tell it, unprotected, to bootstrap again.
                    CoapPDU probe(data, length);
                    _reply_context = nullptr;
                    send_error(probe, from, binding, CoapPDU::COAP_UNAUTHORIZED);
                }
                return;  // Unverifiable: drop without a handler ever seeing it.
            }
        }

        CoapPDU pdu(reinterpret_cast<std::uint8_t*>(plain.data()), static_cast<int>(plain.size()));
        if (pdu.validate() != 1) {
            return;  // Malformed.
        }
        if (pdu.getCode() != CoapPDU::COAP_POST) {
            send_error(pdu, from, binding, CoapPDU::COAP_METHOD_NOT_ALLOWED);
            return;
        }

        const std::lock_guard lock(_mutex);
        const auto path = cantcoap_detail::read_uri_path(pdu);
        const auto options = cantcoap_detail::scan_options(pdu);

        std::vector<std::byte> body;
        const auto* payload = pdu.getPayloadPointer();
        const auto payload_length = pdu.getPayloadLength();
        if (payload != nullptr && payload_length > 0) {
            const auto* start = reinterpret_cast<const std::byte*>(payload);
            body.assign(start, start + payload_length);
        }

        // Block1 reassembly (Requirement 5.1). Keyed by path: this backend
        // holds one exchange per peer at a time, which is what the Raft
        // transport actually does. A retransmitted block never gets here --
        // handle_datagram() replays its 2.31 -- so a lost reply cannot reset
        // or extend the buffer.
        if (options.block1) {
            const auto expected =
                static_cast<std::size_t>(options.block1->block_number) * options.block1->block_size;
            if (options.block1->block_number == 0) {
                _block1_assembly.clear();
            }
            if (expected != _block1_assembly.size()) {
                _block1_assembly.clear();
                send_error(pdu, from, binding, CoapPDU::COAP_REQUEST_ENTITY_TOO_LARGE);
                return;
            }
            if (_block1_assembly.size() + body.size() > _config.max_request_size) {
                _block1_assembly.clear();
                send_error(pdu, from, binding, CoapPDU::COAP_REQUEST_ENTITY_TOO_LARGE);
                return;
            }
            _block1_assembly.insert(_block1_assembly.end(), body.begin(), body.end());
            if (options.block1->more_blocks) {
                send_continue(pdu, from, binding, *options.block1);
                return;
            }
            body = std::move(_block1_assembly);
            _block1_assembly.clear();
        }

        // Block2 continuation (Requirement 5.1). The client asks for block N>0
        // without repeating the request body, so the response encoded for
        // block 0 is served from _block2_responses rather than by running the
        // handler again on an empty body -- which also keeps every slice from
        // the same response even if the handler's answer would have changed.
        const auto block2_key = from.key() + '\0' + cantcoap_detail::token_of(pdu);
        if (options.block2 && options.block2->block_number > 0) {
            const auto stored = _block2_responses.find(block2_key);
            if (stored == _block2_responses.end()) {
                // 4.08 Request Entity Incomplete; cantcoap's enum stops short.
                send_error(pdu, from, binding, static_cast<CoapPDU::Code>(0x88));
                return;
            }
            send_content(pdu, from, binding, stored->second.body, stored->second.media_type,
                         options.block2->block_number);
            const auto served_to = (static_cast<std::size_t>(options.block2->block_number) + 1) *
                                   response_block_size();
            if (served_to >= stored->second.body.size()) {
                _block2_responses.erase(stored);
            }
            return;
        }

        // Content negotiation, exactly as the other two backends do it.
        std::string request_media_type = _registry.default_media_type();
        if (options.content_format) {
            const auto resolved = kythira::coap_utils::registry_media_type_for_content_format(
                _registry, kythira::coap_utils::parse_content_format(*options.content_format));
            if (!resolved) {
                send_error(pdu, from, binding, CoapPDU::COAP_UNSUPPORTED_CONTENT_FORMAT);
                return;
            }
            request_media_type = *resolved;
        }
        std::string response_media_type = request_media_type;
        if (!options.accepted_formats.empty()) {
            std::vector<std::string> accepted;
            for (const auto format : options.accepted_formats) {
                if (const auto resolved =
                        kythira::coap_utils::registry_media_type_for_content_format(
                            _registry, kythira::coap_utils::parse_content_format(format))) {
                    accepted.push_back(*resolved);
                }
            }
            const auto selected = _registry.select_output_media_type(accepted);
            if (!selected) {
                send_error(pdu, from, binding, CoapPDU::COAP_NOT_ACCEPTABLE);
                return;
            }
            response_media_type = *selected;
        }

        std::vector<std::byte> encoded;
        try {
            if (path == cantcoap_request_vote_path) {
                if (!_request_vote_handler) {
                    send_error(pdu, from, binding, CoapPDU::COAP_NOT_IMPLEMENTED);
                    return;
                }
                encoded = _registry.encode_with(
                    response_media_type,
                    _request_vote_handler(
                        _registry.template decode_with<kythira::request_vote_request<NodeId>>(
                            request_media_type, body)));
            } else if (path == cantcoap_append_entries_path) {
                if (!_append_entries_handler) {
                    send_error(pdu, from, binding, CoapPDU::COAP_NOT_IMPLEMENTED);
                    return;
                }
                encoded = _registry.encode_with(
                    response_media_type,
                    _append_entries_handler(
                        _registry.template decode_with<kythira::append_entries_request<NodeId>>(
                            request_media_type, body)));
            } else if (path == cantcoap_install_snapshot_path) {
                if (!_install_snapshot_handler) {
                    send_error(pdu, from, binding, CoapPDU::COAP_NOT_IMPLEMENTED);
                    return;
                }
                encoded = _registry.encode_with(
                    response_media_type,
                    _install_snapshot_handler(
                        _registry.template decode_with<kythira::install_snapshot_request<NodeId>>(
                            request_media_type, body)));
            } else if (path == cantcoap_timeout_now_path) {
                if (!_timeout_now_handler) {
                    send_error(pdu, from, binding, CoapPDU::COAP_NOT_IMPLEMENTED);
                    return;
                }
                encoded = _registry.encode_with(
                    response_media_type,
                    _timeout_now_handler(
                        _registry.template decode_with<kythira::timeout_now_request<NodeId>>(
                            request_media_type, body)));
            } else if (path == cantcoap_fetch_log_entries_path) {
                if (!_fetch_log_entries_handler) {
                    send_error(pdu, from, binding, CoapPDU::COAP_NOT_IMPLEMENTED);
                    return;
                }
                encoded = _registry.encode_with(
                    response_media_type,
                    _fetch_log_entries_handler(
                        _registry.template decode_with<kythira::fetch_log_entries_request<NodeId>>(
                            request_media_type, body)));
            } else if (path == cantcoap_request_pre_vote_path) {
                if (!_request_pre_vote_handler) {
                    send_error(pdu, from, binding, CoapPDU::COAP_NOT_IMPLEMENTED);
                    return;
                }
                encoded = _registry.encode_with(
                    response_media_type,
                    _request_pre_vote_handler(
                        _registry.template decode_with<kythira::request_pre_vote_request<NodeId>>(
                            request_media_type, body)));
            } else if (k_batches_append_entries && !_reply_context &&
                       path == cantcoap_append_entries_batch_path) {
                if constexpr (k_batches_append_entries) {
                    if (!_append_entries_batch_handler) {
                        send_error(pdu, from, binding, CoapPDU::COAP_NOT_IMPLEMENTED);
                        return;
                    }
                    const auto batch =
                        _registry.template decode_with<append_entries_batch_request_type>(
                            request_media_type, body);
                    // Refused whole, before any member reaches a group
                    // (multi-raft-message-batching Requirement 5.4).
                    if (batch._members.size() > _config.max_append_entries_batch_members) {
                        send_error(pdu, from, binding, CoapPDU::COAP_REQUEST_ENTITY_TOO_LARGE);
                        return;
                    }
                    encoded = _registry.encode_with(response_media_type,
                                                    _append_entries_batch_handler(batch));
                }
            } else {
                send_error(pdu, from, binding, CoapPDU::COAP_NOT_FOUND);
                return;
            }
        } catch (const std::exception&) {
            send_error(pdu, from, binding, CoapPDU::COAP_INTERNAL_SERVER_ERROR);
            return;
        }

        if (encoded.size() > response_block_size()) {
            remember_block2_response(block2_key, encoded, response_media_type);
        }
        send_content(pdu, from, binding, encoded, response_media_type, 0);
    }

    /// The Block2 slice size send_content() uses.
    [[nodiscard]] auto response_block_size() const -> std::size_t {
        return _config.enable_block_transfer &&
                       kythira::coap_utils::is_valid_block_size(_config.max_block_size)
                   ? _config.max_block_size
                   : 1024;
    }

    /// Keep a multi-block response for its continuations. Bounded: entries a
    /// client abandoned age out after block2_response_lifetime, and past
    /// max_block2_responses the oldest goes first.
    auto remember_block2_response(const std::string& key, const std::vector<std::byte>& body,
                                  const std::string& media_type) -> void {
        const auto now = std::chrono::steady_clock::now();
        std::erase_if(_block2_responses, [now](const auto& entry) {
            return now - entry.second.stored_at > block2_response_lifetime;
        });
        if (_block2_responses.size() >= max_block2_responses) {
            const auto oldest = std::ranges::min_element(
                _block2_responses, {}, [](const auto& entry) { return entry.second.stored_at; });
            _block2_responses.erase(oldest);
        }
        _block2_responses.insert_or_assign(key, block2_response{body, media_type, now});
    }

    /// Build a reply that echoes the request's token and Message ID, as a
    /// piggy-backed ACK when the request was confirmable.
    [[nodiscard]] auto begin_reply(CoapPDU& request, CoapPDU::Code code)
        -> std::unique_ptr<CoapPDU> {
        auto reply = std::make_unique<CoapPDU>();
        reply->setVersion(1);
        reply->setType(request.getType() == CoapPDU::COAP_CONFIRMABLE
                           ? CoapPDU::COAP_ACKNOWLEDGEMENT
                           : CoapPDU::COAP_NON_CONFIRMABLE);
        reply->setCode(code);
        reply->setMessageID(request.getMessageID());
        reply->setToken(request.getTokenPointer(),
                        static_cast<std::uint8_t>(request.getTokenLength()));
        return reply;
    }

    auto finish_reply(CoapPDU& reply, const cantcoap_detail::peer_address& to,
                      const oscore::request_binding& binding) -> void {
        const auto* start = reinterpret_cast<const std::byte*>(reply.getPDUPointer());
        std::vector<std::byte> bytes(start, start + reply.getPDULength());
        if (_reply_context) {
            const auto inner = oscore::parse_message(bytes);
            bytes = oscore::serialize_message(_reply_context->protect_response(inner, binding));
        }
        // Kept before DTLS: a replay must go out as a fresh DTLS record, but
        // as these exact CoAP (and OSCORE) bytes.
        _sent_reply = bytes;
        transmit(to, bytes);
    }

    auto transmit(const cantcoap_detail::peer_address& to, const std::vector<std::byte>& bytes)
        -> void {
        if (_dtls) {
            _dtls->send(to, bytes);
        } else {
            _socket.send_to(to, bytes.data(), bytes.size());
        }
    }

    /// Serve one EDHOC message on `/.well-known/edhoc`.
    ///
    /// The responder half of the handshake blocks in receive(), so it runs on
    /// its own thread and this handler rendezvouses with it: hand the inbound
    /// message over, wait for the reply, send it back. That blocks this loop
    /// for as long as the responder's elliptic-curve work takes, which is
    /// milliseconds; the alternative, a reply sent later from another thread,
    /// would put a second writer on the socket.
    auto handle_edhoc_request(CoapPDU& request, const cantcoap_detail::peer_address& from) -> void {
        // A retransmitted EDHOC message never gets here: it would read a
        // repeated message_1 as message_3. handle_datagram() resends the reply
        // to it instead, which is what lets a lost message_2 recover.
        const oscore::request_binding no_binding;
        if (request.getCode() != CoapPDU::COAP_POST) {
            send_error(request, from, no_binding, CoapPDU::COAP_METHOD_NOT_ALLOWED);
            return;
        }
#ifdef LAKERS_AVAILABLE
        const auto* payload = request.getPayloadPointer();
        const auto payload_length = request.getPayloadLength();
        if (payload == nullptr || payload_length <= 0) {
            send_error(request, from, no_binding, CoapPDU::COAP_BAD_REQUEST);
            return;
        }
        const auto* bytes = reinterpret_cast<const std::byte*>(payload);
        std::vector<std::byte> message(bytes, bytes + payload_length);

        if (!start_edhoc_responder_if_needed(is_edhoc_message_1(message))) {
            // A message_3 with no handshake waiting for it: the responder that
            // sent message_2 was replaced or has given up.
            send_error(request, from, no_binding, CoapPDU::COAP_UNAUTHORIZED);
            return;
        }
        // Not under _mutex: the responder takes it to install the context
        // before it releases this wait.
        auto reply = current_edhoc_channel()->exchange(std::move(message));
        if (!reply) {
            // The handshake failed or timed out. 4.01 with no detail, matching
            // how a failed OSCORE verification is answered.
            send_error(request, from, no_binding, CoapPDU::COAP_UNAUTHORIZED);
            return;
        }
        auto response = begin_reply(request, CoapPDU::COAP_CHANGED);
        // message_3 has no EDHOC reply, so an empty body here is correct rather
        // than a failure -- it is what tells the initiator the exchange is done.
        if (!reply->empty()) {
            response->setPayload(reinterpret_cast<std::uint8_t*>(reply->data()),
                                 static_cast<int>(reply->size()));
        }
        finish_reply(*response, from, no_binding);
#else
        // Unreachable: plan_security() refuses EDHOC without lakers.
        send_error(request, from, no_binding, CoapPDU::COAP_NOT_IMPLEMENTED);
#endif
    }

#ifdef LAKERS_AVAILABLE
    /// Whether an EDHOC message is a message_1, which opens a handshake.
    ///
    /// The CoAP carriage gives no other way to tell: both message_1 and
    /// message_3 are POSTed to the same resource, and this deployment sends
    /// them without the RFC 9528 Appendix A.2 connection-identifier prefix.
    /// The messages themselves differ in their first CBOR item, though:
    /// message_1 opens with METHOD, an integer (major type 0 or 1), and
    /// message_3 is a single byte string, CIPHERTEXT_3 (major type 2).
    [[nodiscard]] static auto is_edhoc_message_1(const std::vector<std::byte>& message) -> bool {
        const auto major_type = std::to_integer<unsigned>(message.front()) >> 5U;
        return major_type == 0U || major_type == 1U;
    }

    /// Make sure a responder is ready for this message. Returns false when
    /// there is none for it to go to.
    ///
    /// One handshake at a time: this server holds a single Security Context,
    /// so two concurrent bootstraps would race to install theirs. A message_1
    /// always starts a fresh responder, abandoning one still waiting for a
    /// message_3 that will never come -- an initiator that failed to verify
    /// message_2 simply stops, so without this the next client's message_1
    /// would be fed to the old responder as its message_3. That is what lets a
    /// restarted client, or one whose first attempt failed, bootstrap again.
    [[nodiscard]] auto start_edhoc_responder_if_needed(bool opens_handshake) -> bool {
        const auto previous = current_edhoc_channel();
        const bool running = previous && !_edhoc_done->load();
        if (!opens_handshake) {
            return running;
        }
        if (running) {
            // Its receive() throws, so the thread ends promptly.
            previous->abandon();
        }
        if (_edhoc_thread.joinable()) {
            _edhoc_thread.join();
        }
        auto channel = std::make_shared<edhoc_responder_channel>();
        _edhoc_done = std::make_shared<std::atomic<bool>>(false);
        {
            const std::lock_guard lock(_edhoc_mutex);
            _edhoc_channel = channel;
        }
        auto done = _edhoc_done;
        const auto& creds = std::get<oscore_credentials>(_security.credentials);
        _edhoc_thread =
            std::jthread([this, channel, done, params = creds.edhoc, aead = creds.aead_algorithm] {
                try {
                    auto derived = run_edhoc_handshake(params, *channel);
                    derived.aead_algorithm = aead;
                    set_oscore(std::make_shared<oscore::security_context>(derived));
                    // Marked done *before* the handler holding message_3 is
                    // released, so the next message it reads -- possibly a new
                    // message_1 -- starts a fresh responder rather than landing in
                    // this finished one.
                    done->store(true);
                    channel->finish();
                } catch (...) {
                    // Never leave a handler blocked on a handshake that died.
                    done->store(true);
                    channel->fail();
                }
            });
        return true;
    }
#endif

    /// stop() reads the channel from the caller's thread while the loop may be
    /// replacing it, so the pointer itself is guarded; the channel inside is
    /// already thread-safe.
    [[nodiscard]] auto current_edhoc_channel() const -> std::shared_ptr<edhoc_responder_channel> {
        const std::lock_guard lock(_edhoc_mutex);
        return _edhoc_channel;
    }

    [[nodiscard]] auto current_oscore() const -> std::shared_ptr<oscore::security_context> {
        const std::lock_guard lock(_mutex);
        return _oscore;
    }

    auto set_oscore(std::shared_ptr<oscore::security_context> context) -> void {
        const std::lock_guard lock(_mutex);
        _oscore = std::move(context);
    }

    auto send_error(CoapPDU& request, const cantcoap_detail::peer_address& to,
                    const oscore::request_binding& binding, CoapPDU::Code code) -> void {
        auto reply = begin_reply(request, code);
        finish_reply(*reply, to, binding);
    }

    /// 2.31 Continue, echoing the Block1 option so the peer knows which block
    /// landed (RFC 7959 Section 2.5).
    auto send_continue(CoapPDU& request, const cantcoap_detail::peer_address& to,
                       const oscore::request_binding& binding, const block_option& block) -> void {
        auto reply = begin_reply(request, static_cast<CoapPDU::Code>(0x5F));
        block_option echo = block;
        echo.more_blocks = true;
        cantcoap_detail::add_uint_option(*reply, CoapPDU::COAP_OPTION_BLOCK1, echo.encode());
        finish_reply(*reply, to, binding);
    }

    /// 2.05 Content, sliced into Block2 when the body exceeds one block.
    /// Stateless: the block number comes from the request, so nothing has to be
    /// remembered between datagrams.
    auto send_content(CoapPDU& request, const cantcoap_detail::peer_address& to,
                      const oscore::request_binding& binding, const std::vector<std::byte>& body,
                      const std::string& media_type, std::uint32_t block_number) -> void {
        const auto format = kythira::coap_utils::media_type_to_coap_content_format(media_type);
        if (!format) {
            send_error(request, to, binding, CoapPDU::COAP_UNSUPPORTED_CONTENT_FORMAT);
            return;
        }
        auto reply = begin_reply(request, CoapPDU::COAP_CONTENT);
        cantcoap_detail::add_uint_option(*reply, CoapPDU::COAP_OPTION_CONTENT_FORMAT,
                                         static_cast<std::uint32_t>(*format));

        const std::size_t block_size = response_block_size();
        if (body.size() > block_size) {
            const std::size_t offset = static_cast<std::size_t>(block_number) * block_size;
            if (offset >= body.size()) {
                send_error(request, to, binding, CoapPDU::COAP_BAD_OPTION);
                return;
            }
            const std::size_t chunk = std::min(block_size, body.size() - offset);
            block_option block;
            block.block_number = block_number;
            block.more_blocks = (offset + chunk) < body.size();
            block.block_size = static_cast<std::uint32_t>(block_size);
            cantcoap_detail::add_uint_option(*reply, CoapPDU::COAP_OPTION_BLOCK2, block.encode());
            reply->setPayload(
                reinterpret_cast<std::uint8_t*>(const_cast<std::byte*>(body.data()) + offset),
                static_cast<int>(chunk));
        } else if (!body.empty()) {
            reply->setPayload(reinterpret_cast<std::uint8_t*>(const_cast<std::byte*>(body.data())),
                              static_cast<int>(body.size()));
        }
        finish_reply(*reply, to, binding);
    }
#endif  // CANTCOAP_AVAILABLE

    serializer_type _serializer;
    serializer_registry_type _registry;
    address_type _bind_address;
    port_type _bind_port;
    port_type _actual_bound_port;
    kythira::coap_server_config _config;
    metrics_type _metrics;
    coap_security_config _security{};
    bool _secure{false};
    bool _dtls_requested{false};
    /// Guarded by `_mutex`: installed by the EDHOC responder thread, read on
    /// the loop thread through current_oscore().
    std::shared_ptr<oscore::security_context> _oscore;
    /// The context the request being handled was verified under, and so the
    /// one its reply is protected under; null for a reply that must go out
    /// unprotected. Loop thread only.
    std::shared_ptr<oscore::security_context> _reply_context;
    bool _edhoc_bootstrap{false};
    /// Guarded by `_edhoc_mutex`; see current_edhoc_channel().
    std::shared_ptr<edhoc_responder_channel> _edhoc_channel;
    mutable std::mutex _edhoc_mutex;
    std::shared_ptr<std::atomic<bool>> _edhoc_done{std::make_shared<std::atomic<bool>>(true)};
    std::jthread _edhoc_thread;
    /// Set in DTLS mode between start() and stop(). Loop thread only, except
    /// in stop() once the loop has been joined.
    std::unique_ptr<cantcoap_detail::dtls_layer> _dtls;
    /// The bytes finish_reply() last sent, for handle_datagram() to keep
    /// against the exchange it is serving. Loop thread only.
    std::optional<std::vector<std::byte>> _sent_reply;
    std::atomic<std::uint64_t> _duplicates_replayed{0};
    std::atomic<std::uint64_t> _duplicates_dropped{0};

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

    mutable std::mutex _mutex;
    std::atomic<bool> _running{false};
    /// Duplicate records and, within duplicate_reply_cache_bytes, the reply
    /// sent for each. Guarded by `_mutex`.
    coap_exchange_table _seen;
    std::vector<std::byte> _block1_assembly;
    /// Outer-Block1 OSCORE messages being reassembled before verification,
    /// keyed by peer. Guarded by `_mutex`.
    block1_assembly _outer_block1;

    /// A response larger than one block, kept for the Block2 continuations
    /// that ask for the rest of it. Keyed by peer address and token.
    struct block2_response {
        std::vector<std::byte> body;
        std::string media_type;
        std::chrono::steady_clock::time_point stored_at;
    };
    static constexpr auto block2_response_lifetime = std::chrono::seconds{60};
    static constexpr std::size_t max_block2_responses = 64;
    std::unordered_map<std::string, block2_response> _block2_responses;

#ifdef CANTCOAP_AVAILABLE
    cantcoap_detail::udp_socket _socket;
    std::jthread _thread;
#endif
};

// ── concept conformance (.kiro/specs/coap-transport-multi-raft/, Requirement 2) ──
//
// The same block every CoAP backend carries, against the same Types bundle, so
// the three backends' answers can only differ where the backends do. These
// hold whether or not cantcoap was found at configure time: the adapter keeps its
// full surface either way. Mirrored by design §2's capability table; if one of
// these fires, the table is stale, not the assertion.

static_assert(kythira::network_client<coap_cantcoap_client<coap_detail::conformance_types>>,
              "coap_cantcoap_client must satisfy network_client");
static_assert(kythira::network_server<coap_cantcoap_server<coap_detail::conformance_types>>,
              "coap_cantcoap_server must satisfy network_server");
static_assert(
    kythira::network_client_with_pre_vote<coap_cantcoap_client<coap_detail::conformance_types>>,
    "coap_cantcoap_client must implement pre-vote; see design §2's capability table");
static_assert(
    kythira::network_server_with_pre_vote<coap_cantcoap_server<coap_detail::conformance_types>>,
    "coap_cantcoap_server must implement pre-vote; see design §2's capability table");
static_assert(
    !kythira::network_client_with_cluster_join<
        coap_cantcoap_client<coap_detail::conformance_types>>,
    "coap_cantcoap_client does not implement cluster join; see design §2's capability table");
static_assert(
    !kythira::network_server_with_cluster_join<
        coap_cantcoap_server<coap_detail::conformance_types>>,
    "coap_cantcoap_server does not implement cluster join; see design §2's capability table");
static_assert(
    !kythira::network_client_with_cluster_leave<
        coap_cantcoap_client<coap_detail::conformance_types>>,
    "coap_cantcoap_client does not implement cluster leave; see design §2's capability table");
static_assert(
    !kythira::network_server_with_cluster_leave<
        coap_cantcoap_server<coap_detail::conformance_types>>,
    "coap_cantcoap_server does not implement cluster leave; see design §2's capability table");
static_assert(
    kythira::network_client_with_timeout_now<coap_cantcoap_client<coap_detail::conformance_types>>,
    "coap_cantcoap_client must implement TimeoutNow; see design §2's capability table");
static_assert(
    kythira::network_server_with_timeout_now<coap_cantcoap_server<coap_detail::conformance_types>>,
    "coap_cantcoap_server must implement TimeoutNow; see design §2's capability table");
static_assert(
    kythira::network_client_with_log_fetch<coap_cantcoap_client<coap_detail::conformance_types>>,
    "coap_cantcoap_client must implement log fetch; see design §2's capability table");
static_assert(
    kythira::network_server_with_log_fetch<coap_cantcoap_server<coap_detail::conformance_types>>,
    "coap_cantcoap_server must implement log fetch; see design §2's capability table");
static_assert(kythira::network_client_with_append_entries_batch<
                  coap_cantcoap_client<coap_detail::conformance_types>>,
              "coap_cantcoap_client must offer batched AppendEntries over a JSON registry");
static_assert(kythira::network_server_with_append_entries_batch<
                  coap_cantcoap_server<coap_detail::conformance_types>>,
              "coap_cantcoap_server must serve batched AppendEntries over a JSON registry");

// The same surface at a textual node id type (.kiro/specs/cloud-composite-node-ids/,
// Requirement 9.2): a node<Types> named by std::string or composite ids keeps
// PreVote, TimeoutNow and catch-up over this backend too.
using coap_cantcoap_text_client = coap_cantcoap_client<coap_detail::conformance_types, std::string>;
using coap_cantcoap_text_server = coap_cantcoap_server<coap_detail::conformance_types, std::string>;
static_assert(kythira::network_client<coap_cantcoap_text_client, std::string>);
static_assert(kythira::network_server<coap_cantcoap_text_server, std::string>);
static_assert(kythira::network_client_with_pre_vote<coap_cantcoap_text_client, std::string>);
static_assert(kythira::network_server_with_pre_vote<coap_cantcoap_text_server, std::string>);
static_assert(kythira::network_client_with_timeout_now<coap_cantcoap_text_client, std::string>);
static_assert(kythira::network_server_with_timeout_now<coap_cantcoap_text_server, std::string>);
static_assert(kythira::network_client_with_log_fetch<coap_cantcoap_text_client, std::string>);
static_assert(kythira::network_server_with_log_fetch<coap_cantcoap_text_server, std::string>);

}  // namespace kythira
