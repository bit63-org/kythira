// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file bmc_https.hpp
/// @brief The Redfish driver's HTTPS to a BMC, its certificate pinned by
///        SHA-256 (.kiro/specs/metal-host-lifecycle/ task 10d, design
///        "Power drivers run on the boot node").
///
/// Most BMCs ship self-signed certificates, so no CA vouches for them:
/// the operator pins the certificate at registration (`Power.CertificatePin`,
/// the SHA-256 of its DER), and the boot node accepts exactly that
/// certificate and no other. Chain and name checks are skipped because
/// the pin is stronger than both; a BMC whose certificate changes (a
/// renewal, a replaced board) fails every call until the operator pins
/// the new one with `UpdateHost`.
///
/// One connection per exchange, no keep-alive: power steps are rare, and a
/// BMC's web server often handles one connection at a time. HTTP Basic
/// with the host's login; the whole exchange runs under one deadline.

#include <kythira/metal/redfish_driver.hpp>

#include <raft/beast_deadline.hpp>

#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/ssl.hpp>
#include <boost/beast/core.hpp>
#include <boost/beast/http.hpp>
#include <boost/beast/ssl.hpp>

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#include <chrono>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

namespace kythira::metal {

/// Where a Redfish BMC is: `https://host[:port]` (the registered address).
struct bmc_endpoint {
    std::string host;
    std::string port = "443";
};

/// The endpoint in a registered Redfish address, or why it is not one:
/// `https://` and a host with an optional port, nothing after but `/`.
[[nodiscard]] inline auto parse_bmc_url(std::string_view url) -> tpm2::decoded<bmc_endpoint> {
    using result = tpm2::decoded<bmc_endpoint>;
    constexpr std::string_view scheme = "https://";
    if (!url.starts_with(scheme)) {
        return result::fail("a Redfish address is https://host[:port]");
    }
    auto rest = url.substr(scheme.size());
    if (rest.ends_with('/')) {
        rest.remove_suffix(1);
    }
    if (rest.empty() || rest.find_first_of("/?#@ \r\n") != std::string_view::npos) {
        return result::fail("a Redfish address is https://host[:port], with no path or user");
    }
    bmc_endpoint ep;
    if (rest.starts_with('[')) {
        const auto close = rest.find(']');
        if (close == std::string_view::npos) {
            return result::fail("a Redfish address's IPv6 host has no closing ]");
        }
        ep.host = std::string(rest.substr(1, close - 1));
        rest = rest.substr(close + 1);
        if (!rest.empty()) {
            if (rest.front() != ':') {
                return result::fail("a Redfish address has text after its host");
            }
            ep.port = std::string(rest.substr(1));
        }
    } else {
        const auto colon = rest.find(':');
        ep.host = std::string(rest.substr(0, colon));
        if (colon != std::string_view::npos) {
            ep.port = std::string(rest.substr(colon + 1));
        }
    }
    if (ep.host.empty() || ep.port.empty() || ep.port.size() > 5 ||
        ep.port.find_first_not_of("0123456789") != std::string::npos || std::stoul(ep.port) == 0 ||
        std::stoul(ep.port) > 65535) {
        return result::fail("a Redfish address's host or port is not one");
    }
    return ep;
}

namespace bmc_detail {

inline auto sha256_of_peer(SSL* ssl) -> bytes {
    std::unique_ptr<X509, decltype(&X509_free)> cert(SSL_get1_peer_certificate(ssl), &X509_free);
    if (!cert) {
        return {};
    }
    unsigned char* der = nullptr;
    const int n = i2d_X509(cert.get(), &der);
    if (n <= 0) {
        return {};
    }
    bytes out(32);
    unsigned int len = 0;
    const bool ok =
        EVP_Digest(der, static_cast<std::size_t>(n), out.data(), &len, EVP_sha256(), nullptr) == 1;
    OPENSSL_free(der);
    return ok && len == 32 ? out : bytes{};
}

}  // namespace bmc_detail

/// A `redfish_transport` to `endpoint` that accepts only the certificate
/// whose SHA-256 is `pin`, each exchange within `timeout`. Another
/// certificate answers status 0 with the reason, before any request.
[[nodiscard]] inline auto pinned_bmc_transport(
    bmc_endpoint endpoint, bytes pin, std::chrono::milliseconds timeout = std::chrono::seconds(20),
    std::size_t max_body = std::size_t{4} << 20U) -> redfish_transport {
    return [endpoint = std::move(endpoint), pin = std::move(pin), timeout, max_body](
               std::string_view method, std::string_view path, std::string_view body,
               const bmc_login& login) -> std::optional<std::pair<unsigned, std::string>> {
        namespace asio = boost::asio;
        namespace beast = boost::beast;
        namespace http = beast::http;
        if (pin.size() != 32) {
            return std::nullopt;
        }
        try {
            asio::io_context ioc;
            asio::ssl::context ctx(asio::ssl::context::tls_client);
            ctx.set_options(asio::ssl::context::no_tlsv1 | asio::ssl::context::no_tlsv1_1);
            // The pin decides, after the handshake; no chain is trusted.
            ctx.set_verify_mode(asio::ssl::verify_none);
            beast::ssl_stream<beast::tcp_stream> stream(ioc, ctx);
            const auto deadline = std::chrono::steady_clock::now() + timeout;
            if (beast_deadline::dial_until(ioc, beast::get_lowest_layer(stream), endpoint.host,
                                           endpoint.port, deadline)) {
                return std::nullopt;
            }
            if (!endpoint.host.empty() && endpoint.host.find(':') == std::string::npos) {
                (void)SSL_set_tlsext_host_name(stream.native_handle(), endpoint.host.c_str());
            }
            if (beast_deadline::run(ioc, [&](auto h) {
                    stream.async_handshake(asio::ssl::stream_base::client, std::move(h));
                })) {
                return std::nullopt;
            }
            const auto seen = bmc_detail::sha256_of_peer(stream.native_handle());
            if (seen.size() != 32 || CRYPTO_memcmp(seen.data(), pin.data(), 32) != 0) {
                // Not the pinned certificate: nothing, the login least of
                // all, is sent to it.
                return std::pair{0U, std::string("the BMC's certificate is not the one pinned "
                                                 "for this host")};
            }
            http::request<http::string_body> req{http::string_to_verb(std::string(method)),
                                                 std::string(path), 11};
            const bool v6 = endpoint.host.find(':') != std::string::npos;
            req.set(http::field::host, (v6 ? "[" + endpoint.host + "]" : endpoint.host) +
                                           (endpoint.port == "443" ? "" : ":" + endpoint.port));
            const auto basic = login.username + ":" + login.password;
            req.set(
                http::field::authorization,
                "Basic " + base64_encode(tpm2::byte_view(
                               reinterpret_cast<const std::uint8_t*>(basic.data()), basic.size())));
            req.set(http::field::accept, "application/json");
            req.keep_alive(false);
            if (!body.empty()) {
                req.set(http::field::content_type, "application/json");
                req.body() = std::string(body);
            }
            req.prepare_payload();
            if (beast_deadline::run(
                    ioc, [&](auto h) { http::async_write(stream, req, std::move(h)); })) {
                return std::nullopt;
            }
            beast::flat_buffer buf;
            http::response_parser<http::string_body> parser;
            parser.body_limit(max_body);
            if (beast_deadline::run(
                    ioc, [&](auto h) { http::async_read(stream, buf, parser, std::move(h)); })) {
                return std::nullopt;
            }
            auto res = parser.release();
            beast::error_code ignored;
            beast::get_lowest_layer(stream).socket().shutdown(asio::ip::tcp::socket::shutdown_both,
                                                              ignored);
            return std::pair{res.result_int(), std::move(res.body())};
        } catch (const std::exception&) {
            return std::nullopt;
        }
    };
}

}  // namespace kythira::metal
