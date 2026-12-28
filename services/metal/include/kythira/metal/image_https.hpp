// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file image_https.hpp
/// @brief The boot images' HTTPS client: one request per connection to a
///        boot node, checked against the CA built into the image
///        (.kiro/specs/metal-host-lifecycle/ task 6b; the host and wipe
///        images of tasks 7 and 12c use it too).
///
/// The images run as PID 1 with nothing but OpenSSL, so this is a small
/// blocking client rather than the daemon's Beast one: it connects to the
/// `boot_url` of the provisioning file, verifies the boot node's
/// certificate chains to the image's CA and names the address it was
/// reached at (an IP SAN for a literal, a DNS SAN otherwise), sends one
/// HTTP/1.1 request with `Connection: close` and reads the answer to the
/// end. A client certificate is optional, for the host image's renewal
/// over mutual TLS.
///
/// The parts that do not touch the network (URL, request and response
/// framing) are separate functions for the tests; `request_over` runs the
/// exchange on a socket the caller already holds, so a test can drive it
/// over a socket pair.

#include <kythira/metal/tpm2_wire.hpp>

#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>

#include <netdb.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include <algorithm>
#include <charconv>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

namespace kythira::metal::image_https {

struct url {
    std::string host;  ///< without brackets for an IPv6 literal
    std::uint16_t port = 443;
    std::string path;  ///< from the first '/', or "/"
};

/// `https://host[:port][/path]`, the host a name, an IPv4 literal or a
/// bracketed IPv6 literal.
[[nodiscard]] inline auto parse_url(std::string_view s) -> tpm2::decoded<url> {
    constexpr std::string_view scheme = "https://";
    if (!s.starts_with(scheme)) {
        return tpm2::failed("not an https URL: " + std::string(s));
    }
    s.remove_prefix(scheme.size());
    url out;
    const auto slash = s.find('/');
    out.path = slash == std::string_view::npos ? "/" : std::string(s.substr(slash));
    auto authority = s.substr(0, slash);
    std::string_view port;
    if (authority.starts_with('[')) {
        const auto close = authority.find(']');
        if (close == std::string_view::npos) {
            return tpm2::failed("unterminated IPv6 literal in " + std::string(s));
        }
        out.host = std::string(authority.substr(1, close - 1));
        auto rest = authority.substr(close + 1);
        if (!rest.empty()) {
            if (!rest.starts_with(':')) {
                return tpm2::failed("junk after the IPv6 literal in " + std::string(s));
            }
            port = rest.substr(1);
        }
    } else {
        const auto colon = authority.rfind(':');
        out.host = std::string(authority.substr(0, colon));
        if (colon != std::string_view::npos) {
            port = authority.substr(colon + 1);
        }
    }
    if (out.host.empty()) {
        return tpm2::failed("no host in " + std::string(s));
    }
    if (!port.empty() || authority.ends_with(':')) {
        unsigned v = 0;
        const auto [end, ec] = std::from_chars(port.data(), port.data() + port.size(), v);
        if (ec != std::errc{} || end != port.data() + port.size() || v == 0 || v > 65535) {
            return tpm2::failed("bad port in " + std::string(s));
        }
        out.port = static_cast<std::uint16_t>(v);
    }
    for (const char c : out.path) {
        if (c <= 0x20 || c >= 0x7f) {
            return tpm2::failed("the path holds a space or a control character");
        }
    }
    return out;
}

/// `host` with a port, as a Host header carries it.
[[nodiscard]] inline auto host_header(const url& u) -> std::string {
    const bool v6 = u.host.find(':') != std::string::npos;
    std::string h = v6 ? "[" + u.host + "]" : u.host;
    if (u.port != 443) {
        h += ":" + std::to_string(u.port);
    }
    return h;
}

struct request {
    std::string method = "POST";
    std::string content_type = "application/json";
    std::string body;
};

[[nodiscard]] inline auto request_bytes(const url& u, const request& r) -> std::string {
    std::string out = r.method + " " + u.path + " HTTP/1.1\r\n";
    out += "Host: " + host_header(u) + "\r\n";
    out += "User-Agent: kythira-metal-image\r\n";
    out += "Connection: close\r\n";
    if (r.method != "GET" || !r.body.empty()) {
        out += "Content-Type: " + r.content_type + "\r\n";
        out += "Content-Length: " + std::to_string(r.body.size()) + "\r\n";
    }
    out += "\r\n";
    out += r.body;
    return out;
}

struct response {
    int status = 0;
    std::string body;
};

/// The largest answer read: images get JSON, except the one image a
/// host keeps as its last-known-good copy (image_boot_cache.hpp), read
/// with `max_image`.
inline constexpr std::size_t max_response = 1U << 20U;
inline constexpr std::size_t max_image = std::size_t{512} << 20U;

namespace detail {

inline auto lower(std::string_view s) -> std::string {
    std::string out(s);
    std::ranges::transform(out, out.begin(), [](unsigned char c) {
        return static_cast<char>((c >= 'A' && c <= 'Z') ? c - 'A' + 'a' : c);
    });
    return out;
}

inline auto dechunk(std::string_view in) -> tpm2::decoded<std::string> {
    std::string out;
    while (true) {
        const auto eol = in.find("\r\n");
        if (eol == std::string_view::npos) {
            return tpm2::failed("truncated chunked body");
        }
        auto size_text = in.substr(0, eol);
        if (const auto semi = size_text.find(';'); semi != std::string_view::npos) {
            size_text = size_text.substr(0, semi);
        }
        std::size_t n = 0;
        const auto [end, ec] =
            std::from_chars(size_text.data(), size_text.data() + size_text.size(), n, 16);
        if (ec != std::errc{} || end != size_text.data() + size_text.size()) {
            return tpm2::failed("bad chunk size");
        }
        in.remove_prefix(eol + 2);
        if (n == 0) {
            return out;
        }
        if (in.size() < n + 2 || in.substr(n, 2) != "\r\n") {
            return tpm2::failed("truncated chunk");
        }
        out.append(in.substr(0, n));
        in.remove_prefix(n + 2);
    }
}

}  // namespace detail

/// A whole HTTP/1.1 response as read to the end of the connection.
[[nodiscard]] inline auto parse_response(std::string_view in) -> tpm2::decoded<response> {
    const auto head_end = in.find("\r\n\r\n");
    if (head_end == std::string_view::npos) {
        return tpm2::failed("the answer ended inside its headers");
    }
    const auto head = in.substr(0, head_end);
    auto body = in.substr(head_end + 4);
    const auto eol = head.find("\r\n");
    const auto status_line = head.substr(0, eol);
    if (!status_line.starts_with("HTTP/1.") || status_line.size() < 12 || status_line[8] != ' ') {
        return tpm2::failed("not an HTTP/1.x status line");
    }
    response out;
    const auto code = status_line.substr(9, 3);
    const auto [end, ec] = std::from_chars(code.data(), code.data() + 3, out.status);
    if (ec != std::errc{} || end != code.data() + 3) {
        return tpm2::failed("bad status code");
    }
    std::optional<std::size_t> length;
    bool chunked = false;
    auto rest = eol == std::string_view::npos ? std::string_view{} : head.substr(eol + 2);
    while (!rest.empty()) {
        const auto e = rest.find("\r\n");
        const auto line = rest.substr(0, e);
        rest = e == std::string_view::npos ? std::string_view{} : rest.substr(e + 2);
        const auto colon = line.find(':');
        if (colon == std::string_view::npos) {
            return tpm2::failed("a header line without a colon");
        }
        const auto name = detail::lower(line.substr(0, colon));
        auto value = line.substr(colon + 1);
        while (!value.empty() && value.front() == ' ') {
            value.remove_prefix(1);
        }
        if (name == "content-length") {
            std::size_t n = 0;
            const auto [ve, vc] = std::from_chars(value.data(), value.data() + value.size(), n);
            if (vc != std::errc{} || ve != value.data() + value.size()) {
                return tpm2::failed("bad Content-Length");
            }
            length = n;
        } else if (name == "transfer-encoding") {
            chunked = detail::lower(value).find("chunked") != std::string::npos;
        }
    }
    if (chunked) {
        auto b = detail::dechunk(body);
        if (!b) {
            return tpm2::failed(b.error());
        }
        out.body = std::move(b).value();
    } else if (length) {
        if (body.size() < *length) {
            return tpm2::failed("the body is shorter than its Content-Length");
        }
        out.body = std::string(body.substr(0, *length));
    } else {
        out.body = std::string(body);
    }
    return out;
}

struct tls_options {
    /// The CA the boot node's certificate must chain to (PEM).
    std::string ca_file;
    /// A client certificate and key (PEM), for mutual TLS; both or neither.
    std::string cert_file;
    std::string key_file;
};

namespace detail {

struct ctx_free {
    void operator()(SSL_CTX* p) const noexcept { SSL_CTX_free(p); }
};
struct ssl_free {
    void operator()(SSL* p) const noexcept { SSL_free(p); }
};

inline auto ssl_error(std::string_view what) -> std::string {
    std::string out(what);
    if (const auto e = ERR_get_error(); e != 0) {
        std::array<char, 256> buf{};
        ERR_error_string_n(e, buf.data(), buf.size());
        out += ": ";
        out += buf.data();
    }
    ERR_clear_error();
    return out;
}

inline auto is_ip_literal(const std::string& host) -> bool {
    addrinfo hints{};
    hints.ai_flags = AI_NUMERICHOST;
    addrinfo* res = nullptr;
    const bool literal = ::getaddrinfo(host.c_str(), nullptr, &hints, &res) == 0;
    if (res != nullptr) {
        ::freeaddrinfo(res);
    }
    return literal;
}

}  // namespace detail

/// The exchange on `fd`, a connected socket the caller still owns: an
/// answer of at most `limit` bytes.
[[nodiscard]] inline auto request_over(int fd, const url& u, const request& r,
                                       const tls_options& tls, std::size_t limit = max_response)
    -> tpm2::decoded<response> {
    std::unique_ptr<SSL_CTX, detail::ctx_free> ctx(SSL_CTX_new(TLS_client_method()));
    if (!ctx) {
        return tpm2::failed(detail::ssl_error("SSL_CTX_new"));
    }
    SSL_CTX_set_min_proto_version(ctx.get(), TLS1_2_VERSION);
    // A server that closes without close_notify is common enough with
    // Connection: close; the response framing still has to hold.
    SSL_CTX_set_options(ctx.get(), SSL_OP_IGNORE_UNEXPECTED_EOF);
    if (SSL_CTX_load_verify_locations(ctx.get(), tls.ca_file.c_str(), nullptr) != 1) {
        return tpm2::failed(detail::ssl_error("cannot load the CA " + tls.ca_file));
    }
    SSL_CTX_set_verify(ctx.get(), SSL_VERIFY_PEER, nullptr);
    if (!tls.cert_file.empty()) {
        if (SSL_CTX_use_certificate_chain_file(ctx.get(), tls.cert_file.c_str()) != 1 ||
            SSL_CTX_use_PrivateKey_file(ctx.get(), tls.key_file.c_str(), SSL_FILETYPE_PEM) != 1) {
            return tpm2::failed(detail::ssl_error("cannot load the client certificate"));
        }
    }
    std::unique_ptr<SSL, detail::ssl_free> ssl(SSL_new(ctx.get()));
    if (!ssl) {
        return tpm2::failed(detail::ssl_error("SSL_new"));
    }
    auto* param = SSL_get0_param(ssl.get());
    if (detail::is_ip_literal(u.host)) {
        if (X509_VERIFY_PARAM_set1_ip_asc(param, u.host.c_str()) != 1) {
            return tpm2::failed("cannot check the address " + u.host);
        }
    } else {
        X509_VERIFY_PARAM_set_hostflags(param, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
        if (X509_VERIFY_PARAM_set1_host(param, u.host.c_str(), 0) != 1 ||
            SSL_set_tlsext_host_name(ssl.get(), u.host.c_str()) != 1) {
            return tpm2::failed("cannot check the name " + u.host);
        }
    }
    SSL_set_fd(ssl.get(), fd);
    if (SSL_connect(ssl.get()) != 1) {
        const auto verify = SSL_get_verify_result(ssl.get());
        if (verify != X509_V_OK) {
            return tpm2::failed(std::string("the boot node's certificate: ") +
                                X509_verify_cert_error_string(verify));
        }
        return tpm2::failed(detail::ssl_error("TLS handshake"));
    }
    const auto out = request_bytes(u, r);
    std::size_t sent = 0;
    while (sent < out.size()) {
        const int n = SSL_write(ssl.get(), out.data() + sent, static_cast<int>(out.size() - sent));
        if (n <= 0) {
            return tpm2::failed(detail::ssl_error("TLS write"));
        }
        sent += static_cast<std::size_t>(n);
    }
    std::string in;
    std::array<char, 16384> buf{};
    while (true) {
        const int n = SSL_read(ssl.get(), buf.data(), static_cast<int>(buf.size()));
        if (n > 0) {
            in.append(buf.data(), static_cast<std::size_t>(n));
            if (in.size() > limit) {
                return tpm2::failed("the answer is larger than " + std::to_string(limit) +
                                    " bytes");
            }
            continue;
        }
        if (SSL_get_error(ssl.get(), n) == SSL_ERROR_ZERO_RETURN) {
            break;
        }
        return tpm2::failed(detail::ssl_error("TLS read"));
    }
    return parse_response(in);
}

/// Connects to `target` (an https URL), sends `r` and reads the answer,
/// giving up on a step that takes longer than `timeout_s` seconds, or on
/// an answer of more than `limit` bytes.
[[nodiscard]] inline auto send(std::string_view target, const request& r, const tls_options& tls,
                               int timeout_s = 30, std::size_t limit = max_response)
    -> tpm2::decoded<response> {
    auto u = parse_url(target);
    if (!u) {
        return tpm2::failed(u.error());
    }
    addrinfo hints{};
    hints.ai_socktype = SOCK_STREAM;
    addrinfo* res = nullptr;
    const auto port = std::to_string(u->port);
    if (const int e = ::getaddrinfo(u->host.c_str(), port.c_str(), &hints, &res); e != 0) {
        return tpm2::failed("cannot resolve " + u->host + ": " + ::gai_strerror(e));
    }
    std::unique_ptr<addrinfo, decltype(&::freeaddrinfo)> list(res, &::freeaddrinfo);
    std::string last = "no address for " + u->host;
    for (auto* a = res; a != nullptr; a = a->ai_next) {
        const int fd = ::socket(a->ai_family, a->ai_socktype | SOCK_CLOEXEC, a->ai_protocol);
        if (fd < 0) {
            continue;
        }
        timeval tv{.tv_sec = timeout_s, .tv_usec = 0};
        ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
        ::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
        if (::connect(fd, a->ai_addr, a->ai_addrlen) != 0) {
            last = "cannot connect to " + host_header(*u);
            ::close(fd);
            continue;
        }
        auto out = request_over(fd, *u, r, tls, limit);
        ::close(fd);
        return out;
    }
    return tpm2::failed(last);
}

}  // namespace kythira::metal::image_https
