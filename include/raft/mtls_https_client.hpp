// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file mtls_https_client.hpp
/// @brief One blocking HTTPS request with a client certificate: how a
///        member of a module's cluster forwards to its leader (the virtual
///        HSM's hsm_peer.hpp, the KMS's kms_peer.hpp) and how an operator
///        tool reaches a node's API. TLS 1.3 only; the server's certificate
///        must chain to `ca_path` and name the host dialled. Plain HTTP is
///        for tests and must be asked for. It depends on Boost.Beast and
///        OpenSSL only, so a command line does not pull in the Raft host.
///
/// Moved here from services/hsm/ (virtual-hsm task 6d) when the KMS needed
/// the same client (kms-compatible-api task 12).
///
/// Names resolve through the bounded resolver (bounded_resolver.hpp), never
/// a bare getaddrinfo: under rootless Podman an aardvark-dns stall can hold
/// one for 12 to 40 s, longer than any forward's deadline, and a member
/// that just restarted sits at an address its name does not give yet. A
/// failed dial tells the resolver, so a stale answer is retired.
///
/// Every step (dial, handshake, write, read, close) runs asynchronously
/// under the exchange's deadline (beast_deadline.hpp): a blocking Beast
/// call ignores the stream's deadline, so a dial to a restarted peer's old
/// address waited out the kernel's SYN retries (about 127 s) and a forward
/// that should have failed in seconds held a proposal for minutes.
///
/// **Streamed requests.** `open` starts a request whose body is sent as a
/// caller produces it (chunked) and whose answer is read as it arrives, so
/// neither is held whole (S3 object bodies between a gateway and a front
/// end, s3-compatible-storage task 17b). There the timeout bounds each
/// step (the dial and handshake together, then each write and read), not
/// the whole exchange, which lasts as long as the body does.

#include <raft/beast_deadline.hpp>
#include <raft/bounded_resolver.hpp>

#include <boost/asio/connect.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/ssl.hpp>
#include <boost/beast/core.hpp>
#include <boost/beast/http.hpp>
#include <boost/beast/ssl.hpp>

#include <openssl/ssl.h>

#include <sys/socket.h>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <exception>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

namespace kythira::mtls {

struct client_config {
    /// This node's certificate chain and key, presented to the leader.
    std::string cert_path;
    std::string key_path;
    /// The CA the members' certificates chain to.
    std::string ca_path;
    /// Dial plain HTTP (tests only, with the listener's allow_plaintext).
    bool plaintext = false;
    /// The whole exchange: dial, handshake, write, read. A forwarded
    /// proposal waits for its commit, so this exceeds the propose timeout.
    std::chrono::milliseconds timeout{7000};
    std::uint64_t max_body_bytes = std::uint64_t{16} << 20U;
    /// Present `cert_path` and `key_path`. Off for a client that
    /// authenticates otherwise (SigV4 to an AWS-style listener), which
    /// still verifies the server against `ca_path`.
    bool client_certificate = true;
};

/// A request whose body is sent as it is produced and whose answer is read
/// as it arrives (`client::open`). Every step runs under the client's
/// timeout; once one fails, every later one does too.
class streamed_request {
public:
    streamed_request() = default;
    streamed_request(const streamed_request&) = delete;
    auto operator=(const streamed_request&) -> streamed_request& = delete;
    streamed_request(streamed_request&&) = delete;
    auto operator=(streamed_request&&) -> streamed_request& = delete;
    virtual ~streamed_request() = default;

    /// Sends the next body bytes. False when the exchange failed.
    virtual auto write(std::string_view bytes) -> bool = 0;
    /// Ends the body and reads the answer's status and headers; nothing
    /// when the exchange failed.
    virtual auto finish() -> std::optional<unsigned> = 0;
    /// The answer's headers, once `finish` has returned a status.
    [[nodiscard]] virtual auto headers() const
        -> const std::vector<std::pair<std::string, std::string>>& = 0;
    /// The status the server answered with before asking for the body,
    /// when the request was opened with `expect_continue` and it did so:
    /// no byte of the body was sent, `write` and `finish` fail, and `read`
    /// reads that answer's body.
    [[nodiscard]] virtual auto early_status() const -> std::optional<unsigned> = 0;
    /// Appends at most `max` more bytes of the answer's body to `out`.
    /// True while it appended bytes or more may follow, false at the end,
    /// nothing when the answer was cut short or could not be read.
    virtual auto read(std::string& out, std::size_t max) -> std::optional<bool> = 0;
};

/// Turns off Nagle's algorithm on a connected socket. A call writes its
/// head, its body and (over TLS) its records separately, so with Nagle on
/// each small write after the first waits for the peer's delayed ACK, about
/// 40 ms on Linux, at every hop. Best effort: a socket that refuses keeps
/// working, only slower.
inline void set_no_delay(boost::asio::ip::tcp::socket& socket) {
    boost::system::error_code ec;
    (void)socket.set_option(boost::asio::ip::tcp::no_delay(true), ec);
}

/// Where a request goes: the scheme, host and port of a base URL.
struct dial_target {
    bool tls = true;
    std::string host;
    std::string port;
    /// The URL named no port and `port` is the scheme's (443 or 80).
    bool default_port = false;

    /// What `Host` carries: the host as the URL named it, with the port
    /// only when the URL gave one. A SigV4 signer signs the `Host` the URL
    /// implies (s3_outbound.hpp's `host_of`), so the two must agree.
    [[nodiscard]] auto host_header() const -> std::string {
        auto h = host.find(':') != std::string::npos ? "[" + host + "]" : host;
        return default_port ? h : h + ":" + port;
    }
};

/// "https://host:port" or "http://host:port", with "[v6]" hosts. Without
/// a port the scheme's own is used (443, 80): AWS's regional endpoints,
/// "https://kms.us-east-1.amazonaws.com", name none.
[[nodiscard]] inline auto parse_base_url(std::string_view url) -> std::optional<dial_target> {
    dial_target e;
    if (url.starts_with("https://")) {
        url.remove_prefix(8);
    } else if (url.starts_with("http://")) {
        e.tls = false;
        url.remove_prefix(7);
    } else {
        return std::nullopt;
    }
    while (url.ends_with('/')) {
        url.remove_suffix(1);
    }
    std::string_view host;
    std::string_view port;
    if (url.starts_with('[')) {
        const auto close = url.find(']');
        if (close == std::string_view::npos) {
            return std::nullopt;
        }
        host = url.substr(1, close - 1);
        if (close + 1 == url.size()) {
            e.default_port = true;
        } else if (url[close + 1] == ':') {
            port = url.substr(close + 2);
        } else {
            return std::nullopt;
        }
    } else if (const auto colon = url.rfind(':'); colon == std::string_view::npos) {
        host = url;
        e.default_port = true;
    } else {
        host = url.substr(0, colon);
        port = url.substr(colon + 1);
    }
    if (e.default_port) {
        port = e.tls ? "443" : "80";
    }
    if (host.empty() || port.empty() || host.find_first_of("/?#@") != std::string_view::npos ||
        port.find_first_not_of("0123456789") != std::string_view::npos) {
        return std::nullopt;
    }
    e.host = host;
    e.port = port;
    return e;
}

/// One blocking HTTPS request per call, with this side's certificate:
/// TLS 1.3 only, the server's certificate checked against `ca_path` and
/// the host dialled.
class client {
public:
    explicit client(client_config config) : _config(std::move(config)) {}

    /// The status and body, or nothing when the exchange failed (bad URL,
    /// no connection, a handshake or I/O error, a timeout). `base_url` is
    /// "https://host[:port]" ("http://" only with `plaintext`).
    [[nodiscard]] auto request(std::string_view method, std::string_view base_url,
                               const std::string& target, std::string body,
                               std::string_view content_type, std::string_view agent) const
        -> std::optional<std::pair<unsigned, std::string>> {
        return request(method, base_url, target, std::move(body), content_type, agent, {});
    }

    /// The same, with `headers` added to the request (`Host`,
    /// `Content-Type` and `User-Agent` are set from the other arguments).
    [[nodiscard]] auto request(
        std::string_view method, std::string_view base_url, const std::string& target,
        std::string body, std::string_view content_type, std::string_view agent,
        const std::vector<std::pair<std::string, std::string>>& headers) const
        -> std::optional<std::pair<unsigned, std::string>> {
        return attempt_request(method, base_url, target, std::move(body), content_type, agent,
                               headers)
            .answer;
    }

    /// What became of one request: the answer, if one came, and whether
    /// the request may have reached the server. A caller that must not
    /// run a request twice retries elsewhere only when it cannot have
    /// (the dial, resolution or handshake failed before any of it was
    /// written).
    struct attempt {
        std::optional<std::pair<unsigned, std::string>> answer;
        bool may_have_arrived = false;
    };

    /// request(), saying whether a failed exchange may have delivered it.
    [[nodiscard]] auto attempt_request(
        std::string_view method, std::string_view base_url, const std::string& target,
        std::string body, std::string_view content_type, std::string_view agent,
        const std::vector<std::pair<std::string, std::string>>& headers = {}) const -> attempt {
        attempt out;
        const auto e = parse(base_url);
        if (!e || e->tls == _config.plaintext) {
            return out;  // a plaintext URL needs plaintext asked for, and the reverse
        }
        try {
            namespace http = boost::beast::http;
            http::request<http::string_body> req{http::string_to_verb(method), target, 11};
            req.set(http::field::host, e->host_header());
            req.set(http::field::user_agent, agent);
            req.set(http::field::content_type, content_type);
            for (const auto& [name, value] : headers) {
                req.set(name, value);
            }
            req.body() = std::move(body);
            req.prepare_payload();
            out.answer = e->tls ? exchange_tls(*e, req, out.may_have_arrived)
                                : exchange_plain(*e, req, out.may_have_arrived);
        } catch (const std::exception&) {
            out.answer.reset();
        }
        return out;
    }

    /// Starts a streamed request (see the file comment): dials, shakes
    /// hands, and sends the request line and headers of a chunked body.
    /// Null when that failed, in which case no byte of it was written, so
    /// the server cannot have acted on it. With `expect_continue` it sends
    /// `Expect: 100-continue` and waits for the server's interim answer:
    /// a final answer instead is the request's `early_status`.
    [[nodiscard]] auto open(std::string_view method, std::string_view base_url,
                            const std::string& target, std::string_view content_type,
                            std::string_view agent,
                            const std::vector<std::pair<std::string, std::string>>& headers = {},
                            bool expect_continue = false) const
        -> std::unique_ptr<streamed_request> {
        const auto e = parse(base_url);
        if (!e || e->tls == _config.plaintext) {
            return nullptr;
        }
        try {
            namespace http = boost::beast::http;
            http::request<http::empty_body> req{http::string_to_verb(method), target, 11};
            req.set(http::field::host, e->host_header());
            req.set(http::field::user_agent, agent);
            req.set(http::field::content_type, content_type);
            for (const auto& [name, value] : headers) {
                req.set(name, value);
            }
            req.chunked(true);
            if (expect_continue) {
                req.set(http::field::expect, "100-continue");
            }
            if (e->tls) {
                auto ctx = tls_context();
                if (!ctx) {
                    return nullptr;
                }
                auto s = std::make_unique<streamed<tls_stream>>(_config.timeout, std::move(ctx));
                if (!s->dial_tls(*this, *e) || !s->send_head(req, expect_continue)) {
                    return nullptr;
                }
                return s;
            }
            auto s = std::make_unique<streamed<plain_stream>>(_config.timeout, nullptr);
            if (!s->dial_plain(*this, *e) || !s->send_head(req, expect_continue)) {
                return nullptr;
            }
            return s;
        } catch (const std::exception&) {
            return nullptr;
        }
    }

private:
    using endpoint = dial_target;

    using plain_stream = boost::beast::tcp_stream;
    using tls_stream = boost::beast::ssl_stream<boost::beast::tcp_stream>;

    /// The client context `exchange_tls` and `open` dial with; null when
    /// the configuration lacks what it needs.
    [[nodiscard]] auto tls_context() const -> std::shared_ptr<boost::asio::ssl::context> {
        namespace ssl = boost::asio::ssl;
        if (_config.ca_path.empty() || (_config.client_certificate &&
                                        (_config.cert_path.empty() || _config.key_path.empty()))) {
            return nullptr;  // the server is always verified; members both ways
        }
        auto ctx = std::make_shared<ssl::context>(ssl::context::tls_client);
        ctx->set_options(ssl::context::default_workarounds | ssl::context::no_sslv2 |
                         ssl::context::no_sslv3 | ssl::context::no_tlsv1 |
                         ssl::context::no_tlsv1_1);
        SSL_CTX_set_min_proto_version(ctx->native_handle(), TLS1_3_VERSION);
        ctx->load_verify_file(_config.ca_path);
        if (_config.client_certificate) {
            ctx->use_certificate_chain_file(_config.cert_path);
            ctx->use_private_key_file(_config.key_path, ssl::context::pem);
        }
        ctx->set_verify_mode(ssl::verify_peer);
        return ctx;
    }

    /// A streamed request over a plain or TLS stream.
    template<typename Stream> class streamed final : public streamed_request {
    public:
        streamed(std::chrono::milliseconds step, std::shared_ptr<boost::asio::ssl::context> ctx)
            : _step(step), _ctx(std::move(ctx)), _stream(make_stream()) {
            fresh_parser();
        }

        ~streamed() override {
            boost::beast::error_code ec;
            if constexpr (std::is_same_v<Stream, tls_stream>) {
                if (_ok && _answered) {
                    lowest().expires_after(std::min(_step, std::chrono::milliseconds{1000}));
                    (void)kythira::beast_deadline::run(
                        _ioc, [&](auto h) { _stream.async_shutdown(std::move(h)); });
                }
            }
            (void)lowest().socket().shutdown(boost::asio::ip::tcp::socket::shutdown_both, ec);
        }

        auto dial_plain(const client& c, const endpoint& e) -> bool {
            const auto dialled_at = std::chrono::steady_clock::now();
            const auto endpoints = c.resolve(e);
            if (!endpoints) {
                return false;
            }
            lowest().expires_after(c.remaining(dialled_at));
            if (kythira::beast_deadline::run(
                    _ioc, [&](auto h) { lowest().async_connect(*endpoints, std::move(h)); })) {
                kythira::net_resolve::mark_unreachable(e.host, e.port, SOCK_STREAM, dialled_at);
                return false;
            }
            set_no_delay(lowest().socket());
            return true;
        }

        auto dial_tls(const client& c, const endpoint& e) -> bool {
            namespace ssl = boost::asio::ssl;
            if constexpr (std::is_same_v<Stream, tls_stream>) {
                if (SSL_set_tlsext_host_name(_stream.native_handle(), e.host.c_str()) != 1) {
                    return false;
                }
                _stream.set_verify_callback(ssl::host_name_verification(e.host));
                const auto dialled_at = std::chrono::steady_clock::now();
                const auto endpoints = c.resolve(e);
                if (!endpoints) {
                    return false;
                }
                lowest().expires_after(c.remaining(dialled_at));
                if (kythira::beast_deadline::run(
                        _ioc, [&](auto h) { lowest().async_connect(*endpoints, std::move(h)); })) {
                    kythira::net_resolve::mark_unreachable(e.host, e.port, SOCK_STREAM, dialled_at);
                    return false;
                }
                set_no_delay(lowest().socket());
                return !kythira::beast_deadline::run(_ioc, [&](auto h) {
                    _stream.async_handshake(ssl::stream_base::client, std::move(h));
                });
            } else {
                return false;
            }
        }

        auto send_head(boost::beast::http::request<boost::beast::http::empty_body>& req,
                       bool expect_continue) -> bool {
            namespace http = boost::beast::http;
            http::request_serializer<http::empty_body> sr{req};
            if (!step([&](auto h) { http::async_write_header(_stream, sr, std::move(h)); })) {
                return false;
            }
            if (!expect_continue) {
                return true;
            }
            // The interim 100, or the final answer the server gave instead.
            if (!step([&](auto h) {
                    http::async_read_header(_stream, _buffer, *_parser, std::move(h));
                })) {
                // Head written, no answer: the request may have reached it,
                // so the caller learns of it as a failed exchange.
                return true;
            }
            if (_parser->get().result() == http::status::continue_) {
                fresh_parser();
                return true;
            }
            _early = _parser->get().result_int();
            take_answer_head();
            return true;
        }

        auto write(std::string_view bytes) -> bool override {
            namespace http = boost::beast::http;
            if (!_ok || _finished || _early) {
                return false;
            }
            if (bytes.empty()) {
                return true;
            }
            return step([&](auto h) {
                boost::asio::async_write(_stream, http::make_chunk(boost::asio::buffer(bytes)),
                                         std::move(h));
            });
        }

        auto finish() -> std::optional<unsigned> override {
            namespace http = boost::beast::http;
            if (!_ok || _finished || _early) {
                return std::nullopt;
            }
            _finished = true;
            if (!step([&](auto h) {
                    boost::asio::async_write(_stream, http::make_chunk_last(), std::move(h));
                })) {
                return std::nullopt;
            }
            if (!step([&](auto h) {
                    http::async_read_header(_stream, _buffer, *_parser, std::move(h));
                })) {
                return std::nullopt;
            }
            take_answer_head();
            return _parser->get().result_int();
        }

        [[nodiscard]] auto early_status() const -> std::optional<unsigned> override {
            return _early;
        }

        [[nodiscard]] auto headers() const
            -> const std::vector<std::pair<std::string, std::string>>& override {
            return _headers;
        }

        auto read(std::string& out, std::size_t max) -> std::optional<bool> override {
            namespace http = boost::beast::http;
            if (!_ok || !_answered) {
                return std::nullopt;
            }
            if (_parser->is_done()) {
                return false;
            }
            const auto before = out.size();
            out.resize(before + std::max<std::size_t>(max, 1));
            auto& body = _parser->get().body();
            body.data = out.data() + before;
            body.size = out.size() - before;
            lowest().expires_after(_step);
            auto ec = kythira::beast_deadline::run(
                _ioc, [&](auto h) { http::async_read(_stream, _buffer, *_parser, std::move(h)); });
            const auto got = (out.size() - before) - body.size;
            out.resize(before + got);
            body.data = nullptr;
            body.size = 0;
            if (ec == http::error::need_buffer) {
                ec = {};
            }
            if (ec) {
                _ok = false;
                return std::nullopt;
            }
            return got > 0 || !_parser->is_done();
        }

    private:
        void fresh_parser() {
            _parser.emplace();
            _parser->body_limit(boost::none);
        }
        void take_answer_head() {
            _answered = true;
            for (const auto& f : _parser->get()) {
                _headers.emplace_back(std::string(f.name_string()), std::string(f.value()));
            }
        }

        auto make_stream() -> Stream {
            if constexpr (std::is_same_v<Stream, tls_stream>) {
                return Stream(_ioc, *_ctx);
            } else {
                return Stream(_ioc);
            }
        }
        auto lowest() -> boost::beast::tcp_stream& {
            if constexpr (std::is_same_v<Stream, tls_stream>) {
                return boost::beast::get_lowest_layer(_stream);
            } else {
                return _stream;
            }
        }
        template<typename Start> auto step(Start&& start) -> bool {
            lowest().expires_after(_step);
            _ok = _ok && !kythira::beast_deadline::run(_ioc, std::forward<Start>(start));
            return _ok;
        }

        std::chrono::milliseconds _step;
        boost::asio::io_context _ioc;
        std::shared_ptr<boost::asio::ssl::context> _ctx;
        Stream _stream;
        boost::beast::flat_buffer _buffer;
        /// Reset after an interim 100. No body limit: the caller reads in
        /// bounded pieces.
        std::optional<boost::beast::http::response_parser<boost::beast::http::buffer_body>> _parser;
        std::optional<unsigned> _early;
        std::vector<std::pair<std::string, std::string>> _headers;
        bool _ok = true;
        bool _finished = false;
        bool _answered = false;
    };

    [[nodiscard]] static auto parse(std::string_view url) -> std::optional<endpoint> {
        return parse_base_url(url);
    }

    template<typename Stream, typename Request>
    [[nodiscard]] auto send(boost::asio::io_context& ioc, Stream& stream, const Request& req,
                            bool& written) const
        -> std::optional<std::pair<unsigned, std::string>> {
        namespace http = boost::beast::http;
        using kythira::beast_deadline::run;
        written = true;  // from the first byte on, the server may act on it
        if (run(ioc, [&](auto h) { http::async_write(stream, req, std::move(h)); })) {
            return std::nullopt;
        }
        boost::beast::flat_buffer buffer;
        http::response_parser<http::string_body> parser;
        parser.body_limit(_config.max_body_bytes);
        if (run(ioc, [&](auto h) { http::async_read(stream, buffer, parser, std::move(h)); })) {
            return std::nullopt;
        }
        auto res = parser.release();
        return std::pair{res.result_int(), std::move(res.body())};
    }

    template<typename Request>
    [[nodiscard]] auto exchange_plain(const endpoint& e, const Request& req, bool& written) const
        -> std::optional<std::pair<unsigned, std::string>> {
        const auto dialled_at = std::chrono::steady_clock::now();
        const auto endpoints = resolve(e);
        if (!endpoints) {
            return std::nullopt;
        }
        using kythira::beast_deadline::run;
        boost::asio::io_context ioc;
        boost::beast::tcp_stream stream(ioc);
        stream.expires_after(remaining(dialled_at));
        if (run(ioc, [&](auto h) { stream.async_connect(*endpoints, std::move(h)); })) {
            kythira::net_resolve::mark_unreachable(e.host, e.port, SOCK_STREAM, dialled_at);
            return std::nullopt;
        }
        set_no_delay(stream.socket());
        auto out = send(ioc, stream, req, written);
        boost::beast::error_code ec;
        (void)stream.socket().shutdown(boost::asio::ip::tcp::socket::shutdown_both, ec);
        return out;
    }

    template<typename Request>
    [[nodiscard]] auto exchange_tls(const endpoint& e, const Request& req, bool& written) const
        -> std::optional<std::pair<unsigned, std::string>> {
        namespace ssl = boost::asio::ssl;
        ssl::context ctx(ssl::context::tls_client);
        ctx.set_options(ssl::context::default_workarounds | ssl::context::no_sslv2 |
                        ssl::context::no_sslv3 | ssl::context::no_tlsv1 | ssl::context::no_tlsv1_1);
        SSL_CTX_set_min_proto_version(ctx.native_handle(), TLS1_3_VERSION);
        if (_config.ca_path.empty() || (_config.client_certificate &&
                                        (_config.cert_path.empty() || _config.key_path.empty()))) {
            return std::nullopt;  // the server is always verified; members both ways
        }
        ctx.load_verify_file(_config.ca_path);
        if (_config.client_certificate) {
            ctx.use_certificate_chain_file(_config.cert_path);
            ctx.use_private_key_file(_config.key_path, ssl::context::pem);
        }
        ctx.set_verify_mode(ssl::verify_peer);
        const auto dialled_at = std::chrono::steady_clock::now();
        const auto endpoints = resolve(e);
        if (!endpoints) {
            return std::nullopt;
        }
        boost::asio::io_context ioc;
        boost::beast::ssl_stream<boost::beast::tcp_stream> stream(ioc, ctx);
        if (SSL_set_tlsext_host_name(stream.native_handle(), e.host.c_str()) != 1) {
            return std::nullopt;
        }
        stream.set_verify_callback(ssl::host_name_verification(e.host));
        using kythira::beast_deadline::run;
        auto& lowest = boost::beast::get_lowest_layer(stream);
        lowest.expires_after(remaining(dialled_at));
        if (run(ioc, [&](auto h) { lowest.async_connect(*endpoints, std::move(h)); })) {
            kythira::net_resolve::mark_unreachable(e.host, e.port, SOCK_STREAM, dialled_at);
            return std::nullopt;
        }
        set_no_delay(lowest.socket());
        if (run(ioc,
                [&](auto h) { stream.async_handshake(ssl::stream_base::client, std::move(h)); })) {
            return std::nullopt;
        }
        auto out = send(ioc, stream, req, written);
        // The close_notify exchange is a courtesy: a peer that drops the
        // connection instead is fine, and it never outlasts the deadline.
        (void)run(ioc, [&](auto h) { stream.async_shutdown(std::move(h)); });
        return out;
    }

    /// `e`'s addresses within the exchange's timeout, from the bounded
    /// resolver, or nothing when none came in time.
    [[nodiscard]] auto resolve(const endpoint& e) const
        -> std::optional<std::vector<boost::asio::ip::tcp::endpoint>> {
        auto addresses =
            kythira::net_resolve::resolve(e.host, e.port, SOCK_STREAM, _config.timeout);
        if (!addresses || addresses->empty()) {
            return std::nullopt;
        }
        std::vector<boost::asio::ip::tcp::endpoint> out;
        out.reserve(addresses->size());
        for (const auto& a : *addresses) {
            boost::asio::ip::tcp::endpoint ep;
            if (a.len > ep.capacity()) {
                continue;
            }
            std::memcpy(ep.data(), &a.addr, a.len);
            ep.resize(a.len);
            out.push_back(ep);
        }
        if (out.empty()) {
            return std::nullopt;
        }
        return out;
    }

    /// What is left of the exchange's timeout since `start`, the
    /// resolution included.
    [[nodiscard]] auto remaining(std::chrono::steady_clock::time_point start) const
        -> std::chrono::milliseconds {
        const auto spent = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - start);
        return std::max(_config.timeout - spent, std::chrono::milliseconds{1});
    }

    client_config _config;
};

}  // namespace kythira::mtls
