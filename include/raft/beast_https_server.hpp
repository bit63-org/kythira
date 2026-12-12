// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file beast_https_server.hpp
/// @brief A small Boost.Beast HTTPS server for the AWS-compatible front ends:
///        IAM and STS now (`.kiro/specs/iam-compatible-auth/` design
///        Component 7), and Kinesis, DynamoDB and S3 later. Modules may not
///        include each other, so it lives in core.
///
/// It follows `cache_http_front_end` (services/redis/), whose limits and
/// TLS setup it shares:
///
///  - One thread per connection, each with its own `io_context`. Every
///    socket operation is asynchronous with a Beast deadline and is driven to
///    completion before the thread moves on, so a handler reads like
///    blocking code while every read and write still has a timeout. A
///    handler may block on a Raft proposal; that holds only its own
///    connection.
///  - The `http-server-request-limits` connection gate caps the threads. A
///    connection over the cap is closed before its handshake.
///  - Header size, body size, and header, idle, I/O and handshake timeouts.
///  - TLS 1.2 or later. Plaintext only with `insecure_plaintext`, which
///    logs a warning every start (iam-compatible-auth Requirement 14.1).
///
/// **Client certificates.** With `client_ca_path` set, the server asks for a
/// client certificate but does not require one: SigV4 clients present none,
/// while admin tools authenticate with one. OpenSSL verifies a presented
/// certificate against that bundle, and a certificate that fails
/// verification fails the handshake. The handler sees whether a verified
/// certificate was presented and its URI SANs, and decides what that
/// identity may do.
///
/// `Expect: 100-continue` is answered with an interim 100 once the headers
/// have been read, before the body.
///
/// Whole bodies are read into memory, up to `max_body_bytes`: the Query and
/// JSON protocols this serves carry small bodies.
///
/// **Streaming bodies.** A `body_handler` (`set_body_handler`) sees each
/// HTTP/1.1 request once its headers are read, before any of its body, and
/// may take it through a `body_exchange`: it reads the body as it arrives
/// (`read`, a bounded piece at a time, with `max_streamed_body_bytes` as
/// the only limit on the whole) and writes its answer as it is produced
/// (`start` with a Content-Length or chunked, `write`, `finish`), so
/// neither body is held whole (S3 objects, s3-compatible-storage task
/// 17b). `Expect: 100-continue` is answered on the first `read`, so a
/// request refused before its body never asks the client for it. The
/// connection stays open for the next request only when the answer was
/// finished and the request body was read to its end; a short unread rest
/// is drained first (up to `streamed_drain_bytes`), so an early error
/// answer reaches a client still sending. A handler that declines (returns
/// false before touching the exchange) passes the request on to the
/// handlers below. HTTP/2 requests reach those handlers with whole bodies.
///
/// **Streaming responses.** A `stream_handler` (`set_stream_handler`) sees
/// each request first and may answer with a `streaming_response`: its head
/// is sent with `Transfer-Encoding: chunked`, then each piece `next`
/// produces as one chunk, until `next` says the body is complete (Kinesis
/// `SubscribeToShard` event streams). The connection closes after it.
///
/// **Certificate rotation.** With `tls_source` set, the identity and the
/// client trust bundle come from a `tls_material_source` instead of files,
/// and every material it publishes builds a fresh TLS context that the next
/// handshake uses; connections already open keep the context they started
/// with. `reload_tls()` does the same on demand, re-reading the files when
/// no source is set. A reload that fails (unreadable files, a key that does
/// not match) keeps the current context and is logged as a warning
/// (`.kiro/specs/kinesis-independent-layers/` Requirement 7.5).
///
/// **HTTP/2.** With `http2` set, and where the build has nghttp2
/// (KYTHIRA_HAS_NGHTTP2), the server also speaks HTTP/2: over TLS when ALPN
/// picks "h2" (offered before "http/1.1"), and in plaintext when a client
/// opens with the prior-knowledge preface (h2c). Requests reach the same
/// handlers as Beast requests, and a streaming response becomes DATA frames
/// on its own stream while the connection stays open for others
/// (`h2_server_session.hpp`). HTTP/1.1 clients are served as before.

#include <raft/asio_listeners.hpp>
#include <raft/http_connection_gate.hpp>
#include <raft/tls_material_source.hpp>

#if defined(KYTHIRA_HAS_NGHTTP2)
#include <raft/h2_server_session.hpp>
#endif

#include <boost/asio.hpp>
#include <boost/asio/ssl.hpp>
#include <boost/beast/core.hpp>
#include <boost/beast/http.hpp>
#include <boost/beast/ssl.hpp>

#include <openssl/bn.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>

#include <sys/socket.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cctype>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <list>
#include <memory>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

namespace kythira::https {

struct server_config {
    /// What to listen on: an IP literal, "*" (IPv4 and IPv6), or an
    /// /etc/hosts name of this host (net_bind.hpp).
    std::string bind_address{"0.0.0.0"};
    /// 0 picks a free port; `server::port()` reports it.
    std::uint16_t port{0};
    std::string tls_cert_path;  // chain, leaf first
    std::string tls_key_path;
    /// When set, clients may present a certificate chained to this bundle.
    std::string client_ca_path;
    /// When set, the server's identity and client trust bundle come from
    /// here instead of `tls_cert_path`/`tls_key_path` (which may then be
    /// empty), and rotate on every publish (see the file comment). The
    /// material's roots, when not empty, are trusted for client
    /// certificates alongside `client_ca_path`.
    std::shared_ptr<kythira::tls_material_source> tls_source;
    /// Serve plaintext HTTP instead of HTTPS. For tests only; start() logs a
    /// warning every time.
    bool insecure_plaintext{false};

    std::size_t max_connections{256};
    std::uint32_t max_header_bytes{16 * 1024};
    std::uint64_t max_body_bytes{std::uint64_t{1024} * 1024};
    std::chrono::seconds header_timeout{10};
    std::chrono::seconds idle_timeout{60};
    /// The body of the 503 a request gets while the server drains
    /// (`server::drain`): a caller that fails over on it can match it.
    std::string draining_body{"server shutting down\n"};
    std::chrono::seconds io_timeout{60};
    std::chrono::seconds handshake_timeout{10};
    /// Also speak HTTP/2 (see the file comment). Ignored, with a warning
    /// at start, in a build without nghttp2.
    bool http2{false};
    /// The most bytes a `body_handler` may read of one body; none when
    /// unset (the handler bounds it itself).
    std::optional<std::uint64_t> max_streamed_body_bytes;
    /// The most unread body bytes drained after a streamed answer so the
    /// connection can serve another request; a longer rest closes it.
    std::uint64_t streamed_drain_bytes{std::uint64_t{256} * 1024};
};

/// What the server knows about who sent a request.
struct request_context {
    /// The remote address as text, without a port: what a rate limiter
    /// charges.
    std::string peer_address;
    bool tls{false};
    /// True when the client presented a certificate that verified against
    /// `client_ca_path`.
    bool client_verified{false};
    /// The verified certificate's URI SANs; empty when none was presented.
    std::vector<std::string> client_uri_sans;
    /// The verified certificate's DNS SANs, and its serial number as
    /// lower-case hex without leading zeros; empty when none was presented.
    std::vector<std::string> client_dns_sans;
    std::string client_serial_hex;
};

using request = boost::beast::http::request<boost::beast::http::string_body>;
using response = boost::beast::http::response<boost::beast::http::string_body>;
/// Answers one request. Runs on the connection's thread. An exception
/// closes the connection with a 500.
using handler = std::function<response(const request&, const request_context&)>;
/// A response whose body is produced while it is sent.
struct streaming_response {
    /// Status and headers; its body is ignored.
    response head;
    /// Fills `chunk` with the next piece of the body, which may be empty
    /// when nothing is ready yet (the server then checks that it is still
    /// running and calls again). Returns false once the body is complete.
    /// Should not block for long: a second or so.
    std::function<bool(std::string& chunk)> next;
    /// Called when the body ends early: the client went away, a write
    /// timed out, or the server is stopping. May be empty.
    std::function<void()> cancel;
};
/// Sees each request before `handler`; nullopt passes it on.
using stream_handler =
    std::function<std::optional<streaming_response>(const request&, const request_context&)>;

/// One HTTP/1.1 request whose body a `body_handler` reads as it arrives
/// and whose answer it writes as it goes (see the file comment). Every
/// call runs on the connection's thread under the server's I/O timeout.
class body_exchange {
public:
    body_exchange() = default;
    body_exchange(const body_exchange&) = delete;
    auto operator=(const body_exchange&) -> body_exchange& = delete;
    body_exchange(body_exchange&&) = delete;
    auto operator=(body_exchange&&) -> body_exchange& = delete;
    virtual ~body_exchange() = default;

    /// The request line and headers; its body is empty.
    [[nodiscard]] virtual auto head() const -> const request& = 0;
    /// Appends at most `max` more bytes of the body to `out`. True while
    /// it appended bytes or more may follow; false once the body has
    /// ended. Throws `std::runtime_error` when the body cannot be read:
    /// the client went away or stalled, broke its framing, or sent more
    /// than `max_streamed_body_bytes`.
    virtual auto read(std::string& out, std::size_t max) -> bool = 0;
    /// True once `read` has seen the end of the body.
    [[nodiscard]] virtual auto body_done() const -> bool = 0;
    /// Sends the status and headers, once. With `length` the body is that
    /// many bytes (Content-Length; a HEAD answer reports it and sends
    /// none); without, it is chunked. False when the client is gone.
    virtual auto start(response head, std::optional<std::uint64_t> length) -> bool = 0;
    /// True once `start` has been called.
    [[nodiscard]] virtual auto started() const -> bool = 0;
    /// Sends the next body bytes. False when the client is gone, or the
    /// bytes would run past the length `start` gave.
    virtual auto write(std::string_view bytes) -> bool = 0;
    /// Ends the answer: false when it could not, or fewer bytes were
    /// written than the length `start` gave.
    virtual auto finish() -> bool = 0;
};

/// Takes HTTP/1.1 requests whose bodies stream. Returns false to pass a
/// request on to the other handlers, which it may do only before reading
/// any of the body or starting an answer. An exception before `start`
/// answers 500; after it, the connection is cut.
using body_handler = std::function<bool(body_exchange&, const request_context&)>;
/// Receives the server's own log lines: (is_warning, message).
using log_sink = std::function<void(bool, std::string_view)>;

struct server_stats {
    std::atomic<std::uint64_t> requests{0};
    std::atomic<std::uint64_t> connections_accepted{0};
    std::atomic<std::uint64_t> connections_rejected{0};
    std::atomic<std::uint64_t> handshake_failures{0};
    /// TLS contexts built after the first: certificate rotations.
    std::atomic<std::uint64_t> tls_reloads{0};
    std::atomic<std::uint64_t> tls_reload_failures{0};
};

namespace detail {

namespace asio = boost::asio;
namespace beast = boost::beast;

/// Runs one asynchronous operation on a connection's private `io_context`
/// to completion. Every operation passed here has a Beast deadline, so this
/// cannot block forever.
template<typename Start> auto drive(asio::io_context& ioc, Start&& start) -> beast::error_code {
    beast::error_code result = asio::error::would_block;
    bool done = false;
    std::forward<Start>(start)([&result, &done](beast::error_code ec, auto&&...) {
        result = ec;
        done = true;
    });
    ioc.restart();
    while (!done && ioc.run_one() != 0) {
    }
    return done ? result : beast::error_code(asio::error::operation_aborted);
}

template<typename Stream> auto lowest(Stream& s) -> beast::tcp_stream& {
    if constexpr (std::is_same_v<Stream, beast::tcp_stream>) {
        return s;
    } else {
        return beast::get_lowest_layer(s);
    }
}

/// The SANs of `cert` of one general-name type (GEN_URI or GEN_DNS).
inline auto ia5_sans(X509* cert, int type) -> std::vector<std::string> {
    std::vector<std::string> out;
    if (cert == nullptr) {
        return out;
    }
    auto* names =
        static_cast<GENERAL_NAMES*>(X509_get_ext_d2i(cert, NID_subject_alt_name, nullptr, nullptr));
    if (names == nullptr) {
        return out;
    }
    for (int i = 0; i < sk_GENERAL_NAME_num(names); ++i) {
        const GENERAL_NAME* gn = sk_GENERAL_NAME_value(names, i);
        if (gn->type != type) {
            continue;
        }
        const ASN1_STRING* s = gn->d.ia5;
        out.emplace_back(reinterpret_cast<const char*>(ASN1_STRING_get0_data(s)),
                         static_cast<std::size_t>(ASN1_STRING_length(s)));
    }
    GENERAL_NAMES_free(names);
    return out;
}

/// The URI SANs of `cert`.
inline auto uri_sans(X509* cert) -> std::vector<std::string> {
    return ia5_sans(cert, GEN_URI);
}

/// The serial number of `cert` as lower-case hex, no leading zeros.
inline auto serial_hex(X509* cert) -> std::string {
    if (cert == nullptr) {
        return {};
    }
    BIGNUM* bn = ASN1_INTEGER_to_BN(X509_get0_serialNumber(cert), nullptr);
    if (bn == nullptr) {
        return {};
    }
    char* hex = BN_bn2hex(bn);
    std::string out = hex != nullptr ? hex : "";
    OPENSSL_free(hex);
    BN_free(bn);
    for (auto& c : out) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return out;
}

/// True when the request carries `Expect: 100-continue` (the only
/// expectation HTTP defines; compared case-insensitively).
template<typename Header> auto expects_continue(const Header& h) -> bool {
    const auto it = h.find(boost::beast::http::field::expect);
    return it != h.end() && boost::beast::iequals(it->value(), "100-continue");
}

inline auto plain_reply(unsigned status, std::string_view body) -> response {
    response res{static_cast<boost::beast::http::status>(status), 11};
    res.set(boost::beast::http::field::content_type, "text/plain");
    res.keep_alive(false);
    res.body() = std::string(body);
    res.prepare_payload();
    return res;
}

}  // namespace detail

class server {
public:
    server(server_config config, handler on_request, log_sink log = {})
        : _config(std::move(config)), _handler(std::move(on_request)), _log(std::move(log)) {}

    server(const server&) = delete;
    auto operator=(const server&) -> server& = delete;
    server(server&&) = delete;
    auto operator=(server&&) -> server& = delete;
    ~server() { stop(); }

    /// Binds and starts accepting. Throws on a bad configuration or a bind
    /// failure.
    void start() {
        namespace ssl = boost::asio::ssl;
        if (_running.load()) {
            return;
        }
        if (!_handler) {
            throw std::invalid_argument("https server: no request handler");
        }
        if (_config.insecure_plaintext) {
            warn(
                "https server: PLAINTEXT listener (--insecure-plaintext); credentials and "
                "signatures cross the network unencrypted. For tests only.");
        } else {
            if (!_config.tls_source &&
                (_config.tls_cert_path.empty() || _config.tls_key_path.empty())) {
                throw std::invalid_argument("https server: a certificate and key are required");
            }
            if (_config.tls_source && _config.tls_source->generation() == 0) {
                throw std::invalid_argument(
                    "https server: the TLS material source has published nothing yet");
            }
            set_ssl_context(build_ssl_context());
            if (_config.tls_source) {
                _tls_subscription = _config.tls_source->subscribe(
                    [this](const std::shared_ptr<const kythira::tls_material>&, std::uint64_t) {
                        try_reload("material published");
                    });
            }
        }
#if !defined(KYTHIRA_HAS_NGHTTP2)
        if (_config.http2) {
            warn(
                "https server: HTTP/2 requested, but this build has no nghttp2; serving "
                "HTTP/1.1 only");
        }
#endif
        _gate = std::make_shared<http_detail::connection_gate>(_config.max_connections);
        _acceptors = net_bind::open_asio_acceptors(_accept_ioc, _config.bind_address, _config.port,
                                                   "https server");
        _port = _acceptors.front()->local_endpoint().port();
        _accepting = true;
        _running = true;
        for (const auto& a : _acceptors) {
            _accept_threads.emplace_back([this, a] { accept_loop(a); });
        }
    }

    /// Stops accepting new connections and leaves the open ones serving,
    /// for a server that drains before it stops: requests in flight finish
    /// and streams run on until `stop`. The listening port is closed, so a
    /// load balancer's next dial goes elsewhere. Idempotent.
    void stop_accepting() {
        const std::scoped_lock lock(_acceptors_mu);
        _accepting.store(false);
        for (const auto& a : _acceptors) {
            // Wakes the blocking accept(); the acceptor is closed only after
            // its thread is joined.
            (void)::shutdown(a->native_handle(), SHUT_RDWR);
        }
        for (auto& t : _accept_threads) {
            if (t.joinable()) {
                t.join();
            }
        }
        for (const auto& a : _acceptors) {
            boost::system::error_code ec;
            (void)a->close(ec);
        }
        _accept_threads.clear();
        _acceptors.clear();
    }

    /// Stops accepting and waits, up to `budget`, for the requests being
    /// answered to finish; a request that arrives meanwhile on an open
    /// connection is refused with 503 and its connection closed, and a
    /// connection closes after the answer it is writing. Whether every
    /// request in flight finished. `stop` afterwards ends what is left.
    ///
    /// For a server whose handlers commit what a request asks (a write
    /// forwarded to a Raft group): `stop` alone cuts every connection at
    /// once while their handlers run on, so a client loses the answer to
    /// a write that still commits, retries it, and the first attempt can
    /// land after writes the client made since.
    auto drain(std::chrono::milliseconds budget) -> bool {
        stop_accepting();
        std::unique_lock lock(_busy_mu);
        _draining = true;
        return _busy_cv.wait_for(lock, budget, [this] { return _busy == 0; });
    }

    /// Requests being answered now.
    [[nodiscard]] auto in_flight() const -> std::uint64_t {
        const std::scoped_lock lock(_busy_mu);
        return _busy;
    }

    /// Stops accepting, ends every connection and joins every thread.
    void stop() {
        _tls_subscription.reset();
        if (!_running.exchange(false)) {
            return;
        }
        stop_accepting();
        std::list<std::shared_ptr<connection>> live;
        {
            const std::lock_guard lock(_connections_mu);
            live.swap(_connections);
        }
        for (const auto& c : live) {
            const std::lock_guard lock(c->mu);
            if (c->fd >= 0) {
                (void)::shutdown(c->fd, SHUT_RDWR);
            }
        }
        for (const auto& c : live) {
            if (c->thread.joinable()) {
                c->thread.join();
            }
        }
    }

    [[nodiscard]] auto port() const noexcept -> std::uint16_t { return _port; }
    [[nodiscard]] auto stats() const noexcept -> const server_stats& { return _stats; }

    /// Rebuilds the TLS context from `tls_source`'s current material, or
    /// from the certificate files when there is no source, for every later
    /// handshake. Throws, keeping the current context, when the new
    /// material does not load. A no-op on a plaintext server.
    void reload_tls() {
        if (_config.insecure_plaintext || !current_ssl_context()) {
            return;
        }
        try {
            set_ssl_context(build_ssl_context());
            ++_stats.tls_reloads;
        } catch (...) {
            ++_stats.tls_reload_failures;
            throw;
        }
    }

    /// Answers requests with a streaming body (see the file comment). Set
    /// before `start()`.
    void set_stream_handler(stream_handler h) { _stream_handler = std::move(h); }

    /// Takes requests whose bodies stream both ways (see the file
    /// comment). Set before `start()`.
    void set_body_handler(body_handler h) { _body_handler = std::move(h); }

private:
    using tcp = boost::asio::ip::tcp;
    using plain_stream = boost::beast::tcp_stream;
    using tls_stream = boost::beast::ssl_stream<boost::beast::tcp_stream>;

    /// A request being answered, counted for `drain`; `admitted` is
    /// false once the server drains, and the request is refused.
    class busy_slot {
    public:
        explicit busy_slot(server& s) : _s(s) {
            const std::scoped_lock lock(_s._busy_mu);
            admitted = !_s._draining;
            if (admitted) {
                ++_s._busy;
            }
        }
        ~busy_slot() {
            if (!admitted) {
                return;
            }
            {
                const std::scoped_lock lock(_s._busy_mu);
                --_s._busy;
            }
            _s._busy_cv.notify_all();
        }
        busy_slot(const busy_slot&) = delete;
        auto operator=(const busy_slot&) -> busy_slot& = delete;
        busy_slot(busy_slot&&) = delete;
        auto operator=(busy_slot&&) -> busy_slot& = delete;

        bool admitted = false;

    private:
        server& _s;
    };

    [[nodiscard]] auto draining() const -> bool {
        const std::scoped_lock lock(_busy_mu);
        return _draining;
    }

    struct connection {
        boost::asio::io_context ioc{1};
        std::thread thread;
        std::atomic<bool> done{false};
        std::mutex mu;
        int fd = -1;  // for stop(); -1 once the stream no longer owns it
        http_detail::connection_gate::slot slot;
    };

    /// The answer to a request that arrives while the server drains.
    template<typename Stream> void refuse_draining(connection& c, Stream& stream) {
        auto res = detail::plain_reply(503, _config.draining_body);
        res.set(boost::beast::http::field::retry_after, "1");
        (void)write(c, stream, std::move(res));
    }

    /// Builds a server context from the source's material or the files.
    [[nodiscard]] auto build_ssl_context() const -> std::shared_ptr<boost::asio::ssl::context> {
        namespace ssl = boost::asio::ssl;
        auto ctx = std::make_shared<ssl::context>(ssl::context::tls_server);
        ctx->set_options(ssl::context::default_workarounds | ssl::context::no_sslv2 |
                         ssl::context::no_sslv3 | ssl::context::no_tlsv1 |
                         ssl::context::no_tlsv1_1);
        SSL_CTX_set_min_proto_version(ctx->native_handle(), TLS1_2_VERSION);
#if defined(KYTHIRA_HAS_NGHTTP2)
        if (_config.http2) {
            SSL_CTX_set_alpn_select_cb(ctx->native_handle(), &select_alpn, nullptr);
        }
#endif
        bool client_trust = false;
        if (_config.tls_source) {
            const auto m = _config.tls_source->current();
            if (!m || m->certificate_chain_pem.empty() || m->private_key_pem.empty()) {
                throw std::invalid_argument("https server: the TLS material has no identity");
            }
            ctx->use_certificate_chain(boost::asio::buffer(m->certificate_chain_pem.data(),
                                                           m->certificate_chain_pem.size()));
            ctx->use_private_key(
                boost::asio::buffer(m->private_key_pem.data(), m->private_key_pem.size()),
                ssl::context::pem);
            if (!m->root_certificates_pem.empty()) {
                add_trust_bundle(*ctx, m->root_certificates_pem);
                client_trust = true;
            }
        } else {
            ctx->use_certificate_chain_file(_config.tls_cert_path);
            ctx->use_private_key_file(_config.tls_key_path, ssl::context::pem);
        }
        if (!_config.client_ca_path.empty()) {
            ctx->load_verify_file(_config.client_ca_path);
            client_trust = true;
        }
        if (client_trust) {
            // Ask, do not require: verify_peer without
            // verify_fail_if_no_peer_cert.
            ctx->set_verify_mode(ssl::verify_peer);
            // Session resumption would skip the client-certificate check on
            // a resumed connection's context: keep it simple and off.
            SSL_CTX_set_session_cache_mode(ctx->native_handle(), SSL_SESS_CACHE_OFF);
            SSL_CTX_set_options(ctx->native_handle(), SSL_OP_NO_TICKET);
            static constexpr std::string_view sid = "kythira-https";
            SSL_CTX_set_session_id_context(ctx->native_handle(),
                                           reinterpret_cast<const unsigned char*>(sid.data()),
                                           static_cast<unsigned int>(sid.size()));
        }
        return ctx;
    }

    /// Adds every certificate in `pem` to the context's verify store.
    /// `ssl::context::add_certificate_authority` takes only the first
    /// certificate of a buffer, and a trust bundle may hold several roots.
    static void add_trust_bundle(boost::asio::ssl::context& ctx, const std::string& pem) {
        std::unique_ptr<BIO, kythira::tls_material_detail::bio_deleter> bio(
            BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size())));
        if (!bio) {
            throw std::runtime_error("https server: cannot read the trust bundle");
        }
        X509_STORE* store = SSL_CTX_get_cert_store(ctx.native_handle());
        int added = 0;
        while (X509* cert = PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr)) {
            const int ok = X509_STORE_add_cert(store, cert);
            X509_free(cert);
            if (ok != 1) {
                throw std::runtime_error("https server: cannot trust a bundle certificate");
            }
            ++added;
        }
        ERR_clear_error();  // the loop ends on "no start line"
        if (added == 0) {
            throw std::invalid_argument("https server: the trust bundle holds no certificate");
        }
    }

    void set_ssl_context(std::shared_ptr<boost::asio::ssl::context> ctx) {
        const std::lock_guard lock(_ssl_mu);
        _ssl_ctx = std::move(ctx);
    }

    [[nodiscard]] auto current_ssl_context() const -> std::shared_ptr<boost::asio::ssl::context> {
        const std::lock_guard lock(_ssl_mu);
        return _ssl_ctx;
    }

    void try_reload(std::string_view why) {
        try {
            reload_tls();
            debug(std::string("https server: TLS context reloaded (") + std::string(why) + ")");
        } catch (const std::exception& e) {
            warn(std::string("https server: TLS reload failed, keeping the current certificate: ") +
                 e.what());
        }
    }

    void warn(std::string_view m) const {
        if (_log) {
            _log(true, m);
        }
    }
    void debug(std::string_view m) const {
        if (_log) {
            _log(false, m);
        }
    }

    void accept_loop(const std::shared_ptr<tcp::acceptor>& acceptor) {
        while (_running.load()) {
            boost::system::error_code ec;
            tcp::socket socket(_accept_ioc);
            (void)acceptor->accept(socket, ec);
            if (ec) {
                if (!_running.load() || !_accepting.load() ||
                    ec == boost::asio::error::bad_descriptor ||
                    ec == boost::asio::error::operation_aborted) {
                    return;
                }
                std::this_thread::sleep_for(std::chrono::milliseconds{10});
                continue;
            }
            reap();
            auto slot = _gate->try_acquire();
            if (!slot) {
                ++_stats.connections_rejected;
                (void)socket.close(ec);
                continue;
            }
            ++_stats.connections_accepted;
            // Nagle off: an answer goes out as a head, body pieces and TLS
            // records written separately, and with Nagle each small write
            // after the first waits for the client's delayed ACK (about
            // 40 ms on Linux), at every hop of a call that crosses nodes.
            (void)socket.set_option(tcp::no_delay(true), ec);
            auto c = std::make_shared<connection>();
            c->slot = std::move(slot);
            {
                const std::lock_guard lock(_connections_mu);
                if (!_running.load()) {
                    return;
                }
                _connections.push_back(c);
            }
            c->thread =
                std::thread([this, c, s = std::move(socket)]() mutable { serve(c, std::move(s)); });
        }
    }

    void reap() {
        std::list<std::shared_ptr<connection>> finished;
        {
            const std::lock_guard lock(_connections_mu);
            for (auto it = _connections.begin(); it != _connections.end();) {
                if ((*it)->done.load()) {
                    finished.push_back(*it);
                    it = _connections.erase(it);
                } else {
                    ++it;
                }
            }
        }
        for (const auto& c : finished) {
            if (c->thread.joinable()) {
                c->thread.join();
            }
        }
    }

    void serve(const std::shared_ptr<connection>& c, tcp::socket socket) {
        try {
            boost::system::error_code ec;
            const auto protocol = socket.local_endpoint(ec).protocol();
            tcp::socket mine(c->ioc, protocol, socket.release());
            {
                const std::lock_guard lock(c->mu);
                c->fd = mine.native_handle();
            }
            auto forget = [&c] {
                const std::lock_guard lock(c->mu);
                c->fd = -1;
            };
            try {
                if (auto ctx = current_ssl_context()) {
                    tls_stream stream(plain_stream(std::move(mine)), *ctx);
                    serve_stream(*c, stream);
                } else {
                    plain_stream stream(std::move(mine));
                    serve_stream(*c, stream);
                }
            } catch (...) {
                forget();
                throw;
            }
            forget();
        } catch (const std::exception& e) {
            debug(std::string("https server: connection ended: ") + e.what());
        }
        c->slot.release();
        c->done = true;
    }

    template<typename Stream> void serve_stream(connection& c, Stream& stream) {
        namespace http = boost::beast::http;
        using detail::drive;
        using detail::lowest;
        request_context ctx;
        {
            boost::system::error_code ec;
            auto ep = lowest(stream).socket().remote_endpoint(ec);
            if (!ec) {
                auto addr = ep.address();
                if (addr.is_v6() && addr.to_v6().is_v4_mapped()) {
                    addr =
                        boost::asio::ip::make_address_v4(boost::asio::ip::v4_mapped, addr.to_v6());
                }
                ctx.peer_address = addr.to_string();
            }
        }
        if constexpr (!std::is_same_v<Stream, plain_stream>) {
            ctx.tls = true;
            lowest(stream).expires_after(_config.handshake_timeout);
            auto ec = drive(c.ioc, [&](auto h) {
                stream.async_handshake(boost::asio::ssl::stream_base::server, std::move(h));
            });
            if (ec) {
                ++_stats.handshake_failures;
                return;
            }
            SSL* ssl = stream.native_handle();
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
            X509* peer = SSL_get1_peer_certificate(ssl);
#else
            X509* peer = SSL_get_peer_certificate(ssl);
#endif
            if (peer != nullptr) {
                ctx.client_verified = SSL_get_verify_result(ssl) == X509_V_OK;
                if (ctx.client_verified) {
                    ctx.client_uri_sans = detail::uri_sans(peer);
                    ctx.client_dns_sans = detail::ia5_sans(peer, GEN_DNS);
                    ctx.client_serial_hex = detail::serial_hex(peer);
                }
                X509_free(peer);
            }
        }
        boost::beast::flat_buffer buffer;
#if defined(KYTHIRA_HAS_NGHTTP2)
        if (_config.http2 && start_h2(c, stream, ctx, buffer)) {
            lowest(stream).expires_after(std::chrono::seconds{1});
            if constexpr (!std::is_same_v<Stream, plain_stream>) {
                (void)drive(c.ioc, [&](auto h) { stream.async_shutdown(std::move(h)); });
            }
            boost::system::error_code ignored;
            (void)lowest(stream).socket().shutdown(tcp::socket::shutdown_both, ignored);
            return;
        }
#endif
        bool first = true;
        while (_running.load()) {
            lowest(stream).expires_after(first ? _config.header_timeout : _config.idle_timeout);
            first = false;
            if (_body_handler) {
                http::request_parser<http::buffer_body> head_parser;
                head_parser.header_limit(_config.max_header_bytes);
                head_parser.body_limit(
                    _config.max_streamed_body_bytes
                        ? boost::optional<std::uint64_t>(*_config.max_streamed_body_bytes)
                        : boost::none);
                auto ec = drive(c.ioc, [&](auto h) {
                    http::async_read_header(stream, buffer, head_parser, std::move(h));
                });
                if (ec == http::error::header_limit) {
                    (void)write(c, stream, detail::plain_reply(431, "request header too large\n"));
                    break;
                }
                if (ec == http::error::body_limit) {
                    (void)write(c, stream, detail::plain_reply(413, "request body too large\n"));
                    break;
                }
                if (ec) {
                    break;
                }
                const busy_slot slot(*this);
                if (!slot.admitted) {
                    refuse_draining(c, stream);
                    break;
                }
                bool keep = false;
                const auto taken = serve_streamed(c, stream, buffer, head_parser, ctx, keep);
                if (taken) {
                    if (!keep || draining()) {
                        break;
                    }
                    continue;
                }
                // Declined: read the body whole for the other handlers.
                http::request_parser<http::string_body> parser(std::move(head_parser));
                if (const auto n = parser.content_length(); n && *n > _config.max_body_bytes) {
                    (void)write(c, stream, detail::plain_reply(413, "request body too large\n"));
                    break;
                }
                parser.body_limit(_config.max_body_bytes);
                if (!serve_whole(c, stream, buffer, parser, ctx) || draining()) {
                    break;
                }
                continue;
            }
            http::request_parser<http::string_body> parser;
            parser.header_limit(_config.max_header_bytes);
            parser.body_limit(_config.max_body_bytes);
            auto ec = drive(c.ioc, [&](auto h) {
                http::async_read_header(stream, buffer, parser, std::move(h));
            });
            if (ec == http::error::header_limit) {
                (void)write(c, stream, detail::plain_reply(431, "request header too large\n"));
                break;
            }
            if (ec == http::error::body_limit) {
                (void)write(c, stream, detail::plain_reply(413, "request body too large\n"));
                break;
            }
            if (ec) {
                break;  // closed, timed out, or not HTTP
            }
            const busy_slot slot(*this);
            if (!slot.admitted) {
                refuse_draining(c, stream);
                break;
            }
            if (!serve_whole(c, stream, buffer, parser, ctx) || draining()) {
                break;
            }
        }
        lowest(stream).expires_after(std::chrono::seconds{1});
        if constexpr (!std::is_same_v<Stream, plain_stream>) {
            (void)drive(c.ioc, [&](auto h) { stream.async_shutdown(std::move(h)); });
        }
        boost::system::error_code ignored;
        (void)lowest(stream).socket().shutdown(tcp::socket::shutdown_both, ignored);
    }

    /// Reads the rest of a request whose headers `parser` holds, answers
    /// it through the stream handler or `handler`, and says whether the
    /// connection serves another request.
    template<typename Stream>
    auto serve_whole(connection& c, Stream& stream, boost::beast::flat_buffer& buffer,
                     boost::beast::http::request_parser<boost::beast::http::string_body>& parser,
                     const request_context& ctx) -> bool {
        namespace http = boost::beast::http;
        using detail::drive;
        using detail::lowest;
        if (!parser.is_done()) {
            if (detail::expects_continue(parser.get())) {
                // RFC 9110 15.2.1: a client that sent Expect:
                // 100-continue may wait for this before its body (KPL
                // waits its whole continue timeout on every batch).
                http::response<http::empty_body> go{http::status::continue_,
                                                    parser.get().version()};
                lowest(stream).expires_after(_config.io_timeout);
                auto ec =
                    drive(c.ioc, [&](auto h) { http::async_write(stream, go, std::move(h)); });
                if (ec) {
                    return false;
                }
            }
            lowest(stream).expires_after(_config.io_timeout);
            auto ec = drive(
                c.ioc, [&](auto h) { http::async_read(stream, buffer, parser, std::move(h)); });
            if (ec == http::error::body_limit) {
                (void)write(c, stream, detail::plain_reply(413, "request body too large\n"));
                return false;
            }
            if (ec) {
                return false;
            }
        }
        ++_stats.requests;
        const auto& req = parser.get();
        if (_stream_handler) {
            std::optional<streaming_response> streamed;
            try {
                streamed = _stream_handler(req, ctx);
            } catch (const std::exception& e) {
                warn(std::string("https server: stream handler failed: ") + e.what());
                (void)write(c, stream, detail::plain_reply(500, "internal error\n"));
                return false;
            }
            if (streamed) {
                write_streaming(c, stream, req.version(), std::move(*streamed));
                return false;
            }
        }
        response res;
        bool failed = false;
        try {
            res = _handler(req, ctx);
        } catch (const std::exception& e) {
            warn(std::string("https server: handler failed: ") + e.what());
            res = detail::plain_reply(500, "internal error\n");
            failed = true;
        }
        res.version(req.version());
        if (failed || !req.keep_alive()) {
            res.keep_alive(false);
        }
        // A HEAD answer keeps the Content-Length its handler set: the
        // length of the body a GET would send (RFC 9110 section 9.3.2),
        // not of its own empty body. S3's HeadObject depends on it.
        const bool head_answer = req.method() == boost::beast::http::verb::head;
        if (!head_answer || !res.has_content_length()) {
            res.prepare_payload();
        }
        const bool keep = res.keep_alive();
        return write(c, stream, std::move(res), head_answer) && keep;
    }

    /// A `body_exchange` over one connection's stream.
    template<typename Stream> class exchange final : public body_exchange {
    public:
        exchange(server& s, connection& c, Stream& stream, boost::beast::flat_buffer& buffer,
                 boost::beast::http::request_parser<boost::beast::http::buffer_body>& parser)
            : _s(s),
              _c(c),
              _stream(stream),
              _buffer(buffer),
              _parser(parser),
              _head(parser.get().base()),
              _done(parser.is_done()) {}

        [[nodiscard]] auto head() const -> const request& override { return _head; }
        [[nodiscard]] auto body_done() const -> bool override { return _done; }
        [[nodiscard]] auto started() const -> bool override { return _started; }
        [[nodiscard]] auto finished() const -> bool { return _finished; }
        [[nodiscard]] auto touched() const -> bool { return _read_any || _started; }

        auto read(std::string& out, std::size_t max) -> bool override {
            namespace http = boost::beast::http;
            using detail::drive;
            using detail::lowest;
            if (_done) {
                return false;
            }
            _read_any = true;
            if (!_continued && !_started && detail::expects_continue(_parser.get())) {
                _continued = true;
                http::response<http::empty_body> go{http::status::continue_,
                                                    _parser.get().version()};
                lowest(_stream).expires_after(_s._config.io_timeout);
                if (drive(_c.ioc, [&](auto h) { http::async_write(_stream, go, std::move(h)); })) {
                    throw std::runtime_error("https server: the client went away");
                }
            }
            _continued = true;
            const auto before = out.size();
            out.resize(before + std::max<std::size_t>(max, 1));
            auto& body = _parser.get().body();
            body.data = out.data() + before;
            body.size = out.size() - before;
            lowest(_stream).expires_after(_s._config.io_timeout);
            auto ec = drive(
                _c.ioc, [&](auto h) { http::async_read(_stream, _buffer, _parser, std::move(h)); });
            const auto got = (out.size() - before) - body.size;
            out.resize(before + got);
            body.data = nullptr;
            body.size = 0;
            if (ec == http::error::need_buffer) {
                ec = {};
            }
            if (ec == http::error::body_limit) {
                _too_large = true;
                throw std::runtime_error("https server: the request body is too large");
            }
            if (ec) {
                throw std::runtime_error("https server: the request body could not be read: " +
                                         ec.message());
            }
            _done = _parser.is_done();
            return got > 0 || !_done;
        }

        auto start(response head, std::optional<std::uint64_t> length) -> bool override {
            namespace http = boost::beast::http;
            if (_started) {
                return false;
            }
            _started = true;
            _is_head = _head.method() == http::verb::head;
            http::response<http::empty_body> h{head.base()};
            h.version(_head.version());
            if (!_head.keep_alive()) {
                h.keep_alive(false);
            }
            if (!_done && !_too_large) {
                // Answered before its body was read: say now whether the
                // rest is short enough to drain (see reusable()).
                // A client waiting for 100 Continue may never send it.
                const auto rest = _parser.content_length_remaining();
                if (!rest || *rest > _s._config.streamed_drain_bytes ||
                    (!_continued && detail::expects_continue(_parser.get()))) {
                    h.keep_alive(false);
                }
            } else if (_too_large) {
                h.keep_alive(false);
            }
            if (length) {
                h.content_length(*length);
                _length = length;
            } else if (!_is_head) {
                h.chunked(true);
            }
            _keep = h.keep_alive();
            http::response_serializer<http::empty_body> sr{h};
            detail::lowest(_stream).expires_after(_s._config.io_timeout);
            _ok = !detail::drive(
                _c.ioc, [&](auto hd) { http::async_write_header(_stream, sr, std::move(hd)); });
            return _ok;
        }

        auto write(std::string_view bytes) -> bool override {
            namespace http = boost::beast::http;
            if (!_started || !_ok || _finished) {
                return false;
            }
            if (bytes.empty() || _is_head) {
                return true;
            }
            detail::lowest(_stream).expires_after(_s._config.io_timeout);
            if (_length) {
                if (bytes.size() > *_length - _written) {
                    _ok = false;
                    return false;
                }
                _ok = !detail::drive(_c.ioc, [&](auto h) {
                    boost::asio::async_write(_stream, boost::asio::buffer(bytes), std::move(h));
                });
            } else {
                _ok = !detail::drive(_c.ioc, [&](auto h) {
                    boost::asio::async_write(_stream, http::make_chunk(boost::asio::buffer(bytes)),
                                             std::move(h));
                });
            }
            _written += bytes.size();
            return _ok;
        }

        auto finish() -> bool override {
            namespace http = boost::beast::http;
            if (!_started || !_ok || _finished) {
                return false;
            }
            if (!_is_head) {
                if (_length) {
                    if (_written != *_length) {
                        _ok = false;
                        return false;
                    }
                } else {
                    detail::lowest(_stream).expires_after(_s._config.io_timeout);
                    _ok = !detail::drive(_c.ioc, [&](auto h) {
                        boost::asio::async_write(_stream, http::make_chunk_last(), std::move(h));
                    });
                    if (!_ok) {
                        return false;
                    }
                }
            }
            _finished = true;
            return true;
        }

        /// After the handler: true when the connection can take another
        /// request (the answer was finished and wants it, and the request
        /// body is read to its end, draining a short rest).
        auto reusable() -> bool {
            if (!_finished || !_keep) {
                return false;
            }
            if (_done) {
                return true;
            }
            if (_too_large || (!_continued && detail::expects_continue(_parser.get()))) {
                return false;
            }
            // A body the handler did not read: drain a short rest.
            const auto limit = _s._config.streamed_drain_bytes;
            if (const auto n = _parser.content_length_remaining(); n && *n > limit) {
                return false;
            }
            std::string sink;
            std::uint64_t drained = 0;
            try {
                while (!_done && drained <= limit) {
                    sink.clear();
                    (void)read(sink, 64 * 1024);
                    drained += sink.size();
                }
            } catch (const std::exception&) {
                return false;
            }
            return _done;
        }

        /// Answers a request the handler left unanswered after failing.
        void fail_unstarted() {
            if (_started) {
                return;
            }
            _keep = false;
            auto r = detail::plain_reply(500, "internal error\n");
            (void)start(r, r.body().size());
            (void)write(r.body());
            (void)finish();
        }

    private:
        server& _s;
        connection& _c;
        Stream& _stream;
        boost::beast::flat_buffer& _buffer;
        boost::beast::http::request_parser<boost::beast::http::buffer_body>& _parser;
        request _head;
        bool _done;
        bool _read_any = false;
        bool _continued = false;
        bool _too_large = false;
        bool _started = false;
        bool _finished = false;
        bool _ok = true;
        bool _keep = false;
        bool _is_head = false;
        std::optional<std::uint64_t> _length;
        std::uint64_t _written = 0;
    };

    /// Offers a request whose headers `parser` holds to the body handler.
    /// False when it declined; `keep` then says nothing. Otherwise `keep`
    /// says whether the connection serves another request.
    template<typename Stream>
    auto serve_streamed(connection& c, Stream& stream, boost::beast::flat_buffer& buffer,
                        boost::beast::http::request_parser<boost::beast::http::buffer_body>& parser,
                        const request_context& ctx, bool& keep) -> bool {
        exchange<Stream> x(*this, c, stream, buffer, parser);
        bool taken = false;
        try {
            taken = _body_handler(x, ctx);
        } catch (const std::exception& e) {
            if (!x.touched()) {
                // Nothing read or sent: still a whole-body request.
                warn(std::string("https server: body handler failed: ") + e.what());
            } else {
                debug(std::string("https server: streamed request ended: ") + e.what());
            }
            ++_stats.requests;
            x.fail_unstarted();
            keep = false;
            return true;
        }
        if (!taken) {
            if (x.touched()) {
                // A handler that read or answered cannot pass it on.
                ++_stats.requests;
                x.fail_unstarted();
                keep = false;
                return true;
            }
            return false;
        }
        ++_stats.requests;
        if (!x.started()) {
            x.fail_unstarted();
            keep = false;
            return true;
        }
        keep = x.reusable();
        return true;
    }

#if defined(KYTHIRA_HAS_NGHTTP2)
    // Prefers h2 when the client offers it; no ALPN answer otherwise.
    static auto select_alpn(SSL* /*ssl*/, const unsigned char** out, unsigned char* outlen,
                            const unsigned char* in, unsigned int inlen, void* /*arg*/) -> int {
        unsigned char* chosen = nullptr;
        if (SSL_select_next_proto(
                &chosen, outlen,
                reinterpret_cast<const unsigned char*>(h2::k_alpn_protocols.data()),
                static_cast<unsigned int>(h2::k_alpn_protocols.size()), in,
                inlen) != OPENSSL_NPN_NEGOTIATED) {
            return SSL_TLSEXT_ERR_NOACK;
        }
        *out = chosen;
        return SSL_TLSEXT_ERR_OK;
    }

    struct h2_hooks {
        server& _server;
        const request_context& _ctx;
        auto handle(const request& req) -> response {
            ++_server._stats.requests;
            return _server._handler(req, _ctx);
        }
        auto stream(const request& req) -> std::optional<streaming_response> {
            if (!_server._stream_handler) {
                return std::nullopt;
            }
            auto s = _server._stream_handler(req, _ctx);
            if (s) {
                ++_server._stats.requests;
            }
            return s;
        }
        [[nodiscard]] auto running() const -> bool { return _server._running.load(); }
    };

    // Serves the connection as HTTP/2 when the client speaks it: ALPN "h2"
    // on TLS, or the prior-knowledge preface in plaintext (peeked into
    // `buffer`, which HTTP/1.1 then reads on from). True when it did.
    template<typename Stream>
    auto start_h2(connection& c, Stream& stream, const request_context& ctx,
                  boost::beast::flat_buffer& buffer) -> bool {
        std::string preread;
        if constexpr (std::is_same_v<Stream, plain_stream>) {
            const auto preface = h2::k_preface;
            for (;;) {
                const std::string_view have(static_cast<const char*>(buffer.data().data()),
                                            buffer.size());
                const auto n = std::min(have.size(), preface.size());
                if (have.substr(0, n) != preface.substr(0, n)) {
                    return false;  // HTTP/1.1
                }
                if (n == preface.size()) {
                    break;
                }
                detail::lowest(stream).expires_after(_config.header_timeout);
                std::size_t got = 0;
                const auto ec = detail::drive(c.ioc, [&](auto h) {
                    stream.async_read_some(buffer.prepare(4096),
                                           [&got, h = std::move(h)](boost::beast::error_code e,
                                                                    std::size_t k) mutable {
                                               got = k;
                                               h(e);
                                           });
                });
                buffer.commit(got);
                if (ec) {
                    return false;  // the HTTP/1.1 read sees the same failure
                }
            }
            preread.assign(static_cast<const char*>(buffer.data().data()), buffer.size());
        } else {
            const unsigned char* proto = nullptr;
            unsigned int len = 0;
            SSL_get0_alpn_selected(stream.native_handle(), &proto, &len);
            if (std::string_view(reinterpret_cast<const char*>(proto), len) != "h2") {
                return false;
            }
        }
        detail::lowest(stream).expires_never();
        h2_hooks hooks{*this, ctx};
        h2::session<Stream, h2_hooks> session(
            c.ioc, stream, hooks,
            h2::limits{.max_header_bytes = _config.max_header_bytes,
                       .max_body_bytes = _config.max_body_bytes,
                       .idle_timeout = _config.idle_timeout,
                       .io_timeout = _config.io_timeout,
                       .max_concurrent_streams = 100});
        session.run(preread);
        return true;
    }
#endif

    // The head, then each piece as a chunk, then the last chunk. Any failure
    // ends the body early and cancels it.
    template<typename Stream>
    void write_streaming(connection& c, Stream& stream, unsigned version, streaming_response s) {
        namespace http = boost::beast::http;
        auto& head = s.head;
        head.version(version);
        head.keep_alive(false);
        head.chunked(true);
        head.body().clear();
        bool complete = false;
        try {
            http::response_serializer<http::string_body> sr{head};
            detail::lowest(stream).expires_after(_config.io_timeout);
            auto ec = detail::drive(
                c.ioc, [&](auto h) { http::async_write_header(stream, sr, std::move(h)); });
            std::string piece;
            while (!ec && _running.load()) {
                piece.clear();
                const bool more = s.next(piece);
                if (!piece.empty()) {
                    detail::lowest(stream).expires_after(_config.io_timeout);
                    ec = detail::drive(c.ioc, [&](auto h) {
                        boost::asio::async_write(
                            stream, http::make_chunk(boost::asio::buffer(piece)), std::move(h));
                    });
                }
                if (!more) {
                    if (!ec) {
                        detail::lowest(stream).expires_after(_config.io_timeout);
                        ec = detail::drive(c.ioc, [&](auto h) {
                            boost::asio::async_write(stream, http::make_chunk_last(), std::move(h));
                        });
                    }
                    complete = !ec;
                    break;
                }
            }
        } catch (const std::exception& e) {
            debug(std::string("https server: streaming response ended: ") + e.what());
        }
        if (!complete && s.cancel) {
            s.cancel();
        }
    }

    /// `head_answer`: `res` answers a HEAD request, so a Content-Length the
    /// handler set is kept (see the request loop).
    template<typename Stream>
    auto write(connection& c, Stream& stream, response res, bool head_answer = false) -> bool {
        namespace http = boost::beast::http;
        detail::lowest(stream).expires_after(_config.io_timeout);
        if (!head_answer || !res.has_content_length()) {
            res.prepare_payload();
        }
        auto ec =
            detail::drive(c.ioc, [&](auto h) { http::async_write(stream, res, std::move(h)); });
        return !ec;
    }

    server_config _config;
    handler _handler;
    stream_handler _stream_handler;
    body_handler _body_handler;
    log_sink _log;
    server_stats _stats;
    std::atomic<bool> _running{false};
    std::uint16_t _port{0};
    boost::asio::io_context _accept_ioc;
    mutable std::mutex _ssl_mu;
    std::shared_ptr<boost::asio::ssl::context> _ssl_ctx;
    kythira::tls_material_source::subscription _tls_subscription;
    std::shared_ptr<http_detail::connection_gate> _gate;
    std::mutex _acceptors_mu;
    std::atomic<bool> _accepting{false};
    mutable std::mutex _busy_mu;
    std::condition_variable _busy_cv;
    std::uint64_t _busy = 0;
    bool _draining = false;
    std::vector<std::shared_ptr<tcp::acceptor>> _acceptors;
    std::vector<std::thread> _accept_threads;
    std::mutex _connections_mu;
    std::list<std::shared_ptr<connection>> _connections;
};

}  // namespace kythira::https
