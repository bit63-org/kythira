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
///
/// **Kept connections.** A connection whose answer was read to its end
/// waits, idle, for the next request to the same endpoint, so a member
/// does not pay a dial and a TLS handshake (about 25 ms between S3 layers,
/// s3-compatible-storage task 23) per call. The pool is bounded per
/// endpoint (`client_config::pooled_per_endpoint`) and in time
/// (`pool_idle`, shorter than the servers' idle timeouts), and copies of a
/// client share it. A kept connection is only taken while its socket shows
/// nothing to read (a peer that closed or reset it shows end of stream);
/// one dialled with certificate files that have changed since is retired
/// with every other, so a rotated CA or client certificate is used from
/// the next request on. A kept connection that fails before any of the
/// answer came is the race with its server closing it: the request is
/// sent again on a new connection when none of it can have arrived (the
/// write failed, or a 100-continue head got no answer), or when the
/// method is safe to repeat (GET, HEAD, OPTIONS); otherwise the caller
/// learns of a request that may have arrived, as on any connection.

#include <raft/beast_deadline.hpp>
#include <raft/bounded_resolver.hpp>

#include <boost/asio/connect.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/ssl.hpp>
#include <boost/beast/core.hpp>
#include <boost/beast/http.hpp>
#include <boost/beast/ssl.hpp>

#include <raft/tls_material_source.hpp>

#include <openssl/ssl.h>

#include <poll.h>
#include <sys/socket.h>

#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <exception>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>
#include <tuple>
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
    /// Idle connections kept per endpoint for the next request (see the
    /// file comment); 0 dials a new connection for every request.
    std::size_t pooled_per_endpoint = 8;
    /// The longest a kept connection waits for its next request. Well
    /// under the servers' idle timeouts (beast_https_server's is 60 s), and
    /// short, so a peer that went away silently (a partition) is rarely
    /// still in the pool. A server's `Keep-Alive: timeout=N` shortens it
    /// to half of N.
    std::chrono::milliseconds pool_idle{5000};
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

namespace detail {

using plain_stream = boost::beast::tcp_stream;
using tls_stream = boost::beast::ssl_stream<boost::beast::tcp_stream>;

/// One connection to an endpoint with the io_context its blocking steps
/// run on, so it can wait in a pool between requests and be driven by
/// whichever thread takes it next.
template<typename Stream> struct connection {
    explicit connection(std::shared_ptr<boost::asio::ssl::context> context)
        : ctx(std::move(context)), stream(make_stream()) {}
    connection(const connection&) = delete;
    auto operator=(const connection&) -> connection& = delete;
    connection(connection&&) = delete;
    auto operator=(connection&&) -> connection& = delete;
    ~connection() = default;

    auto lowest() -> boost::beast::tcp_stream& {
        if constexpr (std::is_same_v<Stream, tls_stream>) {
            return boost::beast::get_lowest_layer(stream);
        } else {
            return stream;
        }
    }

    boost::asio::io_context ioc;
    std::shared_ptr<boost::asio::ssl::context> ctx;
    Stream stream;
    /// Bytes read past an answer; a connection is kept only while empty.
    boost::beast::flat_buffer buffer;
    /// "host port" of the endpoint dialled.
    std::string key;
    /// The client context's generation it was dialled with.
    std::uint64_t generation = 0;
    std::chrono::steady_clock::time_point idle_since{};
    std::chrono::milliseconds idle_limit{0};

private:
    auto make_stream() -> Stream {
        if constexpr (std::is_same_v<Stream, tls_stream>) {
            return Stream(ioc, *ctx);
        } else {
            return Stream(ioc);
        }
    }
};

/// Whether an idle socket is still open: an HTTP/1.1 server sends nothing
/// between answers, so anything to read (end of stream, a reset, stray
/// bytes) means the connection is no good for another request.
inline auto idle_and_open(int fd) -> bool {
    pollfd p{.fd = fd, .events = POLLIN, .revents = 0};
    return ::poll(&p, 1, 0) == 0;
}

/// The N of a `Keep-Alive: timeout=N` header value, when it names one.
inline auto keep_alive_timeout(std::string_view value) -> std::optional<std::chrono::seconds> {
    const auto at = value.find("timeout=");
    if (at == std::string_view::npos) {
        return std::nullopt;
    }
    value.remove_prefix(at + 8);
    long long n = 0;
    const auto [end, ec] = std::from_chars(value.data(), value.data() + value.size(), n);
    if (ec != std::errc{} || end == value.data() || n < 0) {
        return std::nullopt;
    }
    return std::chrono::seconds{n};
}

/// The stamps of the files a client's TLS context is read from (CA,
/// certificate, key), to see when they change.
using material_stamps = std::array<std::optional<tls_material_detail::file_stamp>, 3>;

/// The idle connections a client keeps (see the file comment), and the
/// TLS context new connections are dialled with, read again whenever one
/// of its files changes. Shared by copies of a client; thread-safe.
class connection_pool {
public:
    connection_pool(std::size_t per_endpoint, std::chrono::milliseconds idle)
        : _per_endpoint(per_endpoint), _idle(idle) {}

    [[nodiscard]] auto enabled() const -> bool {
        return _per_endpoint > 0 && _idle > std::chrono::milliseconds::zero();
    }

    /// The context to dial with and its generation: the cached one while
    /// `stamps` match the files it was read from, else one `build` reads
    /// now (null when it cannot), retiring every kept TLS connection.
    template<typename Build>
    auto context(const material_stamps& stamps, Build&& build)
        -> std::pair<std::shared_ptr<boost::asio::ssl::context>, std::uint64_t> {
        {
            const std::scoped_lock lock(_mutex);
            if (_ctx && stamps == _stamps) {
                return {_ctx, _generation};
            }
        }
        auto fresh = std::forward<Build>(build)();  // outside the lock: reads files
        if (!fresh) {
            return {nullptr, 0};
        }
        std::vector<std::unique_ptr<connection<tls_stream>>> retired;  // closed unlocked
        const std::scoped_lock lock(_mutex);
        if (!_ctx || stamps != _stamps) {
            _ctx = std::move(fresh);
            _stamps = stamps;
            ++_generation;
            retired = std::move(_tls);
            _tls.clear();
        }
        return {_ctx, _generation};
    }

    /// A kept connection to `key` dialled under `generation` that is still
    /// open and has not waited too long, newest first; null when none.
    /// Kept connections to `key` that fail those tests are closed.
    template<typename Stream>
    auto take(const std::string& key, std::uint64_t generation)
        -> std::unique_ptr<connection<Stream>> {
        if (!enabled()) {
            return nullptr;
        }
        std::vector<std::unique_ptr<connection<Stream>>> closed;  // closed unlocked
        const auto now = std::chrono::steady_clock::now();
        const std::scoped_lock lock(_mutex);
        auto& idle = list<Stream>();
        for (std::size_t i = idle.size(); i-- > 0;) {
            if (idle[i]->key != key) {
                continue;
            }
            auto c = std::move(idle[i]);
            idle.erase(idle.begin() + static_cast<std::ptrdiff_t>(i));
            if (c->generation == generation && now - c->idle_since <= c->idle_limit &&
                idle_and_open(c->lowest().socket().native_handle())) {
                return c;
            }
            closed.push_back(std::move(c));
        }
        return nullptr;
    }

    /// Keeps `c`, whose answer was read to its end, for `limit`. The
    /// oldest kept connection to its endpoint is closed when that has
    /// `per_endpoint` already, and any that waited too long are.
    template<typename Stream>
    void give(std::unique_ptr<connection<Stream>> c, std::chrono::milliseconds limit) {
        if (!enabled() || limit <= std::chrono::milliseconds::zero()) {
            return;
        }
        c->lowest().expires_never();
        c->idle_since = std::chrono::steady_clock::now();
        c->idle_limit = std::min(limit, _idle);
        std::vector<std::unique_ptr<connection<Stream>>> closed;  // closed unlocked
        const std::scoped_lock lock(_mutex);
        auto& idle = list<Stream>();
        std::size_t same = 0;
        for (std::size_t i = 0; i < idle.size();) {
            if (c->idle_since - idle[i]->idle_since > idle[i]->idle_limit) {
                closed.push_back(std::move(idle[i]));
                idle.erase(idle.begin() + static_cast<std::ptrdiff_t>(i));
                continue;
            }
            same += idle[i]->key == c->key ? 1 : 0;
            ++i;
        }
        for (std::size_t i = 0; same >= _per_endpoint && i < idle.size();) {
            if (idle[i]->key == c->key) {  // oldest first
                closed.push_back(std::move(idle[i]));
                idle.erase(idle.begin() + static_cast<std::ptrdiff_t>(i));
                --same;
                continue;
            }
            ++i;
        }
        idle.push_back(std::move(c));
    }

    /// Connections kept now (tests).
    [[nodiscard]] auto idle_count() const -> std::size_t {
        const std::scoped_lock lock(_mutex);
        return _plain.size() + _tls.size();
    }

private:
    template<typename Stream> auto list() -> std::vector<std::unique_ptr<connection<Stream>>>& {
        if constexpr (std::is_same_v<Stream, tls_stream>) {
            return _tls;
        } else {
            return _plain;
        }
    }

    const std::size_t _per_endpoint;
    const std::chrono::milliseconds _idle;
    mutable std::mutex _mutex;
    std::vector<std::unique_ptr<connection<plain_stream>>> _plain;  // oldest first
    std::vector<std::unique_ptr<connection<tls_stream>>> _tls;      // oldest first
    std::shared_ptr<boost::asio::ssl::context> _ctx;
    material_stamps _stamps{};
    std::uint64_t _generation = 0;
};

}  // namespace detail

/// HTTPS requests with this side's certificate, on connections kept
/// between requests (see the file comment): TLS 1.3 only, the server's
/// certificate checked against `ca_path` and the host dialled. Copies
/// share their kept connections; every call is thread-safe.
class client {
public:
    explicit client(client_config config)
        : _config(std::move(config)),
          _pool(std::make_shared<detail::connection_pool>(_config.pooled_per_endpoint,
                                                          _config.pool_idle)) {}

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
            out.answer = e->tls ? exchange<tls_stream>(*e, req, out.may_have_arrived)
                                : exchange<plain_stream>(*e, req, out.may_have_arrived);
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
    /// a final answer instead is the request's `early_status`. A request
    /// whose answer is read to its end leaves its connection for the next.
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
                return open_on<tls_stream>(*e, req, expect_continue);
            }
            return open_on<plain_stream>(*e, req, expect_continue);
        } catch (const std::exception&) {
            return nullptr;
        }
    }

    /// Connections kept for later requests now (tests).
    [[nodiscard]] auto idle_connections() const -> std::size_t { return _pool->idle_count(); }

private:
    using endpoint = dial_target;

    using plain_stream = detail::plain_stream;
    using tls_stream = detail::tls_stream;
    template<typename Stream> using connection = detail::connection<Stream>;

    /// A new client context from the configured files; null when the
    /// configuration lacks what it needs.
    [[nodiscard]] auto build_tls_context() const -> std::shared_ptr<boost::asio::ssl::context> {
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

    /// The context new TLS connections dial with and its generation: read
    /// again, and every kept connection retired, once a file changed.
    [[nodiscard]] auto tls_context() const
        -> std::pair<std::shared_ptr<boost::asio::ssl::context>, std::uint64_t> {
        using tls_material_detail::stamp_of;
        const detail::material_stamps stamps{
            stamp_of(_config.ca_path),
            _config.client_certificate ? stamp_of(_config.cert_path) : std::nullopt,
            _config.client_certificate ? stamp_of(_config.key_path) : std::nullopt};
        return _pool->context(stamps, [this] { return build_tls_context(); });
    }

    [[nodiscard]] static auto key_of(const endpoint& e) -> std::string {
        return e.host + " " + e.port;
    }

    /// A kept connection to `e`, or null when there is none to use.
    template<typename Stream>
    [[nodiscard]] auto take(const endpoint& e) const -> std::unique_ptr<connection<Stream>> {
        if (!_pool->enabled()) {
            return nullptr;
        }
        std::uint64_t generation = 0;
        if constexpr (std::is_same_v<Stream, tls_stream>) {
            const auto [ctx, g] = tls_context();
            if (!ctx) {
                return nullptr;
            }
            generation = g;
        }
        return _pool->take<Stream>(key_of(e), generation);
    }

    /// A new connection to `e`, dialled and (TLS) handshaken within what
    /// is left of the timeout since `start`; null when that failed.
    template<typename Stream>
    [[nodiscard]] auto dial(const endpoint& e, std::chrono::steady_clock::time_point start) const
        -> std::unique_ptr<connection<Stream>> {
        namespace ssl = boost::asio::ssl;
        using kythira::beast_deadline::run;
        std::shared_ptr<ssl::context> ctx;
        std::uint64_t generation = 0;
        if constexpr (std::is_same_v<Stream, tls_stream>) {
            std::tie(ctx, generation) = tls_context();
            if (!ctx) {
                return nullptr;
            }
        }
        auto c = std::make_unique<connection<Stream>>(std::move(ctx));
        c->key = key_of(e);
        c->generation = generation;
        if constexpr (std::is_same_v<Stream, tls_stream>) {
            if (SSL_set_tlsext_host_name(c->stream.native_handle(), e.host.c_str()) != 1) {
                return nullptr;
            }
            c->stream.set_verify_callback(ssl::host_name_verification(e.host));
        }
        const auto dialled_at = std::chrono::steady_clock::now();
        const auto endpoints = resolve(e);
        if (!endpoints) {
            return nullptr;
        }
        c->lowest().expires_after(remaining(start));
        if (run(c->ioc, [&](auto h) { c->lowest().async_connect(*endpoints, std::move(h)); })) {
            kythira::net_resolve::mark_unreachable(e.host, e.port, SOCK_STREAM, dialled_at);
            return nullptr;
        }
        set_no_delay(c->lowest().socket());
        if constexpr (std::is_same_v<Stream, tls_stream>) {
            if (run(c->ioc, [&](auto h) {
                    c->stream.async_handshake(ssl::stream_base::client, std::move(h));
                })) {
                return nullptr;
            }
        }
        return c;
    }

    /// How long a connection that answered `res` may be
    /// kept: nothing when the server is closing it, else the pool's limit,
    /// shortened by the server's own `Keep-Alive: timeout`.
    template<typename Message>
    [[nodiscard]] static auto keep_for(const Message& res, std::chrono::milliseconds pool_idle)
        -> std::chrono::milliseconds {
        if (!res.keep_alive()) {
            return std::chrono::milliseconds::zero();
        }
        auto limit = pool_idle;
        if (const auto ka = res.find("Keep-Alive"); ka != res.end()) {
            if (const auto t = detail::keep_alive_timeout(ka->value())) {
                limit = std::min(limit, std::chrono::milliseconds{*t} / 2);
            }
        }
        return limit;
    }

    /// Keeps `c` for `limit` when that is positive; otherwise closes it
    /// (with TLS's close_notify, under the deadline still set on it).
    template<typename Stream>
    void release(std::unique_ptr<connection<Stream>> c, std::chrono::milliseconds limit) const {
        if (_pool->enabled() && limit > std::chrono::milliseconds::zero() &&
            c->buffer.size() == 0) {
            _pool->give(std::move(c), limit);
            return;
        }
        // The close_notify exchange is a courtesy: a peer that drops the
        // connection instead is fine, and it never outlasts the deadline.
        if constexpr (std::is_same_v<Stream, tls_stream>) {
            (void)kythira::beast_deadline::run(
                c->ioc, [&](auto h) { c->stream.async_shutdown(std::move(h)); });
        } else {
            boost::beast::error_code ec;
            (void)c->lowest().socket().shutdown(boost::asio::ip::tcp::socket::shutdown_both, ec);
        }
    }

    [[nodiscard]] static auto timed_out(const boost::beast::error_code& ec) -> bool {
        return ec == boost::beast::error::timeout;
    }

    /// Methods a server must not act on differently when sent twice.
    [[nodiscard]] static auto safe_to_repeat(boost::beast::http::verb v) -> bool {
        using boost::beast::http::verb;
        return v == verb::get || v == verb::head || v == verb::options;
    }

    /// One whole request on a kept connection or a new one, the whole
    /// exchange under the timeout. A kept connection that fails before any
    /// of the answer came is replaced by a new one when the request cannot
    /// have arrived or is safe to repeat (see the file comment).
    template<typename Stream, typename Request>
    [[nodiscard]] auto exchange(const endpoint& e, const Request& req, bool& written) const
        -> std::optional<std::pair<unsigned, std::string>> {
        namespace http = boost::beast::http;
        using kythira::beast_deadline::run;
        const auto start = std::chrono::steady_clock::now();
        const bool keep = req.keep_alive();
        auto c = keep ? take<Stream>(e) : nullptr;
        for (;;) {
            const bool reused = c != nullptr;
            if (reused) {
                c->lowest().expires_after(remaining(start));
            } else {
                c = dial<Stream>(e, start);
                if (!c) {
                    return std::nullopt;
                }
            }
            written = true;  // from the first byte on, the server may act on it
            if (const auto ec =
                    run(c->ioc, [&](auto h) { http::async_write(c->stream, req, std::move(h)); })) {
                if (reused && !timed_out(ec)) {
                    // Closed while it waited: the request did not get there.
                    written = false;
                    c.reset();
                    continue;
                }
                return std::nullopt;
            }
            http::response_parser<http::string_body> parser;
            parser.body_limit(_config.max_body_bytes);
            if (const auto ec = run(c->ioc, [&](auto h) {
                    http::async_read(c->stream, c->buffer, parser, std::move(h));
                })) {
                if (reused && !timed_out(ec) && !parser.got_some() && c->buffer.size() == 0 &&
                    safe_to_repeat(req.method())) {
                    c.reset();
                    continue;
                }
                return std::nullopt;
            }
            auto res = parser.release();
            const auto limit =
                keep ? keep_for(res, _config.pool_idle) : std::chrono::milliseconds::zero();
            std::pair<unsigned, std::string> out{res.result_int(), std::move(res.body())};
            release(std::move(c), limit);
            return out;
        }
    }

    /// What became of a streamed request's head.
    enum class head_result : std::uint8_t {
        sent,        ///< written (and, asked for, answered)
        not_sent,    ///< the write failed: no request reached the server
        unanswered,  ///< written, with no interim answer: it may have arrived
        /// written, and the connection ended before any answer: on a kept
        /// connection, the server closed it as the head went out
        closed_unanswered,
    };

    /// A streamed request over a plain or TLS connection, which goes back
    /// to the pool when its answer was read to its end.
    template<typename Stream> class streamed final : public streamed_request {
    public:
        streamed(std::chrono::milliseconds step, std::unique_ptr<connection<Stream>> c,
                 std::shared_ptr<detail::connection_pool> pool, std::chrono::milliseconds pool_idle)
            : _step(step), _c(std::move(c)), _pool(std::move(pool)), _pool_idle(pool_idle) {
            fresh_parser();
        }

        ~streamed() override {
            if (_ok && _finished && _answered && !_early && _parser->is_done() &&
                _keep > std::chrono::milliseconds::zero() && _pool->enabled() &&
                _c->buffer.size() == 0) {
                _pool->give(std::move(_c), _keep);
                return;
            }
            boost::beast::error_code ec;
            if constexpr (std::is_same_v<Stream, tls_stream>) {
                if (_ok && _answered) {
                    lowest().expires_after(std::min(_step, std::chrono::milliseconds{1000}));
                    (void)kythira::beast_deadline::run(
                        _c->ioc, [&](auto h) { _c->stream.async_shutdown(std::move(h)); });
                }
            }
            (void)lowest().socket().shutdown(boost::asio::ip::tcp::socket::shutdown_both, ec);
        }

        streamed(const streamed&) = delete;
        auto operator=(const streamed&) -> streamed& = delete;
        streamed(streamed&&) = delete;
        auto operator=(streamed&&) -> streamed& = delete;

        auto send_head(boost::beast::http::request<boost::beast::http::empty_body>& req,
                       bool expect_continue) -> head_result {
            namespace http = boost::beast::http;
            _keep_request = req.keep_alive();
            http::request_serializer<http::empty_body> sr{req};
            if (!step([&](auto h) { http::async_write_header(_c->stream, sr, std::move(h)); })) {
                return head_result::not_sent;
            }
            if (!expect_continue) {
                return head_result::sent;
            }
            // The interim 100, or the final answer the server gave instead.
            lowest().expires_after(_step);
            const auto ec = kythira::beast_deadline::run(_c->ioc, [&](auto h) {
                http::async_read_header(_c->stream, _c->buffer, *_parser, std::move(h));
            });
            if (ec) {
                _ok = false;
                // Head written, no answer: the request may have reached it,
                // so the caller learns of it as a failed exchange.
                return !timed_out(ec) && !_parser->got_some() && _c->buffer.size() == 0
                           ? head_result::closed_unanswered
                           : head_result::unanswered;
            }
            if (_parser->get().result() == http::status::continue_) {
                fresh_parser();
                return head_result::sent;
            }
            _early = _parser->get().result_int();
            take_answer_head();
            return head_result::sent;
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
                boost::asio::async_write(_c->stream, http::make_chunk(boost::asio::buffer(bytes)),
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
                    boost::asio::async_write(_c->stream, http::make_chunk_last(), std::move(h));
                })) {
                return std::nullopt;
            }
            if (!step([&](auto h) {
                    http::async_read_header(_c->stream, _c->buffer, *_parser, std::move(h));
                })) {
                return std::nullopt;
            }
            take_answer_head();
            _keep = _keep_request ? keep_for(_parser->get(), _pool_idle)
                                  : std::chrono::milliseconds::zero();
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
            auto ec = kythira::beast_deadline::run(_c->ioc, [&](auto h) {
                http::async_read(_c->stream, _c->buffer, *_parser, std::move(h));
            });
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

        auto lowest() -> boost::beast::tcp_stream& { return _c->lowest(); }
        template<typename Start> auto step(Start&& start) -> bool {
            lowest().expires_after(_step);
            _ok = _ok && !kythira::beast_deadline::run(_c->ioc, std::forward<Start>(start));
            return _ok;
        }

        std::chrono::milliseconds _step;
        std::unique_ptr<connection<Stream>> _c;
        /// Shared with the client, which the request may outlive.
        std::shared_ptr<detail::connection_pool> _pool;
        std::chrono::milliseconds _pool_idle;
        /// Reset after an interim 100. No body limit: the caller reads in
        /// bounded pieces.
        std::optional<boost::beast::http::response_parser<boost::beast::http::buffer_body>> _parser;
        std::optional<unsigned> _early;
        std::vector<std::pair<std::string, std::string>> _headers;
        /// How long the connection may be kept once the answer is read.
        std::chrono::milliseconds _keep{0};
        bool _keep_request = false;
        bool _ok = true;
        bool _finished = false;
        bool _answered = false;
    };

    /// `open` on a kept connection or a new one. A kept connection whose
    /// head could not be sent, or (100-continue) ended before any interim
    /// answer, is replaced by a new one: no body went out, so the server
    /// cannot have acted on the request.
    template<typename Stream>
    [[nodiscard]] auto open_on(const endpoint& e,
                               boost::beast::http::request<boost::beast::http::empty_body>& req,
                               bool expect_continue) const -> std::unique_ptr<streamed_request> {
        const auto start = std::chrono::steady_clock::now();
        auto c = req.keep_alive() ? take<Stream>(e) : nullptr;
        for (;;) {
            const bool reused = c != nullptr;
            if (!reused) {
                c = dial<Stream>(e, start);
                if (!c) {
                    return nullptr;
                }
            }
            auto s = std::make_unique<streamed<Stream>>(_config.timeout, std::move(c), _pool,
                                                        _config.pool_idle);
            switch (s->send_head(req, expect_continue)) {
                case head_result::sent:
                case head_result::unanswered:
                    return s;
                case head_result::not_sent:
                    if (reused) {
                        continue;
                    }
                    return nullptr;
                case head_result::closed_unanswered:
                    if (reused) {
                        continue;
                    }
                    return s;
            }
            return s;
        }
    }

    [[nodiscard]] static auto parse(std::string_view url) -> std::optional<endpoint> {
        return parse_base_url(url);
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
    std::shared_ptr<detail::connection_pool> _pool;
};

}  // namespace kythira::mtls
