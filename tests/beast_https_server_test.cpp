// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// The core HTTPS server the AWS-compatible front ends share
// (include/raft/beast_https_server.hpp, .kiro/specs/iam-compatible-auth/
// task 9): request handling and keep-alive, optional client certificates,
// the size and connection limits, shutdown with connections open, and
// bodies that stream both ways through a body handler
// (.kiro/specs/s3-compatible-storage/ task 17b).

#define BOOST_TEST_MODULE beast_https_server_test
#include <boost/test/unit_test.hpp>

#include <raft/beast_https_server.hpp>
#include <raft/certificate_authority.hpp>
#include <raft/mtls_https_client.hpp>
#include <raft/private_file.hpp>

#include <boost/asio.hpp>
#include <boost/asio/ssl.hpp>
#include <boost/beast/core.hpp>
#include <boost/beast/http.hpp>
#include <boost/beast/ssl.hpp>

#include <array>
#include <atomic>
#include <chrono>
#include <filesystem>
#include <cstdint>
#include <optional>
#include <string>
#include <thread>

namespace {

namespace asio = boost::asio;
namespace beast = boost::beast;
namespace http = boost::beast::http;
namespace ssl = boost::asio::ssl;
using namespace std::chrono_literals;
using kythira::https::request;
using kythira::https::request_context;
using kythira::https::response;

struct pki {
    std::filesystem::path dir;
    std::string ca_path;
    std::string server_cert;
    std::string server_key;
    std::string client_cert;
    std::string client_key;
    std::string stranger_cert;  // valid, but from a CA the server does not trust
    std::string stranger_key;

    pki() {
        dir = raft::make_private_temp_directory(std::filesystem::temp_directory_path(),
                                                "https-server-test-");
        raft::testing::certificate_authority ca;
        raft::testing::certificate_authority other;
        auto write = [&](const std::string& name, const std::string& pem) {
            const auto p = (dir / name).string();
            raft::write_private_file(p, pem);
            return p;
        };
        ca_path = write("ca.pem", ca.root_certificate_pem());
        raft::testing::leaf_certificate_options server;
        server.subject.common_name = "localhost";
        server.dns_names = {"localhost"};
        server.ip_addresses = {"127.0.0.1"};
        auto s = ca.issue(server);
        server_cert = write("server.pem", s.chain_pem);
        server_key = write("server.key", s.private_key_pem);

        raft::testing::leaf_certificate_options client;
        client.subject.common_name = "admin";
        client.uri_names = {"spiffe://kythira/admin/alice"};
        client.server_auth = false;
        client.client_auth = true;
        auto c = ca.issue(client);
        client_cert = write("client.pem", c.chain_pem);
        client_key = write("client.key", c.private_key_pem);

        auto x = other.issue(client);
        stranger_cert = write("stranger.pem", x.chain_pem);
        stranger_key = write("stranger.key", x.private_key_pem);
    }
    ~pki() {
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
    }
    pki(const pki&) = delete;
    auto operator=(const pki&) -> pki& = delete;
};

auto config_for(const pki& p) -> kythira::https::server_config {
    kythira::https::server_config cfg;
    cfg.bind_address = "127.0.0.1";
    cfg.tls_cert_path = p.server_cert;
    cfg.tls_key_path = p.server_key;
    cfg.client_ca_path = p.ca_path;
    return cfg;
}

// Answers with what the server saw.
auto echo(const request& req, const request_context& ctx) -> response {
    response res{http::status::ok, req.version()};
    std::string body = std::string(req.method_string()) + " " + std::string(req.target()) +
                       " tls=" + (ctx.tls ? "1" : "0") +
                       " verified=" + (ctx.client_verified ? "1" : "0") +
                       " peer=" + ctx.peer_address;
    for (const auto& u : ctx.client_uri_sans) {
        body += " uri=" + u;
    }
    body += " body=" + req.body();
    res.body() = body;
    res.keep_alive(req.keep_alive());
    return res;
}

struct client_options {
    bool tls = true;
    std::string cert{};
    std::string key{};
    std::string ca{};
};

// One TLS (or plaintext) connection that can send several requests.
class client {
public:
    client(std::uint16_t port, const client_options& o) : _ctx(ssl::context::tls_client) {
        if (!o.ca.empty()) {
            _ctx.load_verify_file(o.ca);
            _ctx.set_verify_mode(ssl::verify_peer);
        }
        if (!o.cert.empty()) {
            _ctx.use_certificate_chain_file(o.cert);
            _ctx.use_private_key_file(o.key, ssl::context::pem);
        }
        asio::ip::tcp::endpoint ep(asio::ip::make_address("127.0.0.1"), port);
        if (o.tls) {
            _tls.emplace(_ioc, _ctx);
            beast::get_lowest_layer(*_tls).expires_after(5s);
            beast::get_lowest_layer(*_tls).connect(ep);
            SSL_set_tlsext_host_name(_tls->native_handle(), "localhost");
            _tls->handshake(ssl::stream_base::client);
        } else {
            _plain.emplace(_ioc);
            _plain->expires_after(5s);
            _plain->connect(ep);
        }
    }

    auto send(http::request<http::string_body> req) -> response {
        req.prepare_payload();
        response res;
        if (_tls) {
            beast::get_lowest_layer(*_tls).expires_after(5s);
            http::write(*_tls, req);
            http::read(*_tls, _buf, res);
        } else {
            _plain->expires_after(5s);
            http::write(*_plain, req);
            http::read(*_plain, _buf, res);
        }
        return res;
    }

    auto get(const std::string& target) -> response {
        http::request<http::string_body> req{http::verb::get, target, 11};
        req.set(http::field::host, "localhost");
        return send(std::move(req));
    }

private:
    asio::io_context _ioc;
    ssl::context _ctx;
    std::optional<beast::ssl_stream<beast::tcp_stream>> _tls;
    std::optional<beast::tcp_stream> _plain;
    beast::flat_buffer _buf;
};

}  // namespace

BOOST_AUTO_TEST_CASE(tls_request_without_client_certificate) {
    pki p;
    kythira::https::server srv(config_for(p), echo);
    srv.start();
    client c(srv.port(), {.ca = p.ca_path});
    auto res = c.get("/a?b=c");
    BOOST_TEST(res.result_int() == 200U);
    BOOST_TEST(res.body().find("GET /a?b=c tls=1 verified=0 peer=127.0.0.1") == 0U);
    // Keep-alive: a second request on the same connection.
    auto again = c.get("/second");
    BOOST_TEST(again.body().find("GET /second") == 0U);
    BOOST_TEST(srv.stats().connections_accepted.load() == 1U);
}

BOOST_AUTO_TEST_CASE(verified_client_certificate_reports_uri_sans) {
    pki p;
    kythira::https::server srv(config_for(p), echo);
    srv.start();
    client c(srv.port(), {.cert = p.client_cert, .key = p.client_key, .ca = p.ca_path});
    auto res = c.get("/admin");
    BOOST_TEST(res.body().find("verified=1") != std::string::npos);
    BOOST_TEST(res.body().find("uri=spiffe://kythira/admin/alice") != std::string::npos);
}

BOOST_AUTO_TEST_CASE(untrusted_client_certificate_fails_the_handshake) {
    pki p;
    kythira::https::server srv(config_for(p), echo);
    srv.start();
    bool failed = false;
    try {
        client c(srv.port(), {.cert = p.stranger_cert, .key = p.stranger_key, .ca = p.ca_path});
        // TLS 1.3 reports the client-certificate rejection on the first read.
        (void)c.get("/admin");
    } catch (const std::exception&) {
        failed = true;
    }
    BOOST_TEST(failed);
    BOOST_TEST(srv.stats().requests.load() == 0U);
}

BOOST_AUTO_TEST_CASE(without_client_ca_a_presented_certificate_is_not_verified) {
    pki p;
    auto cfg = config_for(p);
    cfg.client_ca_path.clear();
    kythira::https::server srv(cfg, echo);
    srv.start();
    client c(srv.port(), {.cert = p.client_cert, .key = p.client_key, .ca = p.ca_path});
    auto res = c.get("/x");
    BOOST_TEST(res.body().find("verified=0") != std::string::npos);
    BOOST_TEST(res.body().find("uri=") == std::string::npos);
}

BOOST_AUTO_TEST_CASE(plaintext_only_when_asked) {
    pki p;
    auto cfg = config_for(p);
    cfg.tls_cert_path.clear();
    cfg.tls_key_path.clear();
    {
        kythira::https::server srv(cfg, echo);
        BOOST_CHECK_THROW(srv.start(), std::invalid_argument);
    }
    cfg.insecure_plaintext = true;
    std::string warned;
    kythira::https::server srv(cfg, echo, [&](bool warning, std::string_view m) {
        if (warning) {
            warned += std::string(m);
        }
    });
    srv.start();
    BOOST_TEST(warned.find("PLAINTEXT") != std::string::npos);
    client c(srv.port(), {.tls = false});
    auto res = c.get("/p");
    BOOST_TEST(res.body().find("tls=0") != std::string::npos);
}

BOOST_AUTO_TEST_CASE(expect_100_continue_is_answered_before_the_body) {
    // KPL sends Expect: 100-continue on every batch and waits for the
    // interim response before its body.
    namespace beast = boost::beast;
    namespace http = beast::http;
    pki p;
    auto cfg = config_for(p);
    cfg.insecure_plaintext = true;
    kythira::https::server srv(cfg, echo);
    srv.start();

    boost::asio::io_context ioc;
    beast::tcp_stream s(ioc);
    s.connect(
        boost::asio::ip::tcp::endpoint(boost::asio::ip::make_address("127.0.0.1"), srv.port()));
    const std::string head =
        "POST /c HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\nExpect: 100-continue\r\n\r\n";
    boost::asio::write(s, boost::asio::buffer(head));

    beast::flat_buffer buf;
    http::response_parser<http::empty_body> interim;
    interim.skip(false);
    s.expires_after(std::chrono::seconds{5});
    beast::error_code ec;
    http::async_read_header(s, buf, interim, [&](beast::error_code e, std::size_t) { ec = e; });
    ioc.run();
    ioc.restart();
    BOOST_REQUIRE_MESSAGE(!ec, ec.message());
    BOOST_TEST(interim.get().result_int() == 100U);

    boost::asio::write(s, boost::asio::buffer(std::string("hello")));
    // Through a parser: reading into a message moves it into a parser and
    // back, which clang-analyzer reads as a use after move.
    http::response_parser<http::string_body> parser;
    http::read(s, buf, parser, ec);
    BOOST_REQUIRE_MESSAGE(!ec, ec.message());
    const auto& res = parser.get();
    BOOST_TEST(res.result_int() == 200U);
    BOOST_TEST(res.body().find("body=hello") != std::string::npos);
}

BOOST_AUTO_TEST_CASE(body_and_header_limits) {
    pki p;
    auto cfg = config_for(p);
    cfg.max_body_bytes = 100;
    cfg.max_header_bytes = 1024;
    kythira::https::server srv(cfg, echo);
    srv.start();
    {
        client c(srv.port(), {.ca = p.ca_path});
        http::request<http::string_body> req{http::verb::post, "/", 11};
        req.set(http::field::host, "localhost");
        req.body() = std::string(100, 'a');
        auto ok = c.send(req);
        BOOST_TEST(ok.result_int() == 200U);
        req.body() = std::string(101, 'a');
        auto res = c.send(req);
        BOOST_TEST(res.result_int() == 413U);
    }
    {
        client c(srv.port(), {.ca = p.ca_path});
        http::request<http::string_body> req{http::verb::get, "/", 11};
        req.set(http::field::host, "localhost");
        req.set("X-Big", std::string(2000, 'b'));
        auto res = c.send(req);
        BOOST_TEST(res.result_int() == 431U);
    }
}

BOOST_AUTO_TEST_CASE(handler_exception_answers_500_and_closes) {
    pki p;
    kythira::https::server srv(config_for(p),
                               [](const request&, const request_context&) -> response {
                                   throw std::runtime_error("boom");
                               });
    srv.start();
    client c(srv.port(), {.ca = p.ca_path});
    auto res = c.get("/");
    BOOST_TEST(res.result_int() == 500U);
    BOOST_TEST(!res.keep_alive());
}

BOOST_AUTO_TEST_CASE(connection_cap_closes_extra_connections) {
    pki p;
    auto cfg = config_for(p);
    cfg.max_connections = 1;
    kythira::https::server srv(cfg, echo);
    srv.start();
    client first(srv.port(), {.ca = p.ca_path});
    BOOST_TEST(first.get("/1").result_int() == 200U);
    bool refused = false;
    try {
        client second(srv.port(), {.ca = p.ca_path});
        (void)second.get("/2");
    } catch (const std::exception&) {
        refused = true;
    }
    BOOST_TEST(refused);
    BOOST_TEST(srv.stats().connections_rejected.load() >= 1U);
    // The first connection is unaffected.
    BOOST_TEST(first.get("/3").result_int() == 200U);
}

BOOST_AUTO_TEST_CASE(stop_ends_open_connections_promptly) {
    pki p;
    auto cfg = config_for(p);
    cfg.idle_timeout = std::chrono::seconds{60};
    auto srv = std::make_unique<kythira::https::server>(cfg, echo);
    srv->start();
    client c(srv->port(), {.ca = p.ca_path});
    BOOST_TEST(c.get("/").result_int() == 200U);
    const auto t0 = std::chrono::steady_clock::now();
    srv->stop();
    const bool prompt = std::chrono::steady_clock::now() - t0 < 5s;
    BOOST_TEST(prompt);
}

BOOST_AUTO_TEST_CASE(drain_answers_requests_in_flight_and_refuses_new_ones) {
    pki p;
    auto cfg = config_for(p);
    cfg.idle_timeout = std::chrono::seconds{60};
    std::atomic<bool> started{false};
    auto srv = std::make_unique<kythira::https::server>(
        cfg, [&started](const request& req, const request_context& ctx) {
            if (req.target() == "/slow") {
                started = true;
                std::this_thread::sleep_for(500ms);
            }
            return echo(req, ctx);
        });
    srv->start();
    client idle(srv->port(), {.ca = p.ca_path});
    BOOST_TEST(idle.get("/").result_int() == 200U);

    std::optional<unsigned> slow_status;
    std::thread slow([&] {
        client c(srv->port(), {.ca = p.ca_path});
        slow_status = c.get("/slow").result_int();
    });
    while (!started) {
        std::this_thread::sleep_for(5ms);
    }
    BOOST_TEST(srv->in_flight() == 1U);
    const bool drained = srv->drain(5s);
    slow.join();
    BOOST_TEST(drained);
    // The request in flight was answered, not cut.
    BOOST_TEST(slow_status.value_or(0) == 200U);
    BOOST_TEST(srv->in_flight() == 0U);
    // A request on a connection already open is refused, and nothing new
    // is accepted.
    BOOST_TEST(idle.get("/").result_int() == 503U);
    srv->stop();
}

BOOST_AUTO_TEST_CASE(drain_gives_up_after_its_budget) {
    pki p;
    std::atomic<bool> started{false};
    std::atomic<bool> release{false};
    auto srv = std::make_unique<kythira::https::server>(
        config_for(p), [&](const request& req, const request_context& ctx) {
            started = true;
            while (!release) {
                std::this_thread::sleep_for(5ms);
            }
            return echo(req, ctx);
        });
    srv->start();
    std::thread stuck([&] {
        try {
            client c(srv->port(), {.ca = p.ca_path});
            (void)c.get("/");
        } catch (const std::exception&) {
            // Cut by stop: expected.
        }
    });
    while (!started) {
        std::this_thread::sleep_for(5ms);
    }
    BOOST_TEST(!srv->drain(100ms));
    BOOST_TEST(srv->in_flight() == 1U);
    release = true;
    srv->stop();
    stuck.join();
}

namespace {

// A body handler for "/stream/...": reads the body in pieces of at most
// 16 bytes and answers with its length and byte sum, `/stream/len` with a
// Content-Length, `/stream/chunked` chunked. `/stream/refuse` answers 403
// before reading any of the body; `/stream/short` promises 10 bytes and
// sends 3. Anything else is declined.
struct stream_seen {
    std::size_t largest_piece = 0;
    int taken = 0;
};

auto streaming(stream_seen& seen) -> kythira::https::body_handler {
    return [&seen](kythira::https::body_exchange& x, const request_context&) -> bool {
        const std::string target(x.head().target());
        if (!target.starts_with("/stream/")) {
            return false;
        }
        ++seen.taken;
        response head{http::status::ok, 11};
        if (target == "/stream/refuse") {
            head.result(http::status::forbidden);
            const std::string body = "refused";
            BOOST_TEST(x.start(head, body.size()));
            BOOST_TEST(x.write(body));
            BOOST_TEST(x.finish());
            return true;
        }
        if (target == "/stream/short") {
            BOOST_TEST(x.start(head, std::uint64_t{10}));
            BOOST_TEST(x.write("abc"));
            BOOST_TEST(!x.finish());
            return true;
        }
        std::uint64_t n = 0;
        std::uint64_t sum = 0;
        for (;;) {
            std::string piece;
            const bool more = x.read(piece, 16);
            seen.largest_piece = std::max(seen.largest_piece, piece.size());
            n += piece.size();
            for (const char c : piece) {
                sum += static_cast<unsigned char>(c);
            }
            if (!more) {
                break;
            }
        }
        BOOST_TEST(x.body_done());
        const std::string body = std::to_string(n) + " " + std::to_string(sum);
        if (target == "/stream/len") {
            BOOST_TEST(x.start(head, body.size()));
        } else {
            BOOST_TEST(x.start(head, std::nullopt));
        }
        // Two writes, so a chunked answer is several chunks.
        BOOST_TEST(x.write(std::string_view(body).substr(0, 2)));
        BOOST_TEST(x.write(std::string_view(body).substr(2)));
        BOOST_TEST(x.finish());
        return true;
    };
}

auto pattern(std::size_t n) -> std::string {
    std::string out(n, '\0');
    for (std::size_t i = 0; i < n; ++i) {
        out[i] = static_cast<char>('a' + (i % 26));
    }
    return out;
}

auto byte_sum(const std::string& s) -> std::uint64_t {
    std::uint64_t sum = 0;
    for (const char c : s) {
        sum += static_cast<unsigned char>(c);
    }
    return sum;
}

auto post(const std::string& target, std::string body) -> http::request<http::string_body> {
    http::request<http::string_body> req{http::verb::post, target, 11};
    req.set(http::field::host, "localhost");
    req.body() = std::move(body);
    return req;
}

}  // namespace

BOOST_AUTO_TEST_CASE(a_streamed_body_is_read_in_pieces_past_the_whole_body_limit) {
    pki p;
    auto cfg = config_for(p);
    cfg.max_body_bytes = 100;  // whole bodies; streamed ones are not held
    kythira::https::server srv(cfg, echo);
    stream_seen seen;
    srv.set_body_handler(streaming(seen));
    srv.start();
    client c(srv.port(), {.ca = p.ca_path});
    const auto body = pattern(std::size_t{1} << 20U);
    const auto expect = std::to_string(body.size()) + " " + std::to_string(byte_sum(body));

    auto res = c.send(post("/stream/len", body));
    BOOST_TEST(res.result_int() == 200U);
    BOOST_TEST(res.body() == expect);
    BOOST_TEST(seen.largest_piece <= 16U);
    // The same connection: chunked this time, then a declined request
    // whose whole body goes to the plain handler, still under its limit.
    auto chunked = c.send(post("/stream/chunked", body));
    BOOST_TEST(chunked.body() == expect);
    BOOST_TEST(chunked.chunked());
    auto whole = c.send(post("/whole", "small"));
    BOOST_TEST(whole.body().find("POST /whole") == 0U);
    BOOST_TEST(whole.body().find("body=small") != std::string::npos);
    auto big = c.send(post("/whole", std::string(101, 'x')));
    BOOST_TEST(big.result_int() == 413U);
    BOOST_TEST(seen.taken == 2);
    BOOST_TEST(srv.stats().connections_accepted.load() == 1U);
}

BOOST_AUTO_TEST_CASE(a_chunked_request_body_streams_too) {
    pki p;
    auto cfg = config_for(p);
    cfg.insecure_plaintext = true;
    kythira::https::server srv(cfg, echo);
    stream_seen seen;
    srv.set_body_handler(streaming(seen));
    srv.start();
    boost::asio::io_context ioc;
    beast::tcp_stream s(ioc);
    s.expires_after(5s);
    s.connect(asio::ip::tcp::endpoint(asio::ip::make_address("127.0.0.1"), srv.port()));
    const std::string req =
        "POST /stream/len HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n"
        "5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
    asio::write(s, asio::buffer(req));
    beast::flat_buffer buf;
    http::response_parser<http::string_body> parser;
    http::read(s, buf, parser);
    BOOST_TEST(parser.get().body() == "11 " + std::to_string(byte_sum("hello world")));
}

BOOST_AUTO_TEST_CASE(a_request_refused_before_its_body_is_never_asked_for_it) {
    pki p;
    auto cfg = config_for(p);
    cfg.insecure_plaintext = true;
    kythira::https::server srv(cfg, echo);
    stream_seen seen;
    srv.set_body_handler(streaming(seen));
    srv.start();
    boost::asio::io_context ioc;
    beast::tcp_stream s(ioc);
    s.expires_after(5s);
    s.connect(asio::ip::tcp::endpoint(asio::ip::make_address("127.0.0.1"), srv.port()));
    const std::string head =
        "PUT /stream/refuse HTTP/1.1\r\nHost: x\r\nContent-Length: 1000000\r\n"
        "Expect: 100-continue\r\n\r\n";
    asio::write(s, asio::buffer(head));
    // The final answer, with no interim 100 before it; the body was never
    // sent, so the connection closes rather than wait for it.
    beast::flat_buffer buf;
    http::response_parser<http::string_body> parser;
    http::read(s, buf, parser);
    BOOST_TEST(parser.get().result_int() == 403U);
    BOOST_TEST(parser.get().body() == "refused");
}

BOOST_AUTO_TEST_CASE(a_short_unread_body_is_drained_and_a_long_one_closes) {
    pki p;
    kythira::https::server srv(config_for(p), echo);
    stream_seen seen;
    srv.set_body_handler(streaming(seen));
    srv.start();
    {
        client c(srv.port(), {.ca = p.ca_path});
        auto res = c.send(post("/stream/refuse", std::string(1000, 'z')));
        BOOST_TEST(res.result_int() == 403U);
        BOOST_TEST(res.keep_alive());
        BOOST_TEST(c.get("/after").body().find("GET /after") == 0U);
    }
    {
        // Most of a gigabyte left unsent: answered, then closed.
        auto cfg = config_for(p);
        cfg.insecure_plaintext = true;
        kythira::https::server plain(cfg, echo);
        plain.set_body_handler(streaming(seen));
        plain.start();
        asio::io_context ioc;
        beast::tcp_stream s(ioc);
        s.expires_after(5s);
        s.connect(asio::ip::tcp::endpoint(asio::ip::make_address("127.0.0.1"), plain.port()));
        const std::string head =
            "PUT /stream/refuse HTTP/1.1\r\nHost: x\r\nContent-Length: 1073741824\r\n\r\n";
        asio::write(s, asio::buffer(head + std::string(1000, 'z')));
        beast::flat_buffer buf;
        http::response_parser<http::string_body> parser;
        http::read(s, buf, parser);
        BOOST_TEST(parser.get().result_int() == 403U);
        BOOST_TEST(!parser.get().keep_alive());
        beast::error_code ec;
        std::array<char, 16> more{};
        (void)s.read_some(asio::buffer(more), ec);
        BOOST_TEST(ec == asio::error::eof);
    }
}

BOOST_AUTO_TEST_CASE(an_answer_cut_short_of_its_length_closes_the_connection) {
    pki p;
    kythira::https::server srv(config_for(p), echo);
    stream_seen seen;
    srv.set_body_handler(streaming(seen));
    srv.start();
    client c(srv.port(), {.ca = p.ca_path});
    bool failed = false;
    try {
        (void)c.get("/stream/short");
    } catch (const std::exception&) {
        failed = true;  // three bytes of ten, then the end of the stream
    }
    BOOST_TEST(failed);
}

BOOST_AUTO_TEST_CASE(a_streamed_body_over_its_limit_fails_the_request) {
    pki p;
    auto cfg = config_for(p);
    cfg.max_streamed_body_bytes = 1000;
    kythira::https::server srv(cfg, echo);
    stream_seen seen;
    srv.set_body_handler(streaming(seen));
    srv.start();
    {
        client c(srv.port(), {.ca = p.ca_path});
        BOOST_TEST(c.send(post("/stream/len", pattern(1000))).result_int() == 200U);
    }
    client c(srv.port(), {.ca = p.ca_path});
    // A declared length over the limit is refused with the headers.
    auto res = c.send(post("/stream/len", pattern(1001)));
    BOOST_TEST(res.result_int() == 413U);
}

BOOST_AUTO_TEST_CASE(a_head_answer_reports_its_length_and_sends_no_body) {
    pki p;
    auto cfg = config_for(p);
    cfg.insecure_plaintext = true;
    kythira::https::server srv(cfg, echo);
    kythira::https::body_handler h = [](kythira::https::body_exchange& x,
                                        const request_context&) -> bool {
        response head{http::status::ok, 11};
        BOOST_TEST(x.start(head, std::uint64_t{12345}));
        BOOST_TEST(x.write("ignored on a HEAD"));
        BOOST_TEST(x.finish());
        return true;
    };
    srv.set_body_handler(h);
    srv.start();
    asio::io_context ioc;
    beast::tcp_stream s(ioc);
    s.expires_after(5s);
    s.connect(asio::ip::tcp::endpoint(asio::ip::make_address("127.0.0.1"), srv.port()));
    const std::string two = "HEAD /obj HTTP/1.1\r\nHost: x\r\n\r\n";
    asio::write(s, asio::buffer(two + two));
    beast::flat_buffer buf;
    for (int i = 0; i < 2; ++i) {
        // Both answers arrive back to back: the first sent no body.
        http::response_parser<http::empty_body> parser;
        parser.skip(true);
        http::read(s, buf, parser);
        BOOST_TEST(parser.get().result_int() == 200U);
        BOOST_TEST(parser.get()[http::field::content_length] == "12345");
    }
}

BOOST_AUTO_TEST_CASE(a_streamed_client_request_meets_a_body_handler) {
    // The mutual-TLS client's streamed request (mtls_https_client.hpp)
    // against the body handler: a chunked body written in pieces, an answer
    // read in pieces, and with Expect: 100-continue a request refused
    // before its body never sends any of it.
    pki p;
    auto cfg = config_for(p);
    kythira::https::server srv(cfg, echo);
    stream_seen seen;
    srv.set_body_handler(streaming(seen));
    srv.start();
    kythira::mtls::client_config cc;
    cc.cert_path = p.client_cert;
    cc.key_path = p.client_key;
    cc.ca_path = p.ca_path;
    cc.timeout = 5000ms;
    const kythira::mtls::client client(cc);
    const auto url = "https://localhost:" + std::to_string(srv.port());

    for (const bool expect : {false, true}) {
        auto r = client.open("POST", url, "/stream/chunked", "application/octet-stream", "test", {},
                             expect);
        BOOST_TEST_REQUIRE(r != nullptr);
        BOOST_TEST(!r->early_status().has_value());
        const auto body = pattern(300000);
        for (std::size_t at = 0; at < body.size(); at += 70000) {
            BOOST_TEST(r->write(std::string_view(body).substr(at, 70000)));
        }
        const auto status = r->finish();
        BOOST_TEST_REQUIRE(status.has_value());
        BOOST_TEST(*status == 200U);
        std::string answer;
        for (;;) {
            const auto more = r->read(answer, 3);
            BOOST_TEST_REQUIRE(more.has_value());
            if (!*more) {
                break;
            }
        }
        BOOST_TEST(answer == std::to_string(body.size()) + " " + std::to_string(byte_sum(body)));
    }

    auto refused =
        client.open("PUT", url, "/stream/refuse", "application/octet-stream", "test", {}, true);
    BOOST_TEST_REQUIRE(refused != nullptr);
    BOOST_TEST_REQUIRE(refused->early_status().has_value());
    BOOST_TEST(*refused->early_status() == 403U);
    BOOST_TEST(!refused->write("never sent"));
    std::string why;
    while (true) {
        const auto more = refused->read(why, 1024);
        BOOST_TEST_REQUIRE(more.has_value());
        if (!*more) {
            break;
        }
    }
    BOOST_TEST(why == "refused");

    // Nothing listening: null, so nothing can have reached a server.
    const auto port = srv.port();
    srv.stop();
    BOOST_TEST(client.open("POST", "https://localhost:" + std::to_string(port), "/stream/len",
                           "application/octet-stream", "test") == nullptr);
}

BOOST_AUTO_TEST_CASE(base_urls_without_a_port_use_the_schemes) {
    // AWS's endpoints name no port: the client dials the scheme's and
    // sends Host as the URL named it, which is what a SigV4 signer signed.
    using kythira::mtls::parse_base_url;
    const auto aws = parse_base_url("https://kms.us-east-1.amazonaws.com/");
    BOOST_TEST_REQUIRE(aws.has_value());
    BOOST_TEST(aws->tls);
    BOOST_TEST(aws->host == "kms.us-east-1.amazonaws.com");
    BOOST_TEST(aws->port == "443");
    BOOST_TEST(aws->host_header() == "kms.us-east-1.amazonaws.com");
    const auto plain = parse_base_url("http://sqs.local");
    BOOST_TEST_REQUIRE(plain.has_value());
    BOOST_TEST(plain->port == "80");
    const auto named = parse_base_url("https://localhost:8443");
    BOOST_TEST_REQUIRE(named.has_value());
    BOOST_TEST(named->host_header() == "localhost:8443");
    const auto v6 = parse_base_url("https://[::1]:8443");
    BOOST_TEST_REQUIRE(v6.has_value());
    BOOST_TEST(v6->host == "::1");
    BOOST_TEST(v6->host_header() == "[::1]:8443");
    const auto v6_bare = parse_base_url("https://[::1]");
    BOOST_TEST_REQUIRE(v6_bare.has_value());
    BOOST_TEST(v6_bare->port == "443");
    BOOST_TEST(v6_bare->host_header() == "[::1]");
    for (const auto* bad : {"ftp://x:1", "https://", "https://:443", "https://h:", "https://h:x",
                            "https://[::1", "https://[::1]x", "https://h/path"}) {
        BOOST_TEST(!parse_base_url(bad).has_value(), bad);
    }
}
