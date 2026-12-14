// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// The mutual-TLS client's kept connections (include/raft/mtls_https_client.hpp):
// requests to one endpoint share a connection, the pool is bounded per
// endpoint and in time, a connection the server closed or is closing is
// never handed a request it could lose, and certificate files that change
// retire every kept connection. The TLS cases run against the core HTTPS
// server; the cases that need a server to misbehave on cue run against a
// scripted plaintext one.

#define BOOST_TEST_MODULE mtls_https_client_test
#include <boost/test/unit_test.hpp>

#include <raft/beast_https_server.hpp>
#include <raft/certificate_authority.hpp>
#include <raft/mtls_https_client.hpp>
#include <raft/private_file.hpp>

#include <boost/asio.hpp>
#include <boost/beast/core.hpp>
#include <boost/beast/http.hpp>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace {

namespace asio = boost::asio;
namespace http = boost::beast::http;
using namespace std::chrono_literals;
using kythira::https::request;
using kythira::https::request_context;
using kythira::https::response;

struct pki {
    std::filesystem::path dir;
    raft::testing::certificate_authority ca;
    std::string ca_path;
    std::string server_cert;
    std::string server_key;
    std::string client_cert;
    std::string client_key;

    pki() {
        dir = raft::make_private_temp_directory(std::filesystem::temp_directory_path(),
                                                "mtls-client-test-");
        ca_path = write("ca.pem", ca.root_certificate_pem());
        raft::testing::leaf_certificate_options server;
        server.subject.common_name = "localhost";
        server.dns_names = {"localhost"};
        auto s = ca.issue(server);
        server_cert = write("server.pem", s.chain_pem);
        server_key = write("server.key", s.private_key_pem);
        client_cert = (dir / "client.pem").string();
        client_key = (dir / "client.key").string();
        issue_client("spiffe://kythira/test/first");
    }
    ~pki() {
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
    }
    pki(const pki&) = delete;
    auto operator=(const pki&) -> pki& = delete;
    pki(pki&&) = delete;
    auto operator=(pki&&) -> pki& = delete;

    /// (Re)writes the client's certificate and key, naming `uri`.
    void issue_client(const std::string& uri) {
        raft::testing::leaf_certificate_options client;
        client.subject.common_name = "client";
        client.uri_names = {uri};
        client.server_auth = false;
        client.client_auth = true;
        auto c = ca.issue(client);
        raft::write_private_file(client_key, c.private_key_pem);
        raft::write_private_file(client_cert, c.chain_pem);
    }

    auto write(const std::string& name, const std::string& pem) -> std::string {
        const auto p = (dir / name).string();
        raft::write_private_file(p, pem);
        return p;
    }
};

// Answers with the client certificate's URI and the request's body.
auto echo(const request& req, const request_context& ctx) -> response {
    response res{http::status::ok, req.version()};
    res.body() = (ctx.client_uri_sans.empty() ? std::string("-") : ctx.client_uri_sans.front()) +
                 " " + req.body();
    res.keep_alive(req.keep_alive());
    return res;
}

auto server_for(const pki& p) -> kythira::https::server_config {
    kythira::https::server_config cfg;
    cfg.bind_address = "127.0.0.1";
    cfg.tls_cert_path = p.server_cert;
    cfg.tls_key_path = p.server_key;
    cfg.client_ca_path = p.ca_path;
    return cfg;
}

auto client_for(const pki& p) -> kythira::mtls::client_config {
    kythira::mtls::client_config cc;
    cc.cert_path = p.client_cert;
    cc.key_path = p.client_key;
    cc.ca_path = p.ca_path;
    cc.timeout = 5000ms;
    return cc;
}

auto url_of(const kythira::https::server& s) -> std::string {
    return "https://localhost:" + std::to_string(s.port());
}

auto post(const kythira::mtls::client& c, const std::string& url, const std::string& body)
    -> std::optional<std::pair<unsigned, std::string>> {
    return c.request("POST", url, "/echo", body, "text/plain", "test");
}

// Reads a streamed answer to its end.
auto read_all(kythira::mtls::streamed_request& r) -> std::string {
    std::string out;
    for (;;) {
        const auto more = r.read(out, 1024);
        BOOST_TEST_REQUIRE(more.has_value());
        if (!*more) {
            return out;
        }
    }
}

// Answers streamed requests to /stream/... with the body's length, and
// refuses /stream/refuse before its body.
auto streaming() -> kythira::https::body_handler {
    return [](kythira::https::body_exchange& x, const request_context&) -> bool {
        const std::string target(x.head().target());
        if (!target.starts_with("/stream/")) {
            return false;
        }
        response head{http::status::ok, 11};
        if (target == "/stream/refuse") {
            head.result(http::status::forbidden);
            (void)x.start(head, std::uint64_t{7});
            (void)x.write("refused");
            (void)x.finish();
            return true;
        }
        std::uint64_t n = 0;
        for (;;) {
            std::string piece;
            const bool more = x.read(piece, 4096);
            n += piece.size();
            if (!more) {
                break;
            }
        }
        const auto body = std::to_string(n);
        (void)x.start(head, body.size());
        (void)x.write(body);
        (void)x.finish();
        return true;
    };
}

/// What a scripted server does with one request on a connection.
enum class act : std::uint8_t {
    answer,             ///< answers, keeping the connection
    answer_then_close,  ///< answers, then closes the connection
    answer_with_close,  ///< answers with `Connection: close`, then closes
    close_unanswered,   ///< reads the request, closes without answering
};

/// A plaintext HTTP/1.1 server that serves connection N with script N, one
/// connection at a time, and keeps a connection open once its script ends.
class scripted_server {
public:
    explicit scripted_server(std::vector<std::vector<act>> scripts)
        : _acceptor(_ioc, asio::ip::tcp::endpoint(asio::ip::make_address("127.0.0.1"), 0)),
          _scripts(std::move(scripts)) {
        _port = _acceptor.local_endpoint().port();
        _thread = std::thread([this] { serve(); });
    }
    ~scripted_server() {
        _stopping = true;
        // Wakes the blocking accept() if it still waits for a connection.
        boost::system::error_code ec;
        asio::io_context ioc;
        asio::ip::tcp::socket s(ioc);
        (void)s.connect(asio::ip::tcp::endpoint(asio::ip::make_address("127.0.0.1"), _port), ec);
        _thread.join();
    }
    scripted_server(const scripted_server&) = delete;
    auto operator=(const scripted_server&) -> scripted_server& = delete;
    scripted_server(scripted_server&&) = delete;
    auto operator=(scripted_server&&) -> scripted_server& = delete;

    [[nodiscard]] auto url() const -> std::string {
        return "http://127.0.0.1:" + std::to_string(_port);
    }
    [[nodiscard]] auto accepted() const -> int { return _accepted.load(); }
    [[nodiscard]] auto requests() const -> int { return _requests.load(); }

    /// Waits until `n` connections were closed by the server.
    void wait_closed(int n) {
        std::unique_lock lock(_mutex);
        BOOST_TEST_REQUIRE(_cv.wait_for(lock, 5s, [&] { return _closed >= n; }));
    }

private:
    void serve() {
        std::vector<asio::ip::tcp::socket> kept;
        for (std::size_t i = 0; i < _scripts.size(); ++i) {
            asio::ip::tcp::socket s(_ioc);
            boost::system::error_code ec;
            (void)_acceptor.accept(s, ec);
            if (ec || _stopping) {
                return;
            }
            ++_accepted;
            if (run(s, _scripts[i], static_cast<int>(i))) {
                kept.push_back(std::move(s));
            } else {
                (void)s.close(ec);
                {
                    const std::scoped_lock lock(_mutex);
                    ++_closed;
                }
                _cv.notify_all();
            }
        }
        while (!_stopping) {
            std::this_thread::sleep_for(10ms);
        }
    }

    // Plays `script`; whether the connection stays open.
    auto run(asio::ip::tcp::socket& s, const std::vector<act>& script, int n) -> bool {
        boost::beast::flat_buffer buffer;
        int m = 0;
        for (const auto a : script) {
            http::request_parser<http::string_body> req;
            boost::system::error_code ec;
            http::read_header(s, buffer, req, ec);
            if (ec) {
                return false;
            }
            ++_requests;
            if (a == act::close_unanswered) {
                return false;  // the head is enough to have taken the request
            }
            if (req.get()[http::field::expect] == "100-continue") {
                asio::write(s, asio::buffer(std::string_view("HTTP/1.1 100 Continue\r\n\r\n")), ec);
            }
            http::read(s, buffer, req, ec);
            if (ec) {
                return false;
            }
            http::response<http::string_body> res{http::status::ok, 11};
            res.body() = "connection " + std::to_string(n) + " request " + std::to_string(m++);
            res.keep_alive(a != act::answer_with_close);
            res.prepare_payload();
            http::write(s, res, ec);
            if (ec || a != act::answer) {
                return false;
            }
        }
        return true;
    }

    asio::io_context _ioc;
    asio::ip::tcp::acceptor _acceptor;
    std::uint16_t _port = 0;
    std::vector<std::vector<act>> _scripts;
    std::atomic<int> _accepted{0};
    std::atomic<int> _requests{0};
    std::atomic<bool> _stopping{false};
    std::mutex _mutex;
    std::condition_variable _cv;
    int _closed = 0;
    std::thread _thread;
};

auto plain_client(std::size_t per_endpoint = 8) -> kythira::mtls::client {
    kythira::mtls::client_config cc;
    cc.plaintext = true;
    cc.timeout = 5000ms;
    cc.pooled_per_endpoint = per_endpoint;
    return kythira::mtls::client(cc);
}

}  // namespace

BOOST_AUTO_TEST_CASE(requests_to_one_endpoint_share_a_connection) {
    pki p;
    kythira::https::server srv(server_for(p), echo);
    srv.start();
    const kythira::mtls::client client(client_for(p));
    for (int i = 0; i < 5; ++i) {
        const auto r = post(client, url_of(srv), std::to_string(i));
        BOOST_TEST_REQUIRE(r.has_value());
        BOOST_TEST(r->first == 200U);
        BOOST_TEST(r->second == "spiffe://kythira/test/first " + std::to_string(i));
    }
    BOOST_TEST(srv.stats().connections_accepted.load() == 1U);
    BOOST_TEST(client.idle_connections() == 1U);

    // A copy shares the kept connection.
    const auto copy = client;  // NOLINT(performance-unnecessary-copy-initialization)
    BOOST_TEST(post(copy, url_of(srv), "copy").has_value());
    BOOST_TEST(srv.stats().connections_accepted.load() == 1U);
}

BOOST_AUTO_TEST_CASE(no_pool_dials_for_every_request) {
    pki p;
    kythira::https::server srv(server_for(p), echo);
    srv.start();
    auto cc = client_for(p);
    cc.pooled_per_endpoint = 0;
    const kythira::mtls::client client(cc);
    for (int i = 0; i < 3; ++i) {
        BOOST_TEST(post(client, url_of(srv), "x").has_value());
    }
    BOOST_TEST(srv.stats().connections_accepted.load() == 3U);
    BOOST_TEST(client.idle_connections() == 0U);
}

BOOST_AUTO_TEST_CASE(streamed_requests_read_to_the_end_share_a_connection) {
    pki p;
    kythira::https::server srv(server_for(p), echo);
    srv.set_body_handler(streaming());
    srv.start();
    const kythira::mtls::client client(client_for(p));
    for (const bool expect : {false, true, false}) {
        auto r = client.open("POST", url_of(srv), "/stream/len", "application/octet-stream", "test",
                             {}, expect);
        BOOST_TEST_REQUIRE(r != nullptr);
        BOOST_TEST(r->write(std::string(10000, 'x')));
        BOOST_TEST((r->finish() == std::optional<unsigned>(200U)));
        BOOST_TEST(read_all(*r) == "10000");
    }
    BOOST_TEST(srv.stats().connections_accepted.load() == 1U);
    BOOST_TEST(client.idle_connections() == 1U);

    // A whole request mixes with streamed ones on the same connection.
    BOOST_TEST(post(client, url_of(srv), "whole").has_value());
    BOOST_TEST(srv.stats().connections_accepted.load() == 1U);

    // Refused before its body: the body was never sent, so the connection
    // cannot carry another request and is not kept.
    auto refused = client.open("PUT", url_of(srv), "/stream/refuse", "application/octet-stream",
                               "test", {}, true);
    BOOST_TEST_REQUIRE(refused != nullptr);
    BOOST_TEST((refused->early_status() == std::optional<unsigned>(403U)));
    BOOST_TEST(read_all(*refused) == "refused");
    refused.reset();
    BOOST_TEST(client.idle_connections() == 0U);

    // An answer left unread is not kept either.
    auto unread =
        client.open("POST", url_of(srv), "/stream/len", "application/octet-stream", "test");
    BOOST_TEST_REQUIRE(unread != nullptr);
    BOOST_TEST((unread->finish() == std::optional<unsigned>(200U)));
    unread.reset();
    BOOST_TEST(client.idle_connections() == 0U);
    BOOST_TEST(srv.stats().connections_accepted.load() == 2U);
}

BOOST_AUTO_TEST_CASE(the_pool_keeps_at_most_its_bound_per_endpoint) {
    pki p;
    kythira::https::server srv(server_for(p), echo);
    srv.set_body_handler(streaming());
    srv.start();
    auto cc = client_for(p);
    cc.pooled_per_endpoint = 2;
    const kythira::mtls::client client(cc);
    std::vector<std::unique_ptr<kythira::mtls::streamed_request>> open;
    for (int i = 0; i < 4; ++i) {  // all at once: four connections
        open.push_back(
            client.open("POST", url_of(srv), "/stream/len", "application/octet-stream", "test"));
        BOOST_TEST_REQUIRE(open.back() != nullptr);
    }
    for (auto& r : open) {
        BOOST_TEST((r->finish() == std::optional<unsigned>(200U)));
        BOOST_TEST(read_all(*r) == "0");
    }
    open.clear();
    BOOST_TEST(srv.stats().connections_accepted.load() == 4U);
    BOOST_TEST(client.idle_connections() == 2U);
}

BOOST_AUTO_TEST_CASE(a_connection_idle_too_long_is_not_reused) {
    pki p;
    kythira::https::server srv(server_for(p), echo);
    srv.start();
    auto cc = client_for(p);
    cc.pool_idle = 50ms;
    const kythira::mtls::client client(cc);
    BOOST_TEST(post(client, url_of(srv), "a").has_value());
    std::this_thread::sleep_for(200ms);
    BOOST_TEST(post(client, url_of(srv), "b").has_value());
    BOOST_TEST(srv.stats().connections_accepted.load() == 2U);
}

BOOST_AUTO_TEST_CASE(changed_certificate_files_retire_kept_connections) {
    pki p;
    kythira::https::server srv(server_for(p), echo);
    srv.start();
    const kythira::mtls::client client(client_for(p));
    auto r = post(client, url_of(srv), "1");
    BOOST_TEST_REQUIRE(r.has_value());
    BOOST_TEST(r->second == "spiffe://kythira/test/first 1");

    p.issue_client("spiffe://kythira/test/rotated");
    r = post(client, url_of(srv), "2");
    BOOST_TEST_REQUIRE(r.has_value());
    BOOST_TEST(r->second == "spiffe://kythira/test/rotated 2");
    BOOST_TEST(srv.stats().connections_accepted.load() == 2U);

    r = post(client, url_of(srv), "3");
    BOOST_TEST_REQUIRE(r.has_value());
    BOOST_TEST(srv.stats().connections_accepted.load() == 2U);
}

BOOST_AUTO_TEST_CASE(a_server_stopped_with_kept_connections_is_dialled_afresh) {
    pki p;
    auto srv = std::make_unique<kythira::https::server>(server_for(p), echo);
    srv->start();
    const kythira::mtls::client client(client_for(p));
    BOOST_TEST(post(client, url_of(*srv), "a").has_value());
    BOOST_TEST(client.idle_connections() == 1U);
    const auto port = srv->port();
    srv->stop();
    srv.reset();
    // Nothing listens: the kept connection shows its end and is closed, the
    // new dial fails, and the request cannot have arrived.
    const auto a = client.attempt_request("POST", "https://localhost:" + std::to_string(port),
                                          "/echo", "b", "text/plain", "test");
    BOOST_TEST(!a.answer.has_value());
    BOOST_TEST(!a.may_have_arrived);
    BOOST_TEST(client.idle_connections() == 0U);
}

BOOST_AUTO_TEST_CASE(a_connection_the_server_closed_while_idle_is_replaced) {
    scripted_server srv({{act::answer_then_close}, {act::answer}});
    const auto client = plain_client();
    auto r = client.request("POST", srv.url(), "/", "a", "text/plain", "test");
    BOOST_TEST_REQUIRE(r.has_value());
    BOOST_TEST(r->second == "connection 0 request 0");
    srv.wait_closed(1);
    r = client.request("POST", srv.url(), "/", "b", "text/plain", "test");
    BOOST_TEST_REQUIRE(r.has_value());
    BOOST_TEST(r->second == "connection 1 request 0");
    BOOST_TEST(srv.requests() == 2);
}

BOOST_AUTO_TEST_CASE(connection_close_is_not_kept) {
    scripted_server srv({{act::answer_with_close}, {act::answer}});
    const auto client = plain_client();
    BOOST_TEST(client.request("GET", srv.url(), "/", "", "text/plain", "test").has_value());
    BOOST_TEST(client.idle_connections() == 0U);
    const auto r = client.request("GET", srv.url(), "/", "", "text/plain", "test");
    BOOST_TEST_REQUIRE(r.has_value());
    BOOST_TEST(r->second == "connection 1 request 0");
}

BOOST_AUTO_TEST_CASE(a_safe_request_lost_on_a_closing_connection_is_sent_again) {
    // The server takes the second request and closes without answering, as
    // one does when its idle timeout fires as the request arrives.
    scripted_server srv({{act::answer, act::close_unanswered}, {act::answer}});
    const auto client = plain_client();
    BOOST_TEST(client.request("GET", srv.url(), "/", "", "text/plain", "test").has_value());
    const auto a = client.attempt_request("GET", srv.url(), "/", "", "text/plain", "test");
    BOOST_TEST_REQUIRE(a.answer.has_value());
    BOOST_TEST(a.answer->second == "connection 1 request 0");
    BOOST_TEST(srv.accepted() == 2);
}

BOOST_AUTO_TEST_CASE(an_unsafe_request_lost_on_a_kept_connection_is_not_sent_again) {
    scripted_server srv({{act::answer, act::close_unanswered}});
    const auto client = plain_client();
    BOOST_TEST(client.request("POST", srv.url(), "/", "a", "text/plain", "test").has_value());
    const auto a = client.attempt_request("POST", srv.url(), "/", "b", "text/plain", "test");
    BOOST_TEST(!a.answer.has_value());
    BOOST_TEST(a.may_have_arrived);  // the server read it: the caller must know
    BOOST_TEST(srv.accepted() == 1);
    BOOST_TEST(srv.requests() == 2);
}

BOOST_AUTO_TEST_CASE(a_100_continue_head_lost_on_a_kept_connection_is_sent_again) {
    // The head of a streamed request with Expect: 100-continue reaches a
    // server closing the connection: no body went out, so it is sent again.
    scripted_server srv({{act::answer, act::close_unanswered}, {act::answer}});
    const auto client = plain_client();
    BOOST_TEST(client.request("POST", srv.url(), "/", "a", "text/plain", "test").has_value());
    auto r = client.open("POST", srv.url(), "/", "application/octet-stream", "test", {}, true);
    BOOST_TEST_REQUIRE(r != nullptr);
    BOOST_TEST(!r->early_status().has_value());
    BOOST_TEST(r->write("body"));
    BOOST_TEST((r->finish() == std::optional<unsigned>(200U)));
    BOOST_TEST(read_all(*r) == "connection 1 request 0");
    BOOST_TEST(srv.accepted() == 2);
}

BOOST_AUTO_TEST_CASE(keep_alive_timeouts_are_read) {
    using kythira::mtls::detail::keep_alive_timeout;
    BOOST_TEST((keep_alive_timeout("timeout=5, max=100") == std::optional(5s)));
    BOOST_TEST((keep_alive_timeout("max=100, timeout=12") == std::optional(12s)));
    BOOST_TEST(!keep_alive_timeout("max=100").has_value());
    BOOST_TEST(!keep_alive_timeout("timeout=").has_value());
    BOOST_TEST(!keep_alive_timeout("timeout=-1").has_value());
}
