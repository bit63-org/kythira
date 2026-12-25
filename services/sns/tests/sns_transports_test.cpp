// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// The network clients behind SNS delivery targets
// (`.kiro/specs/sns-compatible-notifications/` task 6, Requirements
// 6.3-6.5), each against a loopback server on a free port: the HTTP POST
// with SNS's headers and how statuses and silence map to outcomes; the
// SigV4-signed SQS SendMessage (checked by the SigV4 verifier with the
// same secret) with attributes, FIFO ids and error types; and an SMTP
// dialogue with AUTH PLAIN, dot-stuffing, and 4xx and 5xx replies. URL and
// ARN parsing too.

#define BOOST_TEST_MODULE sns_transports_test
#include <boost/test/unit_test.hpp>

#include <kythira/sns/sns_transports.hpp>

#include "silent_listener.hpp"
#include "test_ports.hpp"

#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/read.hpp>
#include <boost/asio/read_until.hpp>
#include <boost/asio/streambuf.hpp>
#include <boost/asio/write.hpp>
#include <boost/json.hpp>

#include <chrono>
#include <functional>
#include <istream>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace sns = kythira::sns;
namespace asio = boost::asio;
using tcp = asio::ip::tcp;

namespace {

/// Accepts one connection on a free loopback port and runs `serve` on it
/// in a thread.
class one_shot_server {
public:
    explicit one_shot_server(std::function<void(tcp::socket&)> serve)
        : _port(kythira::testing::free_port()),
          _acceptor(_ioc, tcp::endpoint(asio::ip::address_v4::loopback(), _port)) {
        _thread = std::thread([this, serve = std::move(serve)] {
            try {
                tcp::socket s(_ioc);
                _acceptor.accept(s);
                serve(s);
            } catch (const std::exception&) {
            }
        });
    }
    ~one_shot_server() {
        boost::system::error_code ec;
        static_cast<void>(_acceptor.close(ec));
        _thread.join();
    }
    one_shot_server(const one_shot_server&) = delete;
    auto operator=(const one_shot_server&) -> one_shot_server& = delete;
    one_shot_server(one_shot_server&&) = delete;
    auto operator=(one_shot_server&&) -> one_shot_server& = delete;

    [[nodiscard]] auto port() const -> std::uint16_t { return _port; }

private:
    std::uint16_t _port;
    asio::io_context _ioc;
    tcp::acceptor _acceptor;
    std::thread _thread;
};

struct http_request_seen {
    std::string _head;
    std::string _body;
};

/// Reads one HTTP request and answers `status` with `body`.
auto http_server(http_request_seen& seen, int status, std::string body = {})
    -> std::function<void(tcp::socket&)> {
    return [&seen, status, body = std::move(body)](tcp::socket& s) {
        asio::streambuf buf;
        asio::read_until(s, buf, "\r\n\r\n");
        const std::string all(asio::buffers_begin(buf.data()), asio::buffers_end(buf.data()));
        const auto end = all.find("\r\n\r\n") + 4;
        seen._head = all.substr(0, end);
        std::size_t length = 0;
        if (const auto at = seen._head.find("Content-Length: "); at != std::string::npos) {
            length = std::stoul(seen._head.substr(at + 16));
        }
        seen._body = all.substr(end);
        if (seen._body.size() < length) {
            std::string rest(length - seen._body.size(), '\0');
            asio::read(s, asio::buffer(rest));
            seen._body += rest;
        }
        const auto reply = "HTTP/1.1 " + std::to_string(status) +
                           " X\r\nContent-Length: " + std::to_string(body.size()) +
                           "\r\nConnection: close\r\n\r\n" + body;
        asio::write(s, asio::buffer(reply));
    };
}

auto lower(std::string s) -> std::string {
    for (auto& c : s) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return s;
}

}  // namespace

BOOST_AUTO_TEST_SUITE(urls)

BOOST_AUTO_TEST_CASE(parse_url_fills_ports_hosts_and_targets) {
    auto u = sns::parse_url("https://example.com/hook?x=1#frag");
    BOOST_REQUIRE(u);
    BOOST_TEST(u->_tls);
    BOOST_TEST(u->_host_port == "example.com:443");
    BOOST_TEST(u->_host_header == "example.com");
    BOOST_TEST(u->_target == "/hook?x=1");
    u = sns::parse_url("http://127.0.0.1:8080");
    BOOST_REQUIRE(u);
    BOOST_TEST(!u->_tls);
    BOOST_TEST(u->_host_header == "127.0.0.1:8080");
    BOOST_TEST(u->_target == "/");
    u = sns::parse_url("http://[::1]:81/a");
    BOOST_REQUIRE(u);
    BOOST_TEST(u->_host_port == "[::1]:81");
    BOOST_TEST(!sns::parse_url("ftp://example.com/"));
    BOOST_TEST(!sns::parse_url("https://user@example.com/"));
    BOOST_TEST(!sns::parse_url("https:///path"));
    BOOST_TEST(!sns::parse_url("https://example.com:99999/"));
}

BOOST_AUTO_TEST_CASE(parse_sqs_arn_reads_region_account_and_name) {
    const auto a = sns::parse_sqs_arn("arn:aws:sqs:eu-west-1:111122223333:inbox.fifo");
    BOOST_REQUIRE(a);
    BOOST_TEST(a->_region == "eu-west-1");
    BOOST_TEST(a->_account == "111122223333");
    BOOST_TEST(a->_name == "inbox.fifo");
    BOOST_TEST(!sns::parse_sqs_arn("arn:aws:sns:eu-west-1:111122223333:topic"));
    BOOST_TEST(!sns::parse_sqs_arn("arn:aws:sqs:eu-west-1:111122223333:a/b"));
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(http)

BOOST_AUTO_TEST_CASE(posts_the_body_with_sns_headers) {
    http_request_seen seen;
    one_shot_server server(http_server(seen, 200));
    sns::http_delivery d;
    d._url = "http://127.0.0.1:" + std::to_string(server.port()) + "/hook?a=b";
    d._headers = sns::delivery_headers("Notification", "mid", "arn:aws:sns:us-east-1:1:t",
                                       "arn:aws:sns:us-east-1:1:t:sub", false);
    d._body = R"({"Type" : "Notification"})";
    const auto r = sns::http_transport{}(d);
    BOOST_TEST((r._outcome == sns::delivery_outcome::delivered));
    BOOST_TEST(seen._head.starts_with("POST /hook?a=b HTTP/1.1\r\n"));
    const auto head = lower(seen._head);
    BOOST_TEST(head.find("user-agent: amazon simple notification service agent\r\n") !=
               std::string::npos);
    BOOST_TEST(head.find("x-amz-sns-message-type: notification\r\n") != std::string::npos);
    BOOST_TEST(head.find("accept-encoding: gzip,deflate\r\n") != std::string::npos);
    BOOST_TEST(head.find("host: 127.0.0.1:" + std::to_string(server.port()) + "\r\n") !=
               std::string::npos);
    BOOST_TEST(seen._body == d._body);
}

BOOST_AUTO_TEST_CASE(statuses_and_silence_map_to_outcomes) {
    {
        http_request_seen seen;
        one_shot_server server(http_server(seen, 503));
        const auto r = sns::http_transport{}(
            {"http://127.0.0.1:" + std::to_string(server.port()) + "/", {}, "x"});
        BOOST_TEST((r._outcome == sns::delivery_outcome::retry));
        BOOST_TEST(r._error_code == "HttpStatus503");
    }
    {
        http_request_seen seen;
        one_shot_server server(http_server(seen, 404));
        const auto r = sns::http_transport{}(
            {"http://127.0.0.1:" + std::to_string(server.port()) + "/", {}, "x"});
        BOOST_TEST((r._outcome == sns::delivery_outcome::refused));
    }
    {
        // Accepts and never answers: a timeout, retried.
        one_shot_server server([](tcp::socket& s) {
            std::this_thread::sleep_for(std::chrono::milliseconds(600));
            boost::system::error_code ec;
            static_cast<void>(s.close(ec));
        });
        sns::http_transport_config c;
        c._timeout = std::chrono::milliseconds(200);
        const auto r = sns::http_transport{c}(
            {"http://127.0.0.1:" + std::to_string(server.port()) + "/", {}, "x"});
        BOOST_TEST((r._outcome == sns::delivery_outcome::retry));
        BOOST_TEST(r._error_code == "ConnectionFailure");
    }
    BOOST_TEST(
        (sns::http_transport{}({"mailto:x", {}, ""})._outcome == sns::delivery_outcome::refused));
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(sqs)

auto config(std::uint16_t port) -> sns::sqs_api_config {
    sns::sqs_api_config c;
    c._access_key_id = "AKIDEXAMPLE";
    c._secret_access_key = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY";
    c._endpoint = "http://127.0.0.1:" + std::to_string(port);
    c._now = [] {
        return std::chrono::system_clock::time_point(std::chrono::seconds(1'763'467'200));
    };
    return c;
}

auto delivery() -> sns::sqs_delivery {
    sns::sqs_delivery d;
    d._queue_arn = "arn:aws:sqs:us-east-1:111122223333:inbox.fifo";
    d._body = "hello";
    sns::message_attribute s;
    s._data_type = "String";
    s._string_value = "red";
    sns::message_attribute b;
    b._data_type = "Binary";
    b._binary_value = std::string("\x01\x02", 2);
    d._attributes = {{"color", s}, {"blob", b}};
    d._group_id = "g1";
    d._dedup_id = "d1";
    return d;
}

BOOST_AUTO_TEST_CASE(send_message_is_signed_and_carries_everything) {
    const sns::sqs_api_transport t(config(4321));
    const auto r = t.sign(delivery());
    BOOST_REQUIRE(r);
    const auto body = boost::json::parse(r->_body).as_object();
    BOOST_TEST(body.at("QueueUrl").as_string() == "http://127.0.0.1:4321/111122223333/inbox.fifo");
    BOOST_TEST(body.at("MessageBody").as_string() == "hello");
    BOOST_TEST(body.at("MessageGroupId").as_string() == "g1");
    BOOST_TEST(body.at("MessageDeduplicationId").as_string() == "d1");
    const auto& attrs = body.at("MessageAttributes").as_object();
    BOOST_TEST(attrs.at("color").at("StringValue").as_string() == "red");
    BOOST_TEST(attrs.at("blob").at("BinaryValue").as_string() == "AQI=");

    // The SigV4 verifier, given the same secret, computes the same
    // signature over what was sent.
    kythira::sigv4::service_rules rules;
    rules.service = "sqs";
    rules.protocol = kythira::sigv4::error_protocol::json;
    const auto now = std::chrono::sys_seconds(std::chrono::seconds(1'763'467'200));
    const auto claim = kythira::sigv4::parse(
        kythira::sigv4::request{"POST", "/", "", r->_headers, r->_body}, rules, now);
    BOOST_REQUIRE(claim.has_value());
    const kythira::sigv4::credential_scope scope{"20251118", "us-east-1", "sqs"};
    const auto expected = kythira::sigv4::compute_signature(
        *claim,
        kythira::sigv4::derive_signing_key("wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY", scope));
    BOOST_TEST(r->_headers.back().second.ends_with("Signature=" + expected));
    BOOST_TEST(r->_headers.back().second.find("Credential=AKIDEXAMPLE/20251118/us-east-1/sqs/"
                                              "aws4_request") != std::string::npos);

    // Without an endpoint it is AWS's for the queue's region.
    auto aws = config(1);
    aws._endpoint.clear();
    const auto a = sns::sqs_api_transport(aws).sign(delivery());
    BOOST_REQUIRE(a);
    BOOST_TEST(a->_url._host_port == "sqs.us-east-1.amazonaws.com:443");
    BOOST_TEST(a->_url._tls);
}

BOOST_AUTO_TEST_CASE(answers_map_by_error_type) {
    {
        http_request_seen seen;
        one_shot_server server(http_server(seen, 200, R"({"MessageId":"m"})"));
        const auto r = sns::sqs_api_transport(config(server.port()))(delivery());
        BOOST_TEST((r._outcome == sns::delivery_outcome::delivered));
        BOOST_TEST(lower(seen._head).find("x-amz-target: amazonsqs.sendmessage") !=
                   std::string::npos);
    }
    {
        http_request_seen seen;
        one_shot_server server(http_server(
            seen, 400, R"({"__type":"com.amazonaws.sqs#QueueDoesNotExist","message":"no queue"})"));
        const auto r = sns::sqs_api_transport(config(server.port()))(delivery());
        BOOST_TEST((r._outcome == sns::delivery_outcome::refused));
        BOOST_TEST(r._error_code == "QueueDoesNotExist");
        BOOST_TEST(r._error_message == "no queue");
    }
    {
        http_request_seen seen;
        one_shot_server server(
            http_server(seen, 400, R"({"__type":"com.amazonaws.sqs#RequestThrottled"})"));
        const auto r = sns::sqs_api_transport(config(server.port()))(delivery());
        BOOST_TEST((r._outcome == sns::delivery_outcome::retry));
        BOOST_TEST(r._error_code == "RequestThrottled");
    }
    BOOST_TEST(sns::sqs_error_is_permanent("AccessDenied"));
    BOOST_TEST(!sns::sqs_error_is_permanent("InternalError"));
    sns::sqs_delivery bad;
    bad._queue_arn = "not an arn";
    BOOST_TEST((sns::sqs_api_transport(config(1))(bad)._outcome == sns::delivery_outcome::refused));
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(smtp)

/// A relay that answers each command from `replies` (by verb) and records
/// what it was sent.
struct smtp_relay {
    std::vector<std::string> _lines;
    std::string _data;
    int _rcpt_code = 250;

    auto serve() -> std::function<void(tcp::socket&)> {
        return [this](tcp::socket& s) {
            const auto say = [&s](const std::string& t) { asio::write(s, asio::buffer(t)); };
            say("220 relay ready\r\n");
            asio::streambuf buf;
            bool in_data = false;
            for (;;) {
                asio::read_until(s, buf, "\r\n");
                std::istream in(&buf);
                std::string line;
                std::getline(in, line);
                line.pop_back();  // '\r'
                if (in_data) {
                    if (line == ".") {
                        in_data = false;
                        say("250 queued\r\n");
                    } else {
                        _data += line + "\n";
                    }
                    continue;
                }
                _lines.push_back(line);
                if (line.starts_with("EHLO")) {
                    say("250-relay\r\n250-AUTH PLAIN\r\n250 8BITMIME\r\n");
                } else if (line.starts_with("AUTH")) {
                    say("235 ok\r\n");
                } else if (line.starts_with("MAIL")) {
                    say("250 ok\r\n");
                } else if (line.starts_with("RCPT")) {
                    say(std::to_string(_rcpt_code) + " rcpt\r\n");
                } else if (line == "DATA") {
                    say("354 go\r\n");
                    in_data = true;
                } else if (line == "QUIT") {
                    say("221 bye\r\n");
                    return;
                } else {
                    say("502 what\r\n");
                }
            }
        };
    }
};

auto smtp_config(std::uint16_t port) -> sns::smtp_config {
    sns::smtp_config c;
    c._relay = "127.0.0.1:" + std::to_string(port);
    c._tls = sns::smtp_tls::none;
    c._username = "user";
    c._password = "pass";
    c._from = "sns@example.com";
    c._now = [] { return std::chrono::system_clock::time_point(std::chrono::seconds(0)); };
    return c;
}

BOOST_AUTO_TEST_CASE(sends_one_message_through_the_relay) {
    smtp_relay relay;
    {
        one_shot_server server(relay.serve());
        sns::email_delivery e;
        e._to = "ops@example.com";
        e._subject = "alert";
        e._body = "line one\n.starts with a dot\n";
        const auto r = sns::smtp_transport(smtp_config(server.port()))(e);
        BOOST_TEST((r._outcome == sns::delivery_outcome::delivered), r._error_message);
    }
    BOOST_REQUIRE_GE(relay._lines.size(), 6U);
    BOOST_TEST(relay._lines[0] == "EHLO kythira-sns");
    // base64("\0user\0pass")
    BOOST_TEST(relay._lines[1] == "AUTH PLAIN AHVzZXIAcGFzcw==");
    BOOST_TEST(relay._lines[2] == "MAIL FROM:<sns@example.com>");
    BOOST_TEST(relay._lines[3] == "RCPT TO:<ops@example.com>");
    BOOST_TEST(relay._lines[4] == "DATA");
    BOOST_TEST(relay._lines[5] == "QUIT");
    BOOST_TEST(relay._data.find("Subject: alert\n") != std::string::npos);
    BOOST_TEST(relay._data.find("Date: Thu, 01 Jan 1970 00:00:00 +0000\n") != std::string::npos);
    // Dot-stuffed on the wire.
    BOOST_TEST(relay._data.find("\nline one\n..starts with a dot\n") != std::string::npos);
}

BOOST_AUTO_TEST_CASE(replies_map_to_outcomes) {
    for (const auto& [code, outcome] : std::vector<std::pair<int, sns::delivery_outcome>>{
             {550, sns::delivery_outcome::refused}, {451, sns::delivery_outcome::retry}}) {
        smtp_relay relay;
        relay._rcpt_code = code;
        one_shot_server server([&relay](tcp::socket& s) {
            try {
                relay.serve()(s);
            } catch (const std::exception&) {
            }
        });
        sns::email_delivery e{"ops@example.com", "s", "b", false};
        const auto r = sns::smtp_transport(smtp_config(server.port()))(e);
        BOOST_TEST((r._outcome == outcome));
        BOOST_TEST(r._error_code == "Smtp" + std::to_string(code));
    }
    // Header injection is refused before anything is sent.
    sns::email_delivery bad{"ops@example.com\r\nBcc: x@y", "s", "b", false};
    BOOST_TEST(
        (sns::smtp_transport(smtp_config(1))(bad)._outcome == sns::delivery_outcome::refused));
    BOOST_TEST(sns::smtp_detail::dot_stuff(".a\r\nb\n.") == "..a\r\nb\r\n..");
}

BOOST_AUTO_TEST_CASE(a_relay_that_moved_is_retried_within_the_timeout) {
    // Every SYN dropped, as when the relay restarted at a new address: the
    // dial (beast_deadline::dial_until) ends at the configured timeout,
    // never the kernel's SYN retries, and the delivery is retried.
    const kythira::testing::silent_listener gone(true);
    auto c = smtp_config(gone.port());
    c._timeout = std::chrono::milliseconds(300);
    sns::email_delivery e{"ops@example.com", "s", "b", false};
    const auto t0 = std::chrono::steady_clock::now();
    const auto r = sns::smtp_transport(c)(e);
    BOOST_TEST((r._outcome == sns::delivery_outcome::retry));
    BOOST_TEST(r._error_code == "SmtpUnreachable");
    BOOST_TEST((std::chrono::steady_clock::now() - t0) < std::chrono::seconds(4));
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_CASE(network_targets_binds_what_is_configured) {
    sns::network_targets_config c;
    auto t = sns::network_targets(c);
    BOOST_TEST(static_cast<bool>(t._http));
    BOOST_TEST(!t._aws_sqs);
    BOOST_TEST(!t._kythira_sqs);
    BOOST_TEST(!t._smtp);
    c._aws_sqs = sns::sqs_api_config{};
    c._aws_sqs_accounts = {"999988887777"};
    c._smtp = sns::smtp_config{};
    t = sns::network_targets(c);
    BOOST_TEST(static_cast<bool>(t._aws_sqs));
    BOOST_TEST(static_cast<bool>(t._smtp));
    BOOST_TEST(t.is_aws_queue("arn:aws:sqs:us-east-1:999988887777:q"));
}
