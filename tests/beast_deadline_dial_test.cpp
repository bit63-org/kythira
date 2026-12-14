// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// The shared dial of include/raft/beast_deadline.hpp, and the blocking
// HTTP(S) peer client (include/raft/https_peer_client.hpp) that now dials
// through it.
//
// `dial_until` gives the name lookup and the dial one budget and leaves the
// stream armed with what is left of it, so every step after the dial ends
// by the same deadline. The peer client used to arm the stream first and
// then resolve under a timeout of its own, so a stalled lookup could
// stretch an exchange to twice its timeout; it also kept its own copy of
// the dial, as did the mutual-TLS client, the SNS SMTP transport and the
// DynamoDB forward link.
//
// The two listeners of tests/silent_listener.hpp stand in for a peer that
// moved (every SYN dropped) and one that accepted and never answers.

#define BOOST_TEST_MODULE beast_deadline_dial_test
#include <boost/test/unit_test.hpp>

#include "silent_listener.hpp"

#include <raft/beast_deadline.hpp>
#include <raft/bounded_resolver.hpp>
#include <raft/https_peer_client.hpp>

#include <boost/asio/io_context.hpp>
#include <boost/beast/core/error.hpp>
#include <boost/beast/core/flat_buffer.hpp>
#include <boost/beast/core/tcp_stream.hpp>
#include <boost/beast/http.hpp>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>

#include <chrono>
#include <cstring>
#include <string>
#include <vector>

namespace {

using namespace std::chrono_literals;
using clock_type = std::chrono::steady_clock;
using kythira::testing::silent_listener;
namespace bd = kythira::beast_deadline;

/// Far below the kernel's SYN retries (about 127 s) a blocking dial waited,
/// and loose enough for a loaded runner.
constexpr auto k_slack = 3s;

auto loopback_v4(std::uint16_t port) -> kythira::net_resolve::resolved_address {
    kythira::net_resolve::resolved_address a;
    sockaddr_in in{};
    in.sin_family = AF_INET;
    in.sin_port = htons(port);
    in.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    std::memcpy(&a.addr, &in, sizeof in);
    a.len = sizeof in;
    a.family = AF_INET;
    a.socktype = SOCK_STREAM;
    return a;
}

}  // namespace

BOOST_AUTO_TEST_SUITE(endpoints_of)

BOOST_AUTO_TEST_CASE(converts_resolver_answers_and_skips_oversized_ones) {
    auto good = loopback_v4(4242);
    auto bad = loopback_v4(1);
    bad.len = sizeof(sockaddr_storage) + 1;
    const auto eps = bd::endpoints_of({good, bad});
    BOOST_TEST_REQUIRE(eps.size() == 1U);
    BOOST_TEST(eps[0].port() == 4242);
    BOOST_TEST(eps[0].address().to_string() == "127.0.0.1");
    BOOST_TEST(bd::endpoints_of({}).empty());
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(dial_until)

BOOST_AUTO_TEST_CASE(a_dial_nothing_answers_ends_at_the_deadline) {
    const silent_listener gone(true);
    boost::asio::io_context ioc;
    boost::beast::tcp_stream stream(ioc);
    const auto t0 = clock_type::now();
    const auto ec =
        bd::dial_until(ioc, stream, "127.0.0.1", std::to_string(gone.port()), t0 + 300ms);
    const auto took = clock_type::now() - t0;
    BOOST_TEST(bool(ec == boost::beast::error::timeout), ec.message());
    BOOST_TEST(took >= 250ms);
    BOOST_TEST(took < 300ms + k_slack);
}

BOOST_AUTO_TEST_CASE(a_deadline_already_passed_never_dials) {
    const silent_listener idle(false);
    boost::asio::io_context ioc;
    boost::beast::tcp_stream stream(ioc);
    const auto t0 = clock_type::now();
    const auto ec = bd::dial_until(ioc, stream, "127.0.0.1", std::to_string(idle.port()), t0 - 1ms);
    BOOST_TEST(bool(ec == boost::beast::error::timeout), ec.message());
    BOOST_TEST(!stream.socket().is_open());
    BOOST_TEST((clock_type::now() - t0) < 100ms);
}

BOOST_AUTO_TEST_CASE(the_stream_keeps_the_deadline_after_the_dial) {
    // The dial completes (the listener's queue has room); a read nothing
    // answers must then end at the same deadline, with no re-arming.
    const silent_listener idle(false);
    boost::asio::io_context ioc;
    boost::beast::tcp_stream stream(ioc);
    const auto t0 = clock_type::now();
    const auto deadline = t0 + 400ms;
    const auto dialled =
        bd::dial_until(ioc, stream, "127.0.0.1", std::to_string(idle.port()), deadline);
    BOOST_TEST_REQUIRE(!dialled, dialled.message());
    std::vector<char> byte(1);
    const auto read = bd::run(
        ioc, [&](auto h) { stream.async_read_some(boost::asio::buffer(byte), std::move(h)); });
    const auto took = clock_type::now() - t0;
    BOOST_TEST(bool(read == boost::beast::error::timeout), read.message());
    BOOST_TEST(took >= 350ms);
    BOOST_TEST(took < 400ms + k_slack);
}

BOOST_AUTO_TEST_CASE(a_name_that_does_not_resolve_answers_host_not_found) {
    boost::asio::io_context ioc;
    boost::beast::tcp_stream stream(ioc);
    const auto t0 = clock_type::now();
    // RFC 6761 reserves .invalid: no resolver answers it.
    const auto ec = bd::dial_until(ioc, stream, "kythira-dial-test.invalid", "80", t0 + 500ms);
    BOOST_TEST(bool(ec == boost::asio::error::host_not_found), ec.message());
    BOOST_TEST((clock_type::now() - t0) < 500ms + k_slack);
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(peer_client)

namespace {

auto plain_client(std::chrono::milliseconds timeout) -> kythira::https_peer::peer_client {
    return kythira::https_peer::peer_client(kythira::https_peer::peer_client_config{
        ._tls = false, ._ca_path = {}, ._timeout = timeout});
}

}  // namespace

BOOST_AUTO_TEST_CASE(a_peer_that_moved_fails_unsent_within_the_timeout) {
    const silent_listener gone(true);
    const auto client = plain_client(300ms);
    const auto t0 = clock_type::now();
    const auto out = client.exchange(gone.host_port(), boost::beast::http::verb::get, "/", {});
    BOOST_TEST(!out._response.has_value());
    BOOST_TEST(!out._sent);
    BOOST_TEST((clock_type::now() - t0) < 300ms + k_slack);
}

BOOST_AUTO_TEST_CASE(a_peer_that_never_answers_fails_sent_within_the_timeout) {
    const silent_listener idle(false);
    const auto client = plain_client(300ms);
    const auto t0 = clock_type::now();
    const auto out =
        client.exchange(idle.host_port(), boost::beast::http::verb::post, "/", {}, "x");
    const auto took = clock_type::now() - t0;
    BOOST_TEST(!out._response.has_value());
    BOOST_TEST(out._sent);
    BOOST_TEST(took >= 250ms);
    BOOST_TEST(took < 300ms + k_slack);
}

BOOST_AUTO_TEST_CASE(over_tls_the_handshake_shares_the_timeout) {
    // Accepted, never answers the ClientHello: the handshake must end at
    // the exchange's deadline, before anything is written.
    const silent_listener idle(false);
    const auto client = kythira::https_peer::peer_client(
        kythira::https_peer::peer_client_config{._tls = true, ._ca_path = {}, ._timeout = 300ms});
    const auto t0 = clock_type::now();
    const auto out = client.exchange(idle.host_port(), boost::beast::http::verb::get, "/", {});
    BOOST_TEST(!out._response.has_value());
    BOOST_TEST(!out._sent);
    BOOST_TEST((clock_type::now() - t0) < 300ms + k_slack);
}

BOOST_AUTO_TEST_SUITE_END()
