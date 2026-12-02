// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// The DynamoDB gateway's blocking HTTP clients keep their deadline on every
// step (include/raft/beast_deadline.hpp): the forward link to a peer
// gateway (forward_link.hpp) and the POST the Kinesis destination and
// global-table replication share (kinesis_destination.hpp).
//
// A synchronous Beast connect, handshake, write or read ignores
// `tcp_stream::expires_after()`. A forward to a peer restarted at a new
// address under rootless Podman waited out the kernel's SYN retries, about
// 127 s, against a 20 s deadline, and a peer that accepted but never
// answered held the forward, and the op behind it, forever; the same went
// for a Kinesis endpoint or a replica region. The HSM chaos job showed the
// symptom first (hsm_peer_deadline_test has the history).
//
// The two silent listeners of tests/silent_listener.hpp stand in for those
// peers, over plain HTTP and over TLS; a one-shot server checks that the
// asynchronous steps still carry a request and its answer.

#define BOOST_TEST_MODULE dynamodb_peer_deadline_test
#include <boost/test/unit_test.hpp>

#include "silent_listener.hpp"

#include <kythira/dynamodb/forward_link.hpp>
#include <kythira/dynamodb/kinesis_destination.hpp>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <array>
#include <chrono>
#include <cstdint>
#include <string>
#include <thread>

namespace {

namespace ddb = kythira::dynamodb;
using namespace std::chrono_literals;
using clock_type = std::chrono::steady_clock;
using kythira::testing::silent_listener;

/// The clients' deadline, and how long a call may take with it: the
/// deadline plus slack for a loaded runner, far below the minutes a
/// blocking call waited.
constexpr auto k_deadline = 500ms;
constexpr auto k_bound = 4s;

auto elapsed_since(clock_type::time_point start) -> std::chrono::milliseconds {
    return std::chrono::duration_cast<std::chrono::milliseconds>(clock_type::now() - start);
}

auto forward_client_for(const silent_listener& l, bool tls) -> ddb::forward_client {
    ddb::forward_client_config cfg;
    cfg.secret = "a-forward-secret-of-some-length";
    cfg.tls = tls;
    cfg.timeout = k_deadline;
    return ddb::forward_client(std::move(cfg), {{"2", ddb::forward_peer{"127.0.0.1", l.port()}}});
}

/// A forward to `l`, by node id and by `post`: both fail within the bound.
void expect_forward_gives_up(const silent_listener& l, bool tls) {
    const auto client = forward_client_for(l, tls);
    auto start = clock_type::now();
    const auto answer = client.send("2", "op");
    auto took = elapsed_since(start);
    BOOST_TEST_INFO("send tls=" << tls << " took " << took.count() << " ms");
    BOOST_TEST(!answer.has_value());
    BOOST_TEST(took < k_bound);

    start = clock_type::now();
    const auto reply = client.post(ddb::forward_peer{"127.0.0.1", l.port()}, "/x", "body");
    took = elapsed_since(start);
    BOOST_TEST_INFO("post tls=" << tls << " took " << took.count() << " ms");
    BOOST_TEST(!reply.answered);
    BOOST_TEST(took < k_bound);
}

/// One Kinesis-destination POST to `l`: it fails within the bound.
void expect_http_post_gives_up(const silent_listener& l, bool tls) {
    ddb::kinesis_http_sink_config cfg;
    cfg.tls = tls;
    cfg.timeout = k_deadline;
    const auto start = clock_type::now();
    const auto answer = ddb::kinesis_destination_detail::http_post(cfg, l.host_port(), {}, "{}");
    const auto took = elapsed_since(start);
    BOOST_TEST_INFO("tls=" << tls << " took " << took.count() << " ms");
    BOOST_TEST(!answer.has_value());
    BOOST_TEST(took < k_bound);
}

/// A loopback server that answers one request with `200 ok`, reading up to
/// the end of the request's headers and body (a small one, in one read
/// or a few).
class answer_once {
public:
    answer_once() : _fd(::socket(AF_INET, SOCK_STREAM, 0)) {
        BOOST_REQUIRE(_fd >= 0);
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        auto* sa = reinterpret_cast<sockaddr*>(&addr);  // NOLINT
        socklen_t len = sizeof addr;
        BOOST_REQUIRE(::bind(_fd, sa, sizeof addr) == 0);
        BOOST_REQUIRE(::listen(_fd, 4) == 0);
        BOOST_REQUIRE(::getsockname(_fd, sa, &len) == 0);
        _port = ntohs(addr.sin_port);
        _thread = std::thread([this] {
            const int c = ::accept(_fd, nullptr, nullptr);
            if (c < 0) {
                return;
            }
            std::string got;
            std::array<char, 4096> buf{};
            while (got.find("\r\n\r\n") == std::string::npos ||
                   got.substr(got.find("\r\n\r\n") + 4).size() < 2) {
                const auto n = ::read(c, buf.data(), buf.size());
                if (n <= 0) {
                    break;
                }
                got.append(buf.data(), static_cast<std::size_t>(n));
            }
            _request = got;
            static constexpr std::string_view k_answer =
                "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
            (void)::write(c, k_answer.data(), k_answer.size());
            ::close(c);
        });
    }
    ~answer_once() {
        ::shutdown(_fd, SHUT_RDWR);
        if (_thread.joinable()) {
            _thread.join();
        }
        ::close(_fd);
    }
    answer_once(const answer_once&) = delete;
    auto operator=(const answer_once&) -> answer_once& = delete;
    answer_once(answer_once&&) = delete;
    auto operator=(answer_once&&) -> answer_once& = delete;

    [[nodiscard]] auto host_port() const -> std::string {
        return "127.0.0.1:" + std::to_string(_port);
    }
    /// What the client sent; read once the call has returned.
    [[nodiscard]] auto request() -> std::string {
        _thread.join();
        return _request;
    }

private:
    int _fd = -1;
    std::uint16_t _port = 0;
    std::string _request;
    std::thread _thread;
};

}  // namespace

BOOST_AUTO_TEST_CASE(a_forward_dial_nothing_answers_ends_at_the_deadline) {
    for (const bool tls : {false, true}) {
        const silent_listener l(true);
        expect_forward_gives_up(l, tls);
    }
}

BOOST_AUTO_TEST_CASE(a_forward_peer_that_never_answers_ends_at_the_deadline) {
    for (const bool tls : {false, true}) {
        const silent_listener l(false);
        expect_forward_gives_up(l, tls);
    }
}

BOOST_AUTO_TEST_CASE(a_written_forward_says_so_when_the_answer_never_comes) {
    // The request is written in full (the socket buffer takes it) and the
    // read times out: the caller must learn the peer may have acted on it.
    const silent_listener l(false);
    const auto client = forward_client_for(l, false);
    const auto reply = client.post(ddb::forward_peer{"127.0.0.1", l.port()}, "/x", "body");
    BOOST_TEST(reply.written);
    BOOST_TEST(!reply.answered);
}

BOOST_AUTO_TEST_CASE(a_destination_dial_nothing_answers_ends_at_the_deadline) {
    for (const bool tls : {false, true}) {
        const silent_listener l(true);
        expect_http_post_gives_up(l, tls);
    }
}

BOOST_AUTO_TEST_CASE(a_destination_that_never_answers_ends_at_the_deadline) {
    for (const bool tls : {false, true}) {
        const silent_listener l(false);
        expect_http_post_gives_up(l, tls);
    }
}

BOOST_AUTO_TEST_CASE(a_destination_that_answers_is_heard) {
    answer_once server;
    ddb::kinesis_http_sink_config cfg;
    cfg.tls = false;
    cfg.timeout = 5s;
    const auto answer = ddb::kinesis_destination_detail::http_post(
        cfg, server.host_port(), {{"X-Amz-Target", "Kinesis_20131202.PutRecords"}}, "{}");
    BOOST_REQUIRE(answer.has_value());
    BOOST_TEST(answer->status == 200);
    BOOST_TEST(answer->body == "ok");
    const auto request = server.request();
    BOOST_TEST(request.find("POST / HTTP/1.1") == 0U);
    BOOST_TEST(request.find("X-Amz-Target: Kinesis_20131202.PutRecords") != std::string::npos);
}
