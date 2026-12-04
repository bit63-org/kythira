// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// The DynamoDB forward client keeps its deadline (forward_link.hpp): a dial
// to an address nothing answers, and a peer that accepts but never answers,
// both end at the configured timeout, over plain HTTP and TLS. Before, its
// blocking Beast calls ignored the deadline (beast_deadline.hpp), and a data
// node whose change log volume sat on a SIGKILLed segment node waited out
// the kernel's SYN retries in its state machine's apply.
//
// The listeners are hsm_peer_deadline_test's: a full accept queue drops
// SYNs, which needs no root and no unroutable address.
//
// And a forwarded op whose request went out but whose answer was lost
// (forward_op.hpp) is answered with an error when it may change state, so
// it is not run a second time, and left to the caller's retry when it is
// a read (op_wire.hpp's op_mutates, routed ops included).

#define BOOST_TEST_MODULE dynamodb_forward_link_test
#include <boost/test/unit_test.hpp>

#include <kythira/dynamodb/forward_link.hpp>
#include <kythira/dynamodb/forward_op.hpp>

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <array>
#include <chrono>
#include <cstdint>
#include <optional>
#include <string>
#include <thread>
#include <vector>

namespace {

using namespace std::chrono_literals;
using clock_type = std::chrono::steady_clock;
namespace ddb = kythira::dynamodb;

constexpr auto k_deadline = 500ms;
constexpr auto k_bound = 4s;

/// A loopback listener that never accepts. With `fill` its accept queue is
/// full, so a dial gets no SYN-ACK; without, a dial connects and is never
/// answered.
class silent_listener {
public:
    explicit silent_listener(bool fill) : _fd(::socket(AF_INET, SOCK_STREAM, 0)) {
        BOOST_REQUIRE(_fd >= 0);
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = 0;
        BOOST_REQUIRE(::bind(_fd, reinterpret_cast<sockaddr*>(&addr), sizeof addr) == 0);
        BOOST_REQUIRE(::listen(_fd, fill ? 0 : 16) == 0);
        socklen_t len = sizeof addr;
        BOOST_REQUIRE(::getsockname(_fd, reinterpret_cast<sockaddr*>(&addr), &len) == 0);
        _port = ntohs(addr.sin_port);
        if (fill) {
            // A backlog of 0 admits one finished connection; two more dials
            // fill the queue whatever the kernel rounds it to.
            for (int i = 0; i < 3; ++i) {
                const int c = ::socket(AF_INET, SOCK_STREAM, 0);
                BOOST_REQUIRE(c >= 0);
                (void)::fcntl(c, F_SETFL, O_NONBLOCK);
                (void)::connect(c, reinterpret_cast<sockaddr*>(&addr), sizeof addr);
                _fillers.push_back(c);
            }
            std::this_thread::sleep_for(100ms);
        }
    }
    ~silent_listener() {
        for (const int c : _fillers) {
            ::close(c);
        }
        ::close(_fd);
    }
    silent_listener(const silent_listener&) = delete;
    auto operator=(const silent_listener&) -> silent_listener& = delete;
    silent_listener(silent_listener&&) = delete;
    auto operator=(silent_listener&&) -> silent_listener& = delete;

    [[nodiscard]] auto port() const -> std::uint16_t { return _port; }

private:
    int _fd = -1;
    std::uint16_t _port = 0;
    std::vector<int> _fillers;
};

/// One forward_client post to `l`: unanswered, within the bound.
void expect_gives_up(const silent_listener& l, bool tls) {
    const ddb::forward_client client(
        ddb::forward_client_config{.secret = "forward-deadline-test-secret",
                                   .tls = tls,
                                   .ca_path = {},
                                   .timeout = k_deadline},
        {});
    const auto start = clock_type::now();
    const auto reply = client.post(ddb::forward_peer{"127.0.0.1", l.port()},
                                   "/_kythira/dynamodb/v1/volume", "body");
    const auto took =
        std::chrono::duration_cast<std::chrono::milliseconds>(clock_type::now() - start);
    BOOST_TEST_INFO("tls=" << tls << " took " << took.count() << " ms");
    BOOST_TEST(!reply.answered);
    BOOST_TEST(took < k_bound);
}

namespace wire = ddb::raft_backend_detail;

/// One accepted connection on a loopback port: the request is read whole,
/// then `answer` is written (none: the connection is closed unanswered).
class one_shot_peer {
public:
    explicit one_shot_peer(std::optional<std::string> answer)
        : _fd(::socket(AF_INET, SOCK_STREAM, 0)) {
        BOOST_REQUIRE(_fd >= 0);
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        BOOST_REQUIRE(::bind(_fd, reinterpret_cast<sockaddr*>(&addr), sizeof addr) == 0);
        BOOST_REQUIRE(::listen(_fd, 4) == 0);
        socklen_t len = sizeof addr;
        BOOST_REQUIRE(::getsockname(_fd, reinterpret_cast<sockaddr*>(&addr), &len) == 0);
        _port = ntohs(addr.sin_port);
        _thread = std::thread([this, answer = std::move(answer)] {
            const int c = ::accept(_fd, nullptr, nullptr);
            if (c < 0) {
                return;
            }
            read_request(c);
            if (answer) {
                (void)::send(c, answer->data(), answer->size(), MSG_NOSIGNAL);
            }
            ::close(c);
        });
    }
    ~one_shot_peer() {
        ::shutdown(_fd, SHUT_RDWR);
        _thread.join();
        ::close(_fd);
    }
    one_shot_peer(const one_shot_peer&) = delete;
    auto operator=(const one_shot_peer&) -> one_shot_peer& = delete;
    one_shot_peer(one_shot_peer&&) = delete;
    auto operator=(one_shot_peer&&) -> one_shot_peer& = delete;

    [[nodiscard]] auto peer() const -> ddb::forward_peer {
        return ddb::forward_peer{"127.0.0.1", _port};
    }

private:
    /// Reads the headers and Content-Length bytes of body.
    static void read_request(int c) {
        std::string in;
        std::array<char, 4096> buf{};
        std::size_t want = std::string::npos;
        while (want == std::string::npos || in.size() < want) {
            const auto n = ::recv(c, buf.data(), buf.size(), 0);
            if (n <= 0) {
                return;
            }
            in.append(buf.data(), static_cast<std::size_t>(n));
            const auto end = in.find("\r\n\r\n");
            if (want == std::string::npos && end != std::string::npos) {
                std::size_t body = 0;
                for (const auto* name : {"Content-Length: ", "content-length: "}) {
                    const auto at = in.find(name);
                    if (at != std::string::npos && at < end) {
                        body = std::stoul(in.substr(at + std::string_view(name).size()));
                    }
                }
                want = end + 4 + body;
            }
        }
    }

    int _fd = -1;
    std::uint16_t _port = 0;
    std::thread _thread;
};

auto client() -> ddb::forward_client {
    return ddb::forward_client(
        ddb::forward_client_config{
            .secret = "forward-op-test-secret", .tls = false, .ca_path = {}, .timeout = 2s},
        {});
}

/// The route fields `routed_op` reads.
struct fake_route {
    std::uint64_t _group_id = 7;
    struct {
        std::uint64_t _version = 3;
        std::uint64_t _conf_version = 2;
    } _epoch;
};

auto op(wire::op_tag tag) -> std::string {
    return std::string(1, static_cast<char>(tag)) + "payload";
}

auto is_error(const std::optional<std::string>& answer) -> bool {
    return answer && !answer->empty() &&
           static_cast<wire::answer_tag>((*answer)[0]) == wire::answer_tag::error;
}

}  // namespace

BOOST_AUTO_TEST_CASE(reads_are_safe_to_run_again_and_writes_are_not) {
    using wire::op_tag;
    for (const auto t :
         {op_tag::read, op_tag::page, op_tag::describe, op_tag::list, op_tag::pending,
          op_tag::segment, op_tag::segment_info, op_tag::shards, op_tag::changes, op_tag::routes}) {
        BOOST_TEST_INFO("tag " << static_cast<int>(t));
        BOOST_TEST(!wire::op_mutates(op(t)));
        BOOST_TEST(!wire::lost_answer(op(t)).has_value());
    }
    for (const auto t : {op_tag::catalog, op_tag::write, op_tag::drop, op_tag::txn, op_tag::isolate,
                         op_tag::shrink}) {
        BOOST_TEST_INFO("tag " << static_cast<int>(t));
        BOOST_TEST(wire::op_mutates(op(t)));
        BOOST_TEST(is_error(wire::lost_answer(op(t))));
    }
    BOOST_TEST(wire::op_mutates(""));
    BOOST_TEST(wire::op_mutates(std::string(1, '\x7f')));
}

BOOST_AUTO_TEST_CASE(a_routed_op_mutates_as_the_op_it_carries) {
    const fake_route r;
    BOOST_TEST(!wire::op_mutates(wire::routed_op(r, "k", op(wire::op_tag::read))));
    BOOST_TEST(wire::op_mutates(wire::routed_op(r, "k", op(wire::op_tag::write))));
    BOOST_TEST(!wire::op_mutates(
        wire::routed_op(r, "k", wire::routed_op(r, "k", op(wire::op_tag::page)))));
    BOOST_TEST(
        wire::op_mutates(wire::routed_op(r, "k", wire::routed_op(r, "k", op(wire::op_tag::txn)))));
    // Cut short, it cannot be read: counted as a write.
    auto cut = wire::routed_op(r, "k", op(wire::op_tag::read));
    cut.resize(cut.size() - 3);
    BOOST_TEST(wire::op_mutates(cut));
}

BOOST_AUTO_TEST_CASE(a_lost_answer_to_a_write_is_an_error_and_to_a_read_a_retry) {
    {
        const one_shot_peer p(std::nullopt);
        BOOST_TEST(is_error(ddb::forward_op(client(), p.peer(), op(wire::op_tag::write))));
    }
    {
        const one_shot_peer p(std::nullopt);
        BOOST_TEST(!ddb::forward_op(client(), p.peer(), op(wire::op_tag::read)).has_value());
    }
}

BOOST_AUTO_TEST_CASE(an_unsent_op_is_retried_and_an_answer_passed_through) {
    // Nobody listens: never written, so even a write is safe to retry.
    std::uint16_t closed = 0;
    {
        const one_shot_peer p(std::nullopt);
        closed = p.peer().port;
    }
    BOOST_TEST(
        !ddb::forward_op(client(), ddb::forward_peer{"127.0.0.1", closed}, op(wire::op_tag::write))
             .has_value());
    BOOST_TEST(!ddb::forward_op(client(), std::nullopt, op(wire::op_tag::write)).has_value());

    const one_shot_peer p("HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nabc");
    const auto answer = ddb::forward_op(client(), p.peer(), op(wire::op_tag::write));
    BOOST_REQUIRE(answer.has_value());
    BOOST_TEST(*answer == "abc");
}

BOOST_AUTO_TEST_CASE(a_dial_nothing_answers_ends_at_the_deadline) {
    for (const bool tls : {false, true}) {
        const silent_listener l(true);
        expect_gives_up(l, tls);
    }
}

BOOST_AUTO_TEST_CASE(a_peer_that_never_answers_ends_at_the_deadline) {
    for (const bool tls : {false, true}) {
        const silent_listener l(false);
        expect_gives_up(l, tls);  // the read, or the TLS handshake
    }
}
