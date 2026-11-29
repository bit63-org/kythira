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

#define BOOST_TEST_MODULE dynamodb_forward_link_test
#include <boost/test/unit_test.hpp>

#include <kythira/dynamodb/forward_link.hpp>

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <chrono>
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

}  // namespace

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
