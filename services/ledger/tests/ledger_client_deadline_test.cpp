// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// ledger_client's transport (https_transport in ledger_client.hpp) keeps
// its deadline on every step (include/raft/beast_deadline.hpp).
//
// A synchronous Beast connect, handshake, write or read ignores
// `tcp_stream::expires_after()`. A call to a replica restarted at a new
// address under rootless Podman waited out the kernel's SYN retries, about
// 127 s, and a replica that accepted but never answered held the call
// forever, so the client never moved on to the next endpoint. The HSM
// chaos job showed the symptom first (hsm_peer_deadline_test has the
// history).
//
// The two silent listeners of tests/silent_listener.hpp stand in for those
// replicas, over plain HTTP and over TLS. The transport must also say
// whether any of the request was written, which decides whether the client
// may resend it elsewhere.

#define BOOST_TEST_MODULE ledger_client_deadline_test
#include <boost/test/unit_test.hpp>

#include "silent_listener.hpp"

#include <kythira/ledger/ledger_client.hpp>

#include <chrono>
#include <optional>
#include <string>

namespace {

using namespace std::chrono_literals;
using clock_type = std::chrono::steady_clock;
using kythira::testing::silent_listener;

/// The transport's deadline, and how long a call may take with it: the
/// deadline plus slack for a loaded runner, far below the minutes a
/// blocking call waited.
constexpr auto k_deadline = 500ms;
constexpr auto k_bound = 4s;

/// One GET of the ledger list from `l`; the transport error it must throw
/// within the bound, or nothing when it did not throw one.
auto call_gives_up(const silent_listener& l, bool tls)
    -> std::optional<kythira::ledger::ledger_transport_error> {
    kythira::ledger::https_transport_options o;
    o.timeout = k_deadline;
    const auto transport = kythira::ledger::https_transport(o);
    kythira::ledger::api_request req;
    req.method = "GET";
    req.path = "/v1/ledgers";
    const auto start = clock_type::now();
    std::optional<kythira::ledger::ledger_transport_error> error;
    try {
        (void)transport((tls ? "https://" : "http://") + l.host_port(), req);
    } catch (const kythira::ledger::ledger_transport_error& e) {
        error = e;
    }
    const auto took =
        std::chrono::duration_cast<std::chrono::milliseconds>(clock_type::now() - start);
    BOOST_TEST_INFO("tls=" << tls << " took " << took.count() << " ms");
    BOOST_TEST(took < k_bound);
    return error;
}

}  // namespace

BOOST_AUTO_TEST_CASE(a_dial_nothing_answers_ends_at_the_deadline_unsent) {
    for (const bool tls : {false, true}) {
        const silent_listener l(true);
        const auto error = call_gives_up(l, tls);
        BOOST_TEST_INFO("tls=" << tls);
        BOOST_REQUIRE(error.has_value());
        BOOST_TEST(!error->sent());
    }
}

BOOST_AUTO_TEST_CASE(a_handshake_that_never_finishes_ends_at_the_deadline_unsent) {
    const silent_listener l(false);
    const auto error = call_gives_up(l, true);
    BOOST_REQUIRE(error.has_value());
    BOOST_TEST(!error->sent());
}

BOOST_AUTO_TEST_CASE(an_answer_that_never_comes_ends_at_the_deadline_sent) {
    // Over plain HTTP the request is written in full (the socket buffer
    // takes it) before the read times out: the replica may act on it, so
    // the client must not resend it blindly.
    const silent_listener l(false);
    const auto error = call_gives_up(l, false);
    BOOST_REQUIRE(error.has_value());
    BOOST_TEST(error->sent());
}
