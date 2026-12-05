// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// The blocking HTTPS clients keep their deadline on every step
// (include/raft/beast_deadline.hpp). A synchronous Beast connect,
// handshake, write or read ignores `tcp_stream::expires_after()`, so a
// member forwarding to a peer that had just been restarted under rootless
// Podman (its old address answering nothing) waited out the kernel's SYN
// retries, about 127 s, and a peer that accepted but never answered held
// the read forever. The HSM chaos job in containers failed on binds that
// took 42 s and 137 s against a 7 s forward deadline.
//
// Two listeners stand in for those peers (tests/silent_listener.hpp): one
// whose accept queue is full, so the kernel drops every further SYN and the
// dial hangs, and one that completes the TCP handshake but never reads or
// writes.

#define BOOST_TEST_MODULE hsm_peer_deadline_test
#include <boost/test/unit_test.hpp>

#include "hsm_test_pki.hpp"
#include "silent_listener.hpp"

#include <raft/https_peer_client.hpp>
#include <raft/mtls_https_client.hpp>

#include <chrono>
#include <string>

namespace {

using namespace std::chrono_literals;
using clock_type = std::chrono::steady_clock;

/// The client's deadline, and how long a call may take with it: the
/// deadline plus slack for a loaded runner, far below the minutes a
/// blocking call waited.
constexpr auto k_deadline = 500ms;
constexpr auto k_bound = 4s;

using kythira::testing::silent_listener;

auto elapsed_since(clock_type::time_point start) -> std::chrono::milliseconds {
    return std::chrono::duration_cast<std::chrono::milliseconds>(clock_type::now() - start);
}

/// One mtls::client request to `l`: it must fail, within the bound.
void expect_mtls_gives_up(const silent_listener& l, bool tls,
                          const kythira::hsm::test::test_pki::files& cert,
                          const std::string& ca_path) {
    kythira::mtls::client_config cfg;
    cfg.cert_path = cert.cert;
    cfg.key_path = cert.key;
    cfg.ca_path = ca_path;
    cfg.plaintext = !tls;
    cfg.timeout = k_deadline;
    const kythira::mtls::client client(cfg);
    const auto start = clock_type::now();
    const auto answer = client.request("POST", (tls ? "https://" : "http://") + l.host_port(),
                                       "/v1/peer/propose", "body", "text/plain", "test");
    const auto took = elapsed_since(start);
    BOOST_TEST_INFO("tls=" << tls << " took " << took.count() << " ms");
    BOOST_TEST(!answer.has_value());
    BOOST_TEST(took < k_bound);
}

/// One https_peer::peer_client request to `l`: it must fail, within the
/// bound.
void expect_peer_client_gives_up(const silent_listener& l, bool tls, const std::string& ca_path) {
    kythira::https_peer::peer_client_config cfg;
    cfg._tls = tls;
    cfg._ca_path = ca_path;
    cfg._timeout = k_deadline;
    const kythira::https_peer::peer_client client(cfg);
    const auto start = clock_type::now();
    const auto answer = client.request(l.host_port(), boost::beast::http::verb::get, "/health", {});
    const auto took = elapsed_since(start);
    BOOST_TEST_INFO("tls=" << tls << " took " << took.count() << " ms");
    BOOST_TEST(!answer.has_value());
    BOOST_TEST(took < k_bound);
}

}  // namespace

BOOST_AUTO_TEST_CASE(a_dial_nothing_answers_ends_at_the_deadline) {
    kythira::hsm::test::test_pki pki;
    const auto cert = pki.issue("node-1", "DNS:localhost,IP:127.0.0.1");
    for (const bool tls : {false, true}) {
        const silent_listener l(true);
        expect_mtls_gives_up(l, tls, cert, pki.ca_path());
    }
    for (const bool tls : {false, true}) {
        const silent_listener l(true);
        expect_peer_client_gives_up(l, tls, pki.ca_path());
    }
}

BOOST_AUTO_TEST_CASE(a_peer_that_never_answers_ends_at_the_deadline) {
    kythira::hsm::test::test_pki pki;
    const auto cert = pki.issue("node-1", "DNS:localhost,IP:127.0.0.1");
    for (const bool tls : {false, true}) {
        const silent_listener l(false);
        expect_mtls_gives_up(l, tls, cert, pki.ca_path());  // handshake or read
    }
    for (const bool tls : {false, true}) {
        const silent_listener l(false);
        expect_peer_client_gives_up(l, tls, pki.ca_path());
    }
}
