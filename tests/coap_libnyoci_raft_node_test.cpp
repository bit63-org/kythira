// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

/// @file coap_libnyoci_raft_node_test.cpp
/// @brief `node<Types>` over the libnyoci CoAP backend: election, replication
///        and TimeoutNow leadership transfer on three loopback nodes
///        (.kiro/specs/coap-transport-multi-raft/ task 7). The cases live in
///        coap_alternate_raft_node_cases.hpp, shared with the cantcoap suite.

#include "test_timeout_scale.hpp"
#define BOOST_TEST_MODULE coap_libnyoci_raft_node_test
#include <boost/test/unit_test.hpp>

// Deliberately NOT raft/coap_transport.hpp: libcoap's and libnyoci's headers
// cannot share a translation unit (see coap_transport_libnyoci_impl.hpp).
#include <raft/coap_transport_libnyoci_impl.hpp>

#include <raft/process_init.hpp>

namespace {
// folly::Init where Folly is linked (the Timekeeper behind Folly-backed
// future timeouts), nothing otherwise; see raft/process_init.hpp.
struct process_init_fixture {
    kythira::process_init init{const_cast<char*>("coap_libnyoci_raft_node_test")};
};
}  // namespace
BOOST_GLOBAL_FIXTURE(process_init_fixture);

#ifdef LIBNYOCI_AVAILABLE

namespace raft_node_cases {

struct backend {
    template<typename Types> using client = kythira::coap_libnyoci_client<Types>;
    template<typename Types> using server = kythira::coap_libnyoci_server<Types>;
};

}  // namespace raft_node_cases

#include "coap_alternate_raft_node_cases.hpp"

#else  // LIBNYOCI_AVAILABLE

BOOST_AUTO_TEST_CASE(test_libnyoci_raft_node_skipped_without_libnyoci) {
    BOOST_TEST_MESSAGE("libnyoci not available; the libnyoci raft node tests are skipped.");
}

#endif  // LIBNYOCI_AVAILABLE
