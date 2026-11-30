// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

/// @file coap_cantcoap_append_entries_batch_test.cpp
/// @brief Batched AppendEntries over the cantcoap backend
///        (`.kiro/specs/multi-raft-message-batching/` task 10, Requirements
///        5.3 and 5.4).
///
/// The wire contract every CoAP backend shares, from
/// coap_append_entries_batch_cases.hpp: members in order, 5.01 as "not
/// implemented", and 4.13 over the member limit as "too large". The status
/// mapping and the three-host cluster run once, in
/// coap_append_entries_batch_test.cpp against libcoap.

#include "test_timeout_scale.hpp"
#define BOOST_TEST_MODULE coap_cantcoap_append_entries_batch_test
#include <boost/test/unit_test.hpp>

#include "coap_append_entries_batch_cases.hpp"

#include <raft/console_logger.hpp>
#include <raft/coap_transport_cantcoap_impl.hpp>
#include <raft/future_default.hpp>
#include <raft/json_serializer.hpp>
#include <raft/serializer_registry.hpp>

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include <raft/process_init.hpp>

namespace {
// folly::Init where Folly is linked (the Timekeeper behind Folly-backed
// future timeouts), nothing otherwise; see raft/process_init.hpp.
struct process_init_fixture {
    kythira::process_init init{const_cast<char*>("coap_cantcoap_append_entries_batch_test")};
};
}  // namespace
BOOST_GLOBAL_FIXTURE(process_init_fixture);

namespace {

using test_serializer = kythira::json_rpc_serializer<std::vector<std::byte>>;

struct test_types {
    using serializer_type = test_serializer;
    using serializer_registry_type = kythira::single_serializer_registry<test_serializer>;
    using rpc_serializer_type = test_serializer;
    using metrics_type = kythira::noop_metrics;
    using logger_type = kythira::console_logger;
    using address_type = std::string;
    using port_type = std::uint16_t;
    using executor_type = int;

    template<typename T> using future_template = kythira::future_default<T>;
    template<typename T> using promise_template = kythira::promise_default<T>;
};

using test_client = kythira::coap_cantcoap_client<test_types>;
using test_server = kythira::coap_cantcoap_server<test_types>;
static_assert(kythira::network_client_with_append_entries_batch<test_client>);
static_assert(kythira::network_server_with_append_entries_batch<test_server>);

namespace cases = kythira::testing::batch_cases;

}  // namespace

BOOST_AUTO_TEST_SUITE(cantcoap_wire)

#ifdef CANTCOAP_AVAILABLE

BOOST_AUTO_TEST_CASE(members_come_back_in_order,
                     *boost::unit_test::timeout(kythira::testing::scaled_timeout(30))) {
    cases::members_come_back_in_order<test_client, test_server>();
}

BOOST_AUTO_TEST_CASE(an_unregistered_handler_is_not_implemented,
                     *boost::unit_test::timeout(kythira::testing::scaled_timeout(30))) {
    cases::an_unregistered_handler_is_not_implemented<test_client, test_server>();
}

BOOST_AUTO_TEST_CASE(too_many_members_is_too_large,
                     *boost::unit_test::timeout(kythira::testing::scaled_timeout(30))) {
    cases::too_many_members_is_too_large<test_client, test_server>();
}

#else

BOOST_AUTO_TEST_CASE(skipped_without_cantcoap) {
    BOOST_TEST_MESSAGE("cantcoap not available; the batch wire cases are skipped");
}

#endif  // CANTCOAP_AVAILABLE

BOOST_AUTO_TEST_SUITE_END()
