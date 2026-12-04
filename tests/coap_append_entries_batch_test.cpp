// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

/// @file coap_append_entries_batch_test.cpp
/// @brief Batched AppendEntries over the libcoap backend
///        (`.kiro/specs/multi-raft-message-batching/` task 10, Requirements
///        5.3 and 5.4).
///
/// Three parts, mirroring http_append_entries_batch_test.cpp:
///
///  * **Wire contract.** One real server and client: a batch's members come
///    back in order, through each serializer that can carry a batch (JSON and
///    CBOR); an unregistered handler is "not implemented"; a batch over the
///    member limit is "too large" and never reaches the handler.
///  * **Status mapping.** What the client makes of a 4.04 (an older peer with
///    no resource), a 5.01, a 4.13 and an ordinary error on the batch
///    resource, checked on `coap_detail::map_extension_failure` itself, which
///    all three CoAP backends call. A 4.13 on any other resource is left
///    alone.
///  * **Three hosts.** `multi_raft` over libcoap with batching on: writes
///    commit, AppendEntries travel in batches, and no batch falls back.

#include "test_timeout_scale.hpp"
#define BOOST_TEST_MODULE coap_append_entries_batch_test
#include <boost/test/unit_test.hpp>

#include <raft/coap_exceptions.hpp>
#include <raft/exceptions.hpp>

#if defined(LIBCOAP_AVAILABLE)
#define KYTHIRA_BENCH_HAS_COAP 1
#include "coap_append_entries_batch_cases.hpp"
#include "multi_raft_transport_harness.hpp"

#include <raft/cbor_serializer.hpp>
#include <raft/coap_transport.hpp>
#include <raft/coap_transport_impl.hpp>
#include <raft/console_logger.hpp>
#include <raft/future_default.hpp>
#include <raft/json_serializer.hpp>
#include <raft/serializer_registry.hpp>
#endif

#include <atomic>
#include <chrono>
#include <cstdint>
#include <exception>
#include <string>
#include <tuple>
#include <vector>

#include <raft/process_init.hpp>

namespace {
// folly::Init where Folly is linked (the Timekeeper behind Folly-backed
// future timeouts), nothing otherwise; see raft/process_init.hpp.
struct process_init_fixture {
    kythira::process_init init{const_cast<char*>("coap_append_entries_batch_test")};
};
}  // namespace
BOOST_GLOBAL_FIXTURE(process_init_fixture);

namespace {

template<typename T> auto is_a(const std::exception_ptr& e) -> bool {
    if (!e) {
        return false;
    }
    try {
        std::rethrow_exception(e);
    } catch (const T&) {
        return true;
    } catch (...) {
        return false;
    }
}

// RFC 7252 Section 12.1.2, as the class << 5 | detail byte on the wire.
constexpr std::uint8_t coap_code_bad_request = (4U << 5U) | 0U;
constexpr std::uint8_t coap_code_not_found = (4U << 5U) | 4U;
constexpr std::uint8_t coap_code_too_large = (4U << 5U) | 13U;
constexpr std::uint8_t coap_code_not_implemented = (5U << 5U) | 1U;

constexpr std::string_view batch_path = "/raft/append_entries_batch";

auto mapped(std::exception_ptr e, std::string_view path = batch_path) -> std::exception_ptr {
    return kythira::coap_detail::map_extension_failure(std::move(e), path, std::uint64_t{2});
}

}  // namespace

// ── status mapping (every backend) ───────────────────────────────────────────

BOOST_AUTO_TEST_SUITE(batch_status_mapping)

BOOST_AUTO_TEST_CASE(not_found_is_not_implemented) {
    const auto e = mapped(
        std::make_exception_ptr(kythira::coap_client_error(coap_code_not_found, "4.04 Not Found")));
    BOOST_TEST(is_a<kythira::rpc_not_implemented_exception>(e));
}

BOOST_AUTO_TEST_CASE(no_handler_is_not_implemented) {
    const auto e = mapped(std::make_exception_ptr(
        kythira::coap_server_error(coap_code_not_implemented, "5.01 Not Implemented")));
    BOOST_TEST(is_a<kythira::rpc_not_implemented_exception>(e));
}

BOOST_AUTO_TEST_CASE(too_large_is_payload_too_large) {
    const auto e = mapped(std::make_exception_ptr(
        kythira::coap_client_error(coap_code_too_large, "4.13 Request Entity Too Large")));
    BOOST_TEST(is_a<kythira::rpc_payload_too_large_exception>(e));
}

BOOST_AUTO_TEST_CASE(other_errors_pass_through) {
    const auto e = mapped(std::make_exception_ptr(
        kythira::coap_client_error(coap_code_bad_request, "4.00 Bad Request")));
    BOOST_TEST(is_a<kythira::coap_client_error>(e));
    BOOST_TEST(!is_a<kythira::rpc_not_implemented_exception>(e));
    BOOST_TEST(!is_a<kythira::rpc_payload_too_large_exception>(e));
}

// A 4.13 on a lone AppendEntries is an ordinary error: nothing can resend it
// in smaller pieces.
BOOST_AUTO_TEST_CASE(too_large_elsewhere_is_left_alone) {
    const auto e = mapped(std::make_exception_ptr(kythira::coap_client_error(
                              coap_code_too_large, "4.13 Request Entity Too Large")),
                          "/raft/append_entries");
    BOOST_TEST(is_a<kythira::coap_client_error>(e));
    BOOST_TEST(!is_a<kythira::rpc_payload_too_large_exception>(e));
}

BOOST_AUTO_TEST_SUITE_END()

#if defined(LIBCOAP_AVAILABLE)

namespace {

using data_type = std::vector<std::byte>;
using namespace std::chrono_literals;

template<typename Serializer> struct test_types {
    using serializer_type = Serializer;
    using serializer_registry_type = kythira::single_serializer_registry<Serializer>;
    using rpc_serializer_type = Serializer;
    using metrics_type = kythira::noop_metrics;
    using logger_type = kythira::console_logger;
    using address_type = std::string;
    using port_type = std::uint16_t;
    using executor_type = int;

    template<typename T> using future_template = kythira::future_default<T>;
    template<typename T> using promise_template = kythira::promise_default<T>;
};

using serializers =
    std::tuple<kythira::json_rpc_serializer<data_type>, kythira::cbor_rpc_serializer<data_type>>;

using json_types = test_types<kythira::json_rpc_serializer<data_type>>;
using json_client = kythira::coap_client<json_types>;
using json_server = kythira::coap_server<json_types>;
static_assert(kythira::network_client_with_append_entries_batch<json_client>);
static_assert(kythira::network_server_with_append_entries_batch<json_server>);

namespace cases = kythira::testing::batch_cases;

}  // namespace

BOOST_AUTO_TEST_SUITE(libcoap_wire)

BOOST_TEST_DECORATOR(*boost::unit_test::timeout(kythira::testing::scaled_timeout(30)))
BOOST_AUTO_TEST_CASE_TEMPLATE(members_come_back_in_order, Serializer, serializers) {
    BOOST_TEST_MESSAGE("serializer: " << Serializer{}.name());
    cases::members_come_back_in_order<kythira::coap_client<test_types<Serializer>>,
                                      kythira::coap_server<test_types<Serializer>>>();
}

BOOST_AUTO_TEST_CASE(an_unregistered_handler_is_not_implemented,
                     *boost::unit_test::timeout(kythira::testing::scaled_timeout(30))) {
    cases::an_unregistered_handler_is_not_implemented<json_client, json_server>();
}

BOOST_AUTO_TEST_CASE(too_many_members_is_too_large,
                     *boost::unit_test::timeout(kythira::testing::scaled_timeout(30))) {
    cases::too_many_members_is_too_large<json_client, json_server>();
}

BOOST_AUTO_TEST_SUITE_END()

// ── three hosts with batching on ────────────────────────────────────────────

namespace {

auto batching_options() -> kythira::testing::kv_cluster_options {
    kythira::testing::kv_cluster_options options;
    options._nodes = 3;
    options._groups = 8;
    options._key_count = 1000;
    options._election_timeout_min = 300ms;
    options._election_timeout_max = 600ms;
    options._heartbeat_interval = 50ms;
    options._batching._enabled = true;
    return options;
}

}  // namespace

BOOST_AUTO_TEST_SUITE(multi_raft_over_coap)

BOOST_AUTO_TEST_CASE(libcoap_writes_commit_in_batches,
                     *boost::unit_test::timeout(kythira::testing::scaled_timeout(180))) {
    using transport =
        kythira::testing::coap_transport<kythira::json_rpc_serializer<std::vector<std::byte>>>;
    kythira::testing::kv_cluster<transport> cluster(batching_options());
    BOOST_REQUIRE_MESSAGE(cluster.await_all_leaders(kythira::testing::scaled_deadline(20000)),
                          "no leaders over " << transport::name());
    BOOST_REQUIRE(cluster.host(0).batching_active());

    const auto before = cluster.rpc_counts();
    kythira::testing::operation_tally tally;
    std::size_t committed = 0;
    for (std::uint64_t i = 0; i < 200; ++i) {
        const auto key = kythira::testing::kv_key(i * 5);
        if (cluster.run_command(key, kythira::testing::kv_put(key, "v"),
                                kythira::testing::scaled_deadline(5000), tally)) {
            ++committed;
        }
    }
    const auto window = cluster.rpc_counts() - before;
    BOOST_TEST_MESSAGE(transport::name()
                       << ": " << committed << " writes, " << window._append_entries
                       << " AppendEntries in " << window._append_entries_batches << " batches");
    BOOST_CHECK_GE(committed, 190U);
    BOOST_CHECK_GT(window._append_entries_batches, 0U);
    BOOST_CHECK_GT(window._batched_members, window._append_entries_batches);
    BOOST_CHECK_LT(window.wire_rpcs(), window.total_rpcs());
    std::uint64_t fallbacks = 0;
    for (std::size_t h = 0; h < cluster.host_count(); ++h) {
        fallbacks += cluster.host(h).batcher()->fallbacks();
    }
    BOOST_CHECK_EQUAL(fallbacks, 0U);
}

BOOST_AUTO_TEST_SUITE_END()

#endif  // LIBCOAP_AVAILABLE
