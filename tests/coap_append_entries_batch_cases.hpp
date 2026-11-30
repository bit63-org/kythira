// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file coap_append_entries_batch_cases.hpp
/// @brief The batched AppendEntries wire contract, written once for the three
///        CoAP backends (`.kiro/specs/multi-raft-message-batching/` task 10).
///
/// Each backend's test calls these with its own client and server types; the
/// backends link in separate binaries because libnyoci and libcoap define the
/// same symbol (root CMakeLists.txt, LIBNYOCI_FOUND block). Every case starts
/// one server on an ephemeral port and a client that knows it as node 2.

#include "test_timeout_scale.hpp"

#include <boost/test/unit_test.hpp>

#include <raft/coap_transport_config.hpp>
#include <raft/exceptions.hpp>
#include <raft/metrics.hpp>
#include <raft/types.hpp>

#include <atomic>
#include <cstdint>
#include <exception>
#include <memory>
#include <optional>
#include <string>
#include <tuple>
#include <unordered_map>
#include <variant>

namespace kythira::testing::batch_cases {

using ae_request = kythira::append_entries_request<>;
using ae_response = kythira::append_entries_response<>;
using batch_request = kythira::append_entries_batch_request<ae_request>;
using batch_response = kythira::append_entries_batch_response<ae_response>;

inline auto append_for(std::uint64_t group, std::uint64_t term) -> ae_request {
    return ae_request{._term = term,
                      ._leader_id = 1,
                      ._prev_log_index = 0,
                      ._prev_log_term = 0,
                      ._entries = {},
                      ._leader_commit = 0,
                      ._group_id = group};
}

/// `n` members for groups 10, 11, ... at terms 3, 4, ...
inline auto batch_of(std::size_t n) -> batch_request {
    batch_request batch;
    for (std::size_t i = 0; i < n; ++i) {
        batch._members.push_back(append_for(10 + i, 3 + i));
    }
    return batch;
}

/// Answers every member as a success echoing its term and group.
inline auto echo(const batch_request& batch) -> batch_response {
    batch_response out;
    for (const auto& m : batch.members()) {
        out._members.emplace_back(ae_response{._term = m.term(),
                                              ._success = true,
                                              ._conflict_index = std::nullopt,
                                              ._conflict_term = std::nullopt,
                                              ._group_id = m.group_id()});
    }
    return out;
}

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

/// The exception a settled future failed with, or nullptr if it succeeded or
/// never settled.
template<typename Future> auto failure_of(Future future) -> std::exception_ptr {
    if (!future.wait(scaled_deadline(10000))) {
        return nullptr;
    }
    try {
        std::ignore = std::move(future).get();
    } catch (...) {
        return std::current_exception();
    }
    return nullptr;
}

/// One server on an ephemeral port, and a client that knows it as node 2.
template<typename Client, typename Server> struct one_server {
    explicit one_server(kythira::coap_server_config cfg = {})
        : server("127.0.0.1", 0, std::move(cfg), kythira::noop_metrics{}) {}

    auto start() -> void {
        server.start();
        client = std::make_unique<Client>(
            std::unordered_map<std::uint64_t, std::string>{
                {2, "coap://127.0.0.1:" + std::to_string(server.bound_port())}},
            kythira::coap_client_config{}, kythira::noop_metrics{});
    }

    ~one_server() {
        client.reset();
        server.stop();
    }

    one_server(const one_server&) = delete;
    auto operator=(const one_server&) -> one_server& = delete;

    Server server;
    std::unique_ptr<Client> client;
};

/// Members come back in the request's order, a member error included.
template<typename Client, typename Server> auto members_come_back_in_order() -> void {
    one_server<Client, Server> s;
    s.server.register_append_entries_batch_handler([](const batch_request& batch) {
        batch_response out = echo(batch);
        out._members[1] = kythira::batch_member_error{
            ._kind = kythira::batch_member_error::kind_type::handler_failed, ._message = "nope"};
        return out;
    });
    s.start();
    auto future = s.client->send_append_entries_batch(2, batch_of(3), scaled_deadline(5000));
    BOOST_REQUIRE(future.wait(scaled_deadline(10000)));
    const auto out = std::move(future).get();
    BOOST_REQUIRE_EQUAL(out._members.size(), 3U);
    BOOST_TEST(std::get<0>(out._members[0]).group_id() == 10U);
    BOOST_TEST(std::get<0>(out._members[0]).term() == 3U);
    BOOST_TEST(std::get<1>(out._members[1]).message() == "nope");
    BOOST_TEST(std::get<0>(out._members[2]).group_id() == 12U);
    BOOST_TEST(std::get<0>(out._members[2]).term() == 5U);
}

/// Requirement 4.1's trigger, from a peer that has the resource but no
/// handler: 5.01, which the client reports as "not implemented".
template<typename Client, typename Server>
auto an_unregistered_handler_is_not_implemented() -> void {
    one_server<Client, Server> s;
    s.start();
    const auto error =
        failure_of(s.client->send_append_entries_batch(2, batch_of(1), scaled_deadline(5000)));
    BOOST_TEST(is_a<kythira::rpc_not_implemented_exception>(error));
}

/// Requirement 5.4: over the member limit is "too large", not "not
/// implemented", no member reaches the handler, and at the limit is fine.
template<typename Client, typename Server> auto too_many_members_is_too_large() -> void {
    kythira::coap_server_config cfg;
    cfg.max_append_entries_batch_members = 2;
    one_server<Client, Server> s(cfg);
    std::atomic<bool> called{false};
    s.server.register_append_entries_batch_handler([&](const batch_request& batch) {
        called = true;
        return echo(batch);
    });
    s.start();
    const auto over =
        failure_of(s.client->send_append_entries_batch(2, batch_of(3), scaled_deadline(5000)));
    BOOST_TEST(is_a<kythira::rpc_payload_too_large_exception>(over));
    BOOST_TEST(!called.load());

    auto at_limit = s.client->send_append_entries_batch(2, batch_of(2), scaled_deadline(5000));
    BOOST_REQUIRE(at_limit.wait(scaled_deadline(10000)));
    BOOST_TEST(std::move(at_limit).get()._members.size() == 2U);
    BOOST_TEST(called.load());
}

}  // namespace kythira::testing::batch_cases
