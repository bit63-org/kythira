// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

/**
 * Property-Based Test for Duplicate Detection
 *
 * Feature: raft-consensus, Property 19: Duplicate Detection
 * Validates: Requirements 11.4
 *
 * Property: For any client operation with a serial number, if the operation is retried,
 * the system detects the duplicate and returns the cached response without re-executing.
 */

#define BOOST_TEST_MODULE RaftDuplicateDetectionPropertyTest
#include <boost/test/unit_test.hpp>
#include <raft/future_default.hpp>

#include <raft/raft.hpp>
#include "support/raft_bundles.hpp"
#include <raft/test_state_machine.hpp>

#if !defined(KYTHIRA_FUTURE_BACKEND_STDEXEC) && !defined(KYTHIRA_FUTURE_BACKEND_BOOST)
#include <folly/init/Init.h>

#endif
#include <random>
#include <chrono>
#include <thread>
#include <vector>
#include <algorithm>

// Global test fixture to initialize Folly
#if !defined(KYTHIRA_FUTURE_BACKEND_STDEXEC) && !defined(KYTHIRA_FUTURE_BACKEND_BOOST)
struct FollyInitFixture {
    FollyInitFixture() {
        int argc = 1;
        char* argv_data[] = {const_cast<char*>("raft_duplicate_detection_property_test"), nullptr};
        char** argv = argv_data;
        _init = std::make_unique<folly::Init>(&argc, &argv);
    }

    ~FollyInitFixture() = default;

    std::unique_ptr<folly::Init> _init;
};
#endif

#if !defined(KYTHIRA_FUTURE_BACKEND_STDEXEC) && !defined(KYTHIRA_FUTURE_BACKEND_BOOST)
BOOST_GLOBAL_FIXTURE(FollyInitFixture);
#endif

namespace {
constexpr std::size_t property_test_iterations = 10;
constexpr std::chrono::milliseconds election_timeout_min{50};
constexpr std::chrono::milliseconds election_timeout_max{100};

using test_raft_types = kythira::test_bundles::sim_kv;
constexpr std::chrono::milliseconds heartbeat_interval{25};
constexpr std::chrono::milliseconds rpc_timeout{200};
constexpr std::uint64_t test_client_id = 12345;

// Helper function to create a properly formatted PUT command for test_key_value_state_machine
auto create_put_command(const std::string& key, const std::string& value)
    -> std::vector<std::byte> {
    std::vector<std::byte> command;

    // Command type (PUT = 1)
    command.push_back(std::byte{1});

    // Key length (4 bytes)
    std::uint32_t key_length = static_cast<std::uint32_t>(key.size());
    std::size_t offset = command.size();
    command.resize(offset + sizeof(std::uint32_t));
    std::memcpy(command.data() + offset, &key_length, sizeof(std::uint32_t));

    // Key
    offset = command.size();
    command.resize(offset + key.size());
    std::memcpy(command.data() + offset, key.data(), key.size());

    // Value length (4 bytes)
    std::uint32_t value_length = static_cast<std::uint32_t>(value.size());
    offset = command.size();
    command.resize(offset + sizeof(std::uint32_t));
    std::memcpy(command.data() + offset, &value_length, sizeof(std::uint32_t));

    // Value
    offset = command.size();
    command.resize(offset + value.size());
    std::memcpy(command.data() + offset, value.data(), value.size());

    return command;
}
}

BOOST_AUTO_TEST_SUITE(duplicate_detection_property_tests)

/**
 * Property: Duplicate requests return cached response
 *
 * For any client operation with a serial number, if the same serial number
 * is submitted again, the system returns the cached response.
 */
BOOST_AUTO_TEST_CASE(duplicate_requests_return_cached_response) {
    std::random_device rd;
    std::mt19937 rng(rd());

    for (std::size_t iteration = 0; iteration < property_test_iterations; ++iteration) {
        // Create network simulator
        auto simulator = network_simulator::NetworkSimulator<test_raft_types::raft_network_types>{};
        simulator.start();

        // Create single node
        constexpr std::uint64_t node_id = 1;
        auto sim_node = simulator.create_node(std::to_string(node_id));

        // Create configuration
        auto config = kythira::raft_configuration{};
        config._election_timeout_min = election_timeout_min;
        config._election_timeout_max = election_timeout_max;
        config._heartbeat_interval = heartbeat_interval;
        config._rpc_timeout = rpc_timeout;

        auto node = kythira::node<test_raft_types>{{
            .node_id = node_id,
            .network_client =
                test_raft_types::network_client_type{sim_node, test_raft_types::serializer_type{}},
            .network_server =
                test_raft_types::network_server_type{sim_node, test_raft_types::serializer_type{}},
            .persistence = test_raft_types::persistence_engine_type{},
            .logger = test_raft_types::logger_type{kythira::log_level::error},
            .metrics = test_raft_types::metrics_type{},
            .membership = test_raft_types::membership_manager_type{},
            .config = config,
        }};

        node.start();

        // Trigger election to make node a leader
        std::this_thread::sleep_for(election_timeout_max + std::chrono::milliseconds{50});
        node.check_election_timeout();

        // Give time for election to complete
        std::this_thread::sleep_for(std::chrono::milliseconds{100});

        // Verify node became leader
        BOOST_REQUIRE(node.is_leader());

        // Submit a command with serial number 1
        auto command = create_put_command("test_key", "test_value");
        constexpr std::uint64_t serial_number = 1;

        auto first_future =
            node.submit_command_with_session(test_client_id, serial_number, command, rpc_timeout);

        // Wait for first submission to complete
        std::this_thread::sleep_for(std::chrono::milliseconds{50});

        BOOST_REQUIRE(first_future.isReady());
        auto first_response = std::move(first_future).get();

        // Submit the same command with the same serial number (duplicate)
        auto second_future =
            node.submit_command_with_session(test_client_id, serial_number, command, rpc_timeout);

        // Wait for second submission to complete
        std::this_thread::sleep_for(std::chrono::milliseconds{50});

        BOOST_REQUIRE(second_future.isReady());
        auto second_response = std::move(second_future).get();

        // Verify that both responses are identical (cached response)
        BOOST_CHECK_EQUAL(first_response.size(), second_response.size());
        BOOST_CHECK(first_response == second_response);

        node.stop();
    }
}

/**
 * Property: Old serial numbers return cached response
 *
 * For any client that has submitted requests with serial numbers 1..N,
 * resubmitting any request with serial number <= N returns the cached response.
 */
BOOST_AUTO_TEST_CASE(old_serial_numbers_return_cached_response) {
    std::random_device rd;
    std::mt19937 rng(rd());

    for (std::size_t iteration = 0; iteration < property_test_iterations; ++iteration) {
        // Create network simulator
        auto simulator = network_simulator::NetworkSimulator<test_raft_types::raft_network_types>{};
        simulator.start();

        // Create single node
        constexpr std::uint64_t node_id = 1;
        auto sim_node = simulator.create_node(std::to_string(node_id));

        // Create configuration
        auto config = kythira::raft_configuration{};
        config._election_timeout_min = election_timeout_min;
        config._election_timeout_max = election_timeout_max;
        config._heartbeat_interval = heartbeat_interval;
        config._rpc_timeout = rpc_timeout;

        auto node = kythira::node<test_raft_types>{{
            .node_id = node_id,
            .network_client =
                test_raft_types::network_client_type{sim_node, test_raft_types::serializer_type{}},
            .network_server =
                test_raft_types::network_server_type{sim_node, test_raft_types::serializer_type{}},
            .persistence = test_raft_types::persistence_engine_type{},
            .logger = test_raft_types::logger_type{kythira::log_level::error},
            .metrics = test_raft_types::metrics_type{},
            .membership = test_raft_types::membership_manager_type{},
            .config = config,
        }};

        node.start();

        // Trigger election to make node a leader
        std::this_thread::sleep_for(election_timeout_max + std::chrono::milliseconds{50});
        node.check_election_timeout();

        // Give time for election to complete
        std::this_thread::sleep_for(std::chrono::milliseconds{100});

        // Verify node became leader
        BOOST_REQUIRE(node.is_leader());

        // Submit multiple commands with increasing serial numbers
        constexpr std::size_t num_commands = 5;
        auto command = create_put_command("test_key", "test_value");

        for (std::uint64_t serial = 1; serial <= num_commands; ++serial) {
            auto future =
                node.submit_command_with_session(test_client_id, serial, command, rpc_timeout);

            std::this_thread::sleep_for(std::chrono::milliseconds{50});

            BOOST_REQUIRE(future.isReady());
            BOOST_REQUIRE_NO_THROW(std::move(future).get());
        }

        // Now resubmit an old serial number (e.g., serial number 3)
        constexpr std::uint64_t old_serial = 3;
        auto retry_future =
            node.submit_command_with_session(test_client_id, old_serial, command, rpc_timeout);

        std::this_thread::sleep_for(std::chrono::milliseconds{50});

        // Should succeed and return cached response
        BOOST_CHECK(retry_future.isReady());
        BOOST_CHECK_NO_THROW(std::move(retry_future).get());

        node.stop();
    }
}

/**
 * Property: New client sessions start with serial number 1
 *
 * For any new client (one that hasn't submitted requests before),
 * the first serial number must be 1.
 */
BOOST_AUTO_TEST_CASE(new_client_sessions_start_with_serial_one) {
    std::random_device rd;
    std::mt19937 rng(rd());

    for (std::size_t iteration = 0; iteration < property_test_iterations; ++iteration) {
        // Create network simulator
        auto simulator = network_simulator::NetworkSimulator<test_raft_types::raft_network_types>{};
        simulator.start();

        // Create single node
        constexpr std::uint64_t node_id = 1;
        auto sim_node = simulator.create_node(std::to_string(node_id));

        // Create configuration
        auto config = kythira::raft_configuration{};
        config._election_timeout_min = election_timeout_min;
        config._election_timeout_max = election_timeout_max;
        config._heartbeat_interval = heartbeat_interval;
        config._rpc_timeout = rpc_timeout;

        auto node = kythira::node<test_raft_types>{{
            .node_id = node_id,
            .network_client =
                test_raft_types::network_client_type{sim_node, test_raft_types::serializer_type{}},
            .network_server =
                test_raft_types::network_server_type{sim_node, test_raft_types::serializer_type{}},
            .persistence = test_raft_types::persistence_engine_type{},
            .logger = test_raft_types::logger_type{kythira::log_level::error},
            .metrics = test_raft_types::metrics_type{},
            .membership = test_raft_types::membership_manager_type{},
            .config = config,
        }};

        node.start();

        // Trigger election to make node a leader
        std::this_thread::sleep_for(election_timeout_max + std::chrono::milliseconds{50});
        node.check_election_timeout();

        // Give time for election to complete
        std::this_thread::sleep_for(std::chrono::milliseconds{100});

        // Verify node became leader
        BOOST_REQUIRE(node.is_leader());

        // Try to submit with serial number != 1 for a new client
        auto command = create_put_command("test_key", "test_value");
        constexpr std::uint64_t new_client_id = 99999;
        constexpr std::uint64_t invalid_serial = 5;

        auto future =
            node.submit_command_with_session(new_client_id, invalid_serial, command, rpc_timeout);

        std::this_thread::sleep_for(std::chrono::milliseconds{50});

        // Should fail because serial number must start at 1
        BOOST_CHECK(future.isReady());
        BOOST_CHECK_THROW(std::move(future).get(), std::exception);

        // Now try with serial number 1 - should succeed
        auto valid_future =
            node.submit_command_with_session(new_client_id, 1, command, rpc_timeout);

        std::this_thread::sleep_for(std::chrono::milliseconds{50});

        BOOST_CHECK(valid_future.isReady());
        BOOST_CHECK_NO_THROW(std::move(valid_future).get());

        node.stop();
    }
}

/**
 * Property: Serial numbers must be sequential
 *
 * For any client session, serial numbers must increase by exactly 1.
 * Skipping serial numbers should be rejected.
 */
BOOST_AUTO_TEST_CASE(serial_numbers_must_be_sequential) {
    std::random_device rd;
    std::mt19937 rng(rd());

    for (std::size_t iteration = 0; iteration < property_test_iterations; ++iteration) {
        // Create network simulator
        auto simulator = network_simulator::NetworkSimulator<test_raft_types::raft_network_types>{};
        simulator.start();

        // Create single node
        constexpr std::uint64_t node_id = 1;
        auto sim_node = simulator.create_node(std::to_string(node_id));

        // Create configuration
        auto config = kythira::raft_configuration{};
        config._election_timeout_min = election_timeout_min;
        config._election_timeout_max = election_timeout_max;
        config._heartbeat_interval = heartbeat_interval;
        config._rpc_timeout = rpc_timeout;

        auto node = kythira::node<test_raft_types>{{
            .node_id = node_id,
            .network_client =
                test_raft_types::network_client_type{sim_node, test_raft_types::serializer_type{}},
            .network_server =
                test_raft_types::network_server_type{sim_node, test_raft_types::serializer_type{}},
            .persistence = test_raft_types::persistence_engine_type{},
            .logger = test_raft_types::logger_type{kythira::log_level::error},
            .metrics = test_raft_types::metrics_type{},
            .membership = test_raft_types::membership_manager_type{},
            .config = config,
        }};

        node.start();

        // Trigger election to make node a leader
        std::this_thread::sleep_for(election_timeout_max + std::chrono::milliseconds{50});
        node.check_election_timeout();

        // Give time for election to complete
        std::this_thread::sleep_for(std::chrono::milliseconds{100});

        // Verify node became leader
        BOOST_REQUIRE(node.is_leader());

        // Submit command with serial number 1
        auto command = create_put_command("test_key", "test_value");

        auto first_future =
            node.submit_command_with_session(test_client_id, 1, command, rpc_timeout);

        std::this_thread::sleep_for(std::chrono::milliseconds{50});

        BOOST_REQUIRE(first_future.isReady());
        BOOST_REQUIRE_NO_THROW(std::move(first_future).get());

        // Try to skip to serial number 3 (should fail)
        auto skip_future =
            node.submit_command_with_session(test_client_id, 3, command, rpc_timeout);

        std::this_thread::sleep_for(std::chrono::milliseconds{50});

        // Should fail because we skipped serial number 2
        BOOST_CHECK(skip_future.isReady());
        BOOST_CHECK_THROW(std::move(skip_future).get(), std::exception);

        // Now submit with serial number 2 (should succeed)
        auto valid_future =
            node.submit_command_with_session(test_client_id, 2, command, rpc_timeout);

        std::this_thread::sleep_for(std::chrono::milliseconds{50});

        BOOST_CHECK(valid_future.isReady());
        BOOST_CHECK_NO_THROW(std::move(valid_future).get());

        node.stop();
    }
}

/**
 * Property: Different clients have independent sessions
 *
 * For any two different clients, their serial numbers are tracked independently.
 */
BOOST_AUTO_TEST_CASE(different_clients_have_independent_sessions) {
    std::random_device rd;
    std::mt19937 rng(rd());

    for (std::size_t iteration = 0; iteration < property_test_iterations; ++iteration) {
        // Create network simulator
        auto simulator = network_simulator::NetworkSimulator<test_raft_types::raft_network_types>{};
        simulator.start();

        // Create single node
        constexpr std::uint64_t node_id = 1;
        auto sim_node = simulator.create_node(std::to_string(node_id));

        // Create configuration
        auto config = kythira::raft_configuration{};
        config._election_timeout_min = election_timeout_min;
        config._election_timeout_max = election_timeout_max;
        config._heartbeat_interval = heartbeat_interval;
        config._rpc_timeout = rpc_timeout;

        auto node = kythira::node<test_raft_types>{{
            .node_id = node_id,
            .network_client =
                test_raft_types::network_client_type{sim_node, test_raft_types::serializer_type{}},
            .network_server =
                test_raft_types::network_server_type{sim_node, test_raft_types::serializer_type{}},
            .persistence = test_raft_types::persistence_engine_type{},
            .logger = test_raft_types::logger_type{kythira::log_level::error},
            .metrics = test_raft_types::metrics_type{},
            .membership = test_raft_types::membership_manager_type{},
            .config = config,
        }};

        node.start();

        // Trigger election to make node a leader
        std::this_thread::sleep_for(election_timeout_max + std::chrono::milliseconds{50});
        node.check_election_timeout();

        // Give time for election to complete
        std::this_thread::sleep_for(std::chrono::milliseconds{100});

        // Verify node became leader
        BOOST_REQUIRE(node.is_leader());

        // Submit commands from client 1
        constexpr std::uint64_t client_1 = 100;
        constexpr std::uint64_t client_2 = 200;
        auto command = create_put_command("test_key", "test_value");

        // Client 1 submits with serial 1
        auto client1_future1 = node.submit_command_with_session(client_1, 1, command, rpc_timeout);

        std::this_thread::sleep_for(std::chrono::milliseconds{50});

        BOOST_REQUIRE(client1_future1.isReady());
        BOOST_REQUIRE_NO_THROW(std::move(client1_future1).get());

        // Client 2 should also be able to submit with serial 1 (independent session)
        auto client2_future1 = node.submit_command_with_session(client_2, 1, command, rpc_timeout);

        std::this_thread::sleep_for(std::chrono::milliseconds{50});

        BOOST_CHECK(client2_future1.isReady());
        BOOST_CHECK_NO_THROW(std::move(client2_future1).get());

        // Client 1 submits with serial 2
        auto client1_future2 = node.submit_command_with_session(client_1, 2, command, rpc_timeout);

        std::this_thread::sleep_for(std::chrono::milliseconds{50});

        BOOST_CHECK(client1_future2.isReady());
        BOOST_CHECK_NO_THROW(std::move(client1_future2).get());

        // Client 2 submits with serial 2
        auto client2_future2 = node.submit_command_with_session(client_2, 2, command, rpc_timeout);

        std::this_thread::sleep_for(std::chrono::milliseconds{50});

        BOOST_CHECK(client2_future2.isReady());
        BOOST_CHECK_NO_THROW(std::move(client2_future2).get());

        node.stop();
    }
}

/**
 * Property: Retrying with same serial number multiple times returns same response
 *
 * For any client operation, retrying the same serial number multiple times
 * always returns the same cached response.
 */
BOOST_AUTO_TEST_CASE(multiple_retries_return_same_response) {
    std::random_device rd;
    std::mt19937 rng(rd());

    for (std::size_t iteration = 0; iteration < property_test_iterations; ++iteration) {
        // Create network simulator
        auto simulator = network_simulator::NetworkSimulator<test_raft_types::raft_network_types>{};
        simulator.start();

        // Create single node
        constexpr std::uint64_t node_id = 1;
        auto sim_node = simulator.create_node(std::to_string(node_id));

        // Create configuration
        auto config = kythira::raft_configuration{};
        config._election_timeout_min = election_timeout_min;
        config._election_timeout_max = election_timeout_max;
        config._heartbeat_interval = heartbeat_interval;
        config._rpc_timeout = rpc_timeout;

        auto node = kythira::node<test_raft_types>{{
            .node_id = node_id,
            .network_client =
                test_raft_types::network_client_type{sim_node, test_raft_types::serializer_type{}},
            .network_server =
                test_raft_types::network_server_type{sim_node, test_raft_types::serializer_type{}},
            .persistence = test_raft_types::persistence_engine_type{},
            .logger = test_raft_types::logger_type{kythira::log_level::error},
            .metrics = test_raft_types::metrics_type{},
            .membership = test_raft_types::membership_manager_type{},
            .config = config,
        }};

        node.start();

        // Trigger election to make node a leader
        std::this_thread::sleep_for(election_timeout_max + std::chrono::milliseconds{50});
        node.check_election_timeout();

        // Give time for election to complete
        std::this_thread::sleep_for(std::chrono::milliseconds{100});

        // Verify node became leader
        BOOST_REQUIRE(node.is_leader());

        // Submit initial command
        auto command = create_put_command("test_key", "test_value");
        constexpr std::uint64_t serial_number = 1;

        auto first_future =
            node.submit_command_with_session(test_client_id, serial_number, command, rpc_timeout);

        std::this_thread::sleep_for(std::chrono::milliseconds{50});

        BOOST_REQUIRE(first_future.isReady());
        auto first_response = std::move(first_future).get();

        // Retry multiple times with the same serial number
        constexpr std::size_t num_retries = 5;
        for (std::size_t retry = 0; retry < num_retries; ++retry) {
            auto retry_future = node.submit_command_with_session(test_client_id, serial_number,
                                                                 command, rpc_timeout);

            std::this_thread::sleep_for(std::chrono::milliseconds{50});

            BOOST_REQUIRE(retry_future.isReady());
            auto retry_response = std::move(retry_future).get();

            // All retries should return the same response
            BOOST_CHECK_EQUAL(first_response.size(), retry_response.size());
            BOOST_CHECK(first_response == retry_response);
        }

        node.stop();
    }
}

BOOST_AUTO_TEST_SUITE_END()
