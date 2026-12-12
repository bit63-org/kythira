// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// Canonical Raft type bundles for tests, each instantiated once in
// kythira_test_raft_instantiations instead of in every test that uses it
// (.kiro/specs/shared-raft-instantiations/). A test that names a bundle
// here links that library.

#include <raft/future_default.hpp>
#include <raft/raft.hpp>
#include <raft/test_state_machine.hpp>

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace kythira::test_bundles {

/// Simulator network, JSON-RPC serializer, in-memory persistence, console
/// logger, no-op metrics, test key-value state machine. Member for member
/// the bundle that 15 raft tests defined as their own `test_raft_types`
/// and that tests/chaos/chaos_test_types.hpp calls `chaos_raft_types`.
struct sim_kv {
    // Future types
    using future_type = kythira::future_default<std::vector<std::byte>>;
    using promise_type = kythira::promise_default<std::vector<std::byte>>;
    using try_type = kythira::try_default<std::vector<std::byte>>;

    // Basic data types
    using node_id_type = std::uint64_t;
    using term_id_type = std::uint64_t;
    using log_index_type = std::uint64_t;

    // Serializer and data types
    using serialized_data_type = std::vector<std::byte>;
    using serializer_type = kythira::json_rpc_serializer<serialized_data_type>;

    // Network types
    using raft_network_types = kythira::raft_simulator_network_types<std::string>;
    using network_client_type =
        kythira::simulator_network_client<raft_network_types, serializer_type,
                                          serialized_data_type>;
    using network_server_type =
        kythira::simulator_network_server<raft_network_types, serializer_type,
                                          serialized_data_type>;

    // Component types
    using persistence_engine_type =
        kythira::memory_persistence_engine<node_id_type, term_id_type, log_index_type>;
    using logger_type = kythira::console_logger;
    using metrics_type = kythira::noop_metrics;
    using membership_manager_type = kythira::default_membership_manager<node_id_type>;
    using state_machine_type = kythira::test_key_value_state_machine<log_index_type>;

    // Configuration type
    using configuration_type = kythira::raft_configuration;

    // Type aliases for commonly used compound types
    using log_entry_type = kythira::log_entry<term_id_type, log_index_type>;
    using cluster_configuration_type = kythira::cluster_configuration<node_id_type>;
    using snapshot_type = kythira::snapshot<node_id_type, term_id_type, log_index_type>;

    // RPC message types
    using request_vote_request_type =
        kythira::request_vote_request<node_id_type, term_id_type, log_index_type>;
    using request_vote_response_type = kythira::request_vote_response<term_id_type>;
    using append_entries_request_type =
        kythira::append_entries_request<node_id_type, term_id_type, log_index_type, log_entry_type>;
    using append_entries_response_type =
        kythira::append_entries_response<term_id_type, log_index_type>;
    using install_snapshot_request_type =
        kythira::install_snapshot_request<node_id_type, term_id_type, log_index_type>;
    using install_snapshot_response_type = kythira::install_snapshot_response<term_id_type>;
};

}  // namespace kythira::test_bundles

extern template class kythira::node<kythira::test_bundles::sim_kv>;
