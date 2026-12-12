// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// Canonical multi_raft test bundles, with an extern template declaration so
// that a test including this header links the one instantiation of the
// per-group node<> in kythira_test_raft_instantiations instead of compiling
// it itself (.kiro/specs/shared-raft-instantiations/
// task 4). Include it after <raft/multi_raft_impl.hpp> and before any
// code that uses the host type.

#include "../multi_raft_test_fabric.hpp"

#include <raft/console_logger.hpp>
#include <raft/future_default.hpp>
#include <raft/metrics.hpp>
#include <raft/multi_raft_impl.hpp>
#include <raft/persistence.hpp>
#include <raft/test_state_machine.hpp>

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace kythira::test_bundles {

/// The in-process test fabric (kythira::testing::fabric_client/server),
/// JSON-RPC serializer, in-memory persistence, console logger, no-op
/// metrics and the test key-value state machine, with group-scoped RPC
/// messages. Thirteen multi_raft tests defined this bundle word for word
/// as their `host_types`.
struct fabric_kv {
    using future_type = kythira::future_default<std::vector<std::byte>>;
    using promise_type = kythira::promise_default<std::vector<std::byte>>;
    using try_type = kythira::try_default<std::vector<std::byte>>;

    using node_id_type = std::uint64_t;
    using term_id_type = std::uint64_t;
    using log_index_type = std::uint64_t;
    using group_id_type = std::uint64_t;

    using serialized_data_type = std::vector<std::byte>;
    using serializer_type = kythira::json_rpc_serializer<serialized_data_type>;

    using network_client_type = kythira::testing::fabric_client;
    using network_server_type = kythira::testing::fabric_server;

    using persistence_engine_type =
        kythira::memory_persistence_engine<node_id_type, term_id_type, log_index_type>;
    using logger_type = kythira::console_logger;
    using metrics_type = kythira::noop_metrics;
    using membership_manager_type = kythira::default_membership_manager<node_id_type>;
    using state_machine_type = kythira::test_key_value_state_machine<log_index_type>;

    using configuration_type = kythira::raft_configuration;

    using log_entry_type = kythira::log_entry<term_id_type, log_index_type>;
    using cluster_configuration_type = kythira::cluster_configuration<node_id_type>;
    using snapshot_type = kythira::snapshot<node_id_type, term_id_type, log_index_type>;

    using request_vote_request_type =
        kythira::request_vote_request<node_id_type, term_id_type, log_index_type, group_id_type>;
    using request_vote_response_type = kythira::request_vote_response<term_id_type, group_id_type>;
    using append_entries_request_type =
        kythira::append_entries_request<node_id_type, term_id_type, log_index_type, log_entry_type,
                                        group_id_type>;
    using append_entries_response_type =
        kythira::append_entries_response<term_id_type, log_index_type, group_id_type>;
    using install_snapshot_request_type =
        kythira::install_snapshot_request<node_id_type, term_id_type, log_index_type,
                                          group_id_type>;
    using install_snapshot_response_type =
        kythira::install_snapshot_response<term_id_type, group_id_type>;
};

/// multi_raft over fabric_kv with string keys and 64-bit group ids.
using fabric_kv_host = kythira::multi_raft<fabric_kv, std::string, std::uint64_t>;

}  // namespace kythira::test_bundles

extern template class kythira::node<kythira::test_bundles::fabric_kv_host::group_types>;
