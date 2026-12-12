// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0
#pragma once

/// @file kinesis_module_factory.hpp
/// @brief The Kinesis module on kythira_node's host, built in one
///        translation unit (kinesis_module_kythira_node.cpp) for both
///        kinesis_gateway_node and kythira_node.
///
/// The daemon's host (node_host over the CBOR wire's Beast client and
/// server, host_node_id) is the same type as service_node::
/// kythira_node_host, so run_host.cpp and kinesis_module_registrar.cpp each
/// instantiated the whole kinesis_module<kythira_node_host> before
/// (.kiro/specs/heavy-translation-unit-split/ task 3). Callers include this
/// header instead of kinesis_module.hpp and get the module through its
/// service_module interface; the per-request path never crosses it.

#include <raft/kythira_node_host.hpp>
#include <raft/service_module.hpp>

#include <memory>

namespace kythira::kinesis_node {

/// The module, as kythira_node and the daemon's node_runner hold it.
using module_ptr = std::unique_ptr<service_node::service_module<service_node::kythira_node_host>>;

/// `standalone`: the daemon (true) or a kythira_node module (false), as
/// kinesis_module's constructor takes it.
auto make_kinesis_module(bool standalone) -> module_ptr;

}  // namespace kythira::kinesis_node
