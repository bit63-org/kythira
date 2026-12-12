// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0
#pragma once

/// @file sqs_module_factory.hpp
/// @brief The SQS module on kythira_node's host, built in one translation
///        unit (sqs_module_kythira_node.cpp) for both sqs_node and
///        kythira_node.
///
/// sqs_node runs the module on service_node::kythira_node_host, the host
/// kythira_node's registrar uses, so main.cpp and sqs_module_registrar.cpp
/// each instantiated the whole sqs_module before
/// (.kiro/specs/heavy-translation-unit-split/ task 3). Callers include this
/// header instead of sqs_module.hpp and get the module through its
/// service_module interface; the per-request path never crosses it.

#include <raft/kythira_node_host.hpp>
#include <raft/service_module.hpp>

#include <memory>

namespace kythira::sqs_node {

/// The module, as kythira_node and sqs_node's node_runner hold it.
using module_ptr = std::unique_ptr<service_node::service_module<service_node::kythira_node_host>>;

/// `standalone`: sqs_node (true) or a kythira_node module (false), as
/// sqs_module's constructor takes it.
auto make_sqs_module(bool standalone) -> module_ptr;

}  // namespace kythira::sqs_node
