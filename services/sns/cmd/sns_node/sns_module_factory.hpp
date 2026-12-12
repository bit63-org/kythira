// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0
#pragma once

/// @file sns_module_factory.hpp
/// @brief The SNS module on kythira_node's host, built in one translation
///        unit (sns_module_kythira_node.cpp) for both sns_node and
///        kythira_node.
///
/// sns_node runs the module on service_node::kythira_node_host, the host
/// kythira_node's registrar uses, so main.cpp and sns_module_registrar.cpp
/// each instantiated the whole sns_module before
/// (.kiro/specs/heavy-translation-unit-split/ task 3). Callers include this
/// header instead of sns_module.hpp and get the module through its
/// service_module interface; the per-request path never crosses it.

#include <raft/kythira_node_host.hpp>
#include <raft/service_module.hpp>

#include <memory>

namespace kythira::sns_node {

/// The module, as kythira_node and sns_node's node_runner hold it.
using module_ptr = std::unique_ptr<service_node::service_module<service_node::kythira_node_host>>;

/// `standalone`: sns_node (true) or a kythira_node module (false), as
/// sns_module's constructor takes it.
auto make_sns_module(bool standalone) -> module_ptr;

}  // namespace kythira::sns_node
