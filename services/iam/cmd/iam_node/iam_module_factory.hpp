// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0
#pragma once

/// @file iam_module_factory.hpp
/// @brief The IAM module on kythira_node's host, built in one translation
///        unit (iam_module_kythira_node.cpp) for both iam_node and
///        kythira_node.
///
/// iam_node's host (node_host over iam_raft_stack's Beast client and
/// server, host_node_id) is the same type as service_node::
/// kythira_node_host, so main.cpp and iam_module_registrar.cpp each
/// instantiated the whole iam_module<kythira_node_host> before: about 375 s
/// of a cold clang++-18 compile apiece
/// (.kiro/specs/heavy-translation-unit-split/ task 3). Callers include
/// this header instead of iam_module.hpp and get the module through its
/// service_module interface; the per-request path never crosses it.

#include "config.hpp"

#include <kythira/iam/iam_state_machine.hpp>

#include <raft/host_node_id.hpp>
#include <raft/kythira_node_host.hpp>
#include <raft/service_module.hpp>

#include <functional>
#include <memory>
#include <string>

namespace iam_node {

/// What iam_node does when the leader is about to dial a registered
/// replica (trust its certificate); iam_module::replica_fn.
using replica_fn =
    std::function<void(const kythira::host_node_id&, const kythira::iam::replica_record&)>;

/// The module, as kythira_node and iam_node's node_runner hold it.
using module_ptr = std::unique_ptr<
    kythira::service_node::service_module<kythira::service_node::kythira_node_host>>;

/// In kythira_node: the settings come from the environment (`configure`).
auto make_iam_module() -> module_ptr;

/// iam_node: the settings and passphrase main() read from its flags.
auto make_iam_module(config cfg, std::string passphrase, replica_fn on_replica) -> module_ptr;

}  // namespace iam_node
