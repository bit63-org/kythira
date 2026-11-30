// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// The SNS module's registration in kythira_node
// (.kiro/specs/sns-compatible-notifications/ task 9).
// kythira_node links this library whole-archive (KYTHIRA_NODE_MODULES), so
// the registrar below runs and KYTHIRA_SERVICES=sns finds the module;
// nothing names it. The topics live in one Raft group of the node's host.

#include "sns_module.hpp"

#include <raft/kythira_node_host.hpp>
#include <raft/module_registry.hpp>

#include <memory>

namespace {

namespace sn = kythira::service_node;

const sn::module_registrar<sn::kythira_node_host> k_sns_registrar("sns", [] {
    return std::make_unique<kythira::sns_node::sns_module<sn::kythira_node_host>>();
});

}  // namespace
