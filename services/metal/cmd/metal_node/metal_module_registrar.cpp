// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// The metal module's registration in kythira_node
// (.kiro/specs/metal-host-lifecycle/ task 4b). kythira_node links this
// library whole-archive (KYTHIRA_NODE_MODULES), so the registrar below runs
// and KYTHIRA_SERVICES=metal finds the module; nothing names it.

#include "metal_module.hpp"

#include <raft/kythira_node_host.hpp>
#include <raft/module_registry.hpp>

#include <memory>

namespace {

namespace sn = kythira::service_node;

const sn::module_registrar<sn::kythira_node_host> k_metal_registrar("metal", [] {
    return std::make_unique<kythira::metal_node::metal_module<sn::kythira_node_host>>(false);
});

}  // namespace
