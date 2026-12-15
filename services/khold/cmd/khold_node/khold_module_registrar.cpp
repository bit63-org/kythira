// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// The khold module's registration in kythira_node (.kiro/specs/
// khold-block-service/ task 13). kythira_node links this library
// whole-archive (KYTHIRA_NODE_MODULES), so the registrar below runs and
// KYTHIRA_SERVICES=khold finds the module; nothing names it.

#include "khold_module_factory.hpp"

#include <raft/kythira_node_host.hpp>
#include <raft/module_registry.hpp>

namespace {

namespace sn = kythira::service_node;

const sn::module_registrar<sn::kythira_node_host> k_khold_registrar("khold", [] {
    return kythira::khold_node::make_khold_module();
});

}  // namespace
