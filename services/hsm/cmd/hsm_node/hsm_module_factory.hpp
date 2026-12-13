// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file hsm_module_factory.hpp
/// @brief The HSM module on kythira_node's host, built in one translation
///        unit (hsm_module_kythira_node.cpp) for both hsm_node and
///        kythira_node.
///
/// hsm_node's catalog and the kythira_node registrar both hold
/// hsm_module<service_node::kythira_node_host>, so main.cpp and
/// hsm_module_registrar.cpp each instantiated the whole module before:
/// about 280 s of a cold clang++-18 compile apiece
/// (.kiro/specs/shared-raft-instantiations/ task 5, the pattern of
/// heavy-translation-unit-split task 3). Callers include this header
/// instead of hsm_module.hpp and get the module through its
/// service_module interface.

#include "hsm_config.hpp"

#include <raft/kythira_node_host.hpp>
#include <raft/service_module.hpp>

#include <memory>

namespace kythira::hsm_node {

/// The module, as kythira_node's catalog holds it.
using module_ptr = std::unique_ptr<
    kythira::service_node::service_module<kythira::service_node::kythira_node_host>>;

/// A new HSM module; its settings come from the environment (`configure`).
auto make_hsm_module() -> module_ptr;

}  // namespace kythira::hsm_node
