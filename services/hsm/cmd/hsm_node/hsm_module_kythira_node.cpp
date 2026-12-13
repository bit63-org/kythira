// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// hsm_module<kythira_node_host>, instantiated once for hsm_node and
// kythira_node (hsm_module_factory.hpp).

#include "hsm_module_factory.hpp"

#include "hsm_module.hpp"

namespace kythira::hsm_node {

auto make_hsm_module() -> module_ptr {
    return std::make_unique<hsm_module<service_node::kythira_node_host>>();
}

}  // namespace kythira::hsm_node
