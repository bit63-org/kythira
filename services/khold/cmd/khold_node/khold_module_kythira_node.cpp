// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// khold_module<kythira_node_host>, instantiated once for khold_node and
// kythira_node (khold_module_factory.hpp).

#include "khold_module_factory.hpp"

#include "khold_module.hpp"

namespace kythira::khold_node {

auto make_khold_module() -> module_ptr {
    return std::make_unique<khold_module<service_node::kythira_node_host>>();
}

}  // namespace kythira::khold_node
