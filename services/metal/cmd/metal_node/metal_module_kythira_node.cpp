// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// metal_module<kythira_node_host>, instantiated once for
// metal_node and kythira_node (metal_module_factory.hpp).

#include "metal_module_factory.hpp"

#include "metal_module.hpp"

namespace kythira::metal_node {

auto make_metal_module(bool standalone) -> module_ptr {
    return std::make_unique<metal_module<service_node::kythira_node_host>>(standalone);
}

}  // namespace kythira::metal_node
