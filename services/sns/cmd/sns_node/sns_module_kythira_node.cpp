// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// sns_module<kythira_node_host>, instantiated once for
// sns_node and kythira_node (sns_module_factory.hpp).

#include "sns_module_factory.hpp"

#include "sns_module.hpp"

namespace kythira::sns_node {

auto make_sns_module(bool standalone) -> module_ptr {
    return std::make_unique<sns_module<service_node::kythira_node_host>>(standalone);
}

}  // namespace kythira::sns_node
