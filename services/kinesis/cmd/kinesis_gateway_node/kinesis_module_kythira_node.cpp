// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// kinesis_module<kythira_node_host>, instantiated once for
// kinesis_gateway_node and kythira_node (kinesis_module_factory.hpp).

#include "kinesis_module_factory.hpp"

#include "kinesis_module.hpp"

namespace kythira::kinesis_node {

auto make_kinesis_module(bool standalone) -> module_ptr {
    return std::make_unique<kinesis_module<service_node::kythira_node_host>>(standalone);
}

}  // namespace kythira::kinesis_node
