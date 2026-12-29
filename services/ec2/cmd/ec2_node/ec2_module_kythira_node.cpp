// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// ec2_module<kythira_node_host>, instantiated once for ec2_node and
// ec2_module_test (ec2_module.hpp's extern template).

#include "ec2_module.hpp"

namespace kythira::ec2_node {

template class ec2_module<service_node::kythira_node_host>;

}  // namespace kythira::ec2_node
