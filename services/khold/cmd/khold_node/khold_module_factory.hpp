// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// The khold module for kythira_node_host, compiled once
// (khold_module_kythira_node.cpp) and linked by both kythira_node's
// registrar and khold_node, which only call make_khold_module().

#include <raft/kythira_node_host.hpp>
#include <raft/service_module.hpp>

#include <memory>

namespace kythira::khold_node {

using module_ptr = std::unique_ptr<
    kythira::service_node::service_module<kythira::service_node::kythira_node_host>>;

[[nodiscard]] auto make_khold_module() -> module_ptr;

}  // namespace kythira::khold_node
