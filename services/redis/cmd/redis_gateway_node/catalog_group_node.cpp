// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// The Redis catalog group's host on kythira_node's transport
// (redis-general-data-types task 23), in a translation unit of its own.

#include "redis_catalog_node_impl.hpp"

#include <raft/kythira_node_host.hpp>

namespace kythira::redis_node {

template auto make_catalog_group<service_node::kythira_node_host>(
    const node_options&, service_node::kythira_node_host&, std::uint64_t,
    service_node::kythira_node_host::view_type, bool, catalog_lookup)
    -> std::shared_ptr<redis_catalog::catalog_group>;

}  // namespace kythira::redis_node
