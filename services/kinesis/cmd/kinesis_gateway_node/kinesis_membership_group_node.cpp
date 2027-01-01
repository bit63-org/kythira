// Copyright (c) 2027 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// The layer membership group's host on kythira_node's transport
// (kinesis-independent-layers task 11), in a translation unit of its own.

#include "kinesis_membership_group_impl.hpp"

#include <raft/kythira_node_host.hpp>

namespace kythira::kinesis_node {

template auto make_membership_group<service_node::kythira_node_host>(
    const node_options&, service_node::kythira_node_host&, std::uint64_t,
    service_node::kythira_node_host::view_type) -> std::unique_ptr<membership_group>;

}  // namespace kythira::kinesis_node
