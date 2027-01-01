// Copyright (c) 2027 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file kinesis_membership_group.hpp
/// @brief A voter's replica of the Kinesis layer membership group
///        (.kiro/specs/kinesis-independent-layers/ task 11, Requirement
///        10.1).
///
/// One Raft group whose state machine is core's
/// `layers::layer_membership_state_machine`, held by the data nodes named
/// in `KINESIS_MEMBERSHIP` (`kinesis_membership.hpp` says how the rest
/// reach it). It runs on a `multi_raft` host of its own beside the stream
/// host, on the node's Raft client and listener, with the last group id of
/// the module's space (the stream host's view stops one short of it). Its
/// log is in memory: it holds no data, and a group that lost its state
/// learns the members again from their next announce.
///
/// The host type is instantiated in kinesis_membership_group_node.cpp, so
/// the module's own unit does not grow.

#include "config.hpp"

#include <raft/layer_membership_replica.hpp>
#include <raft/service_module.hpp>

#include <cstdint>
#include <memory>

namespace kythira::kinesis_node {

class membership_group : public layers::layer_membership_replica {
public:
    virtual void start() = 0;
    virtual void stop() = 0;
    /// Drives elections and replication; called from the module's driver
    /// thread.
    virtual void tick() = 0;
};

/// The group's id in the module's space: the last one.
[[nodiscard]] inline auto membership_group_id(const service_node::group_space& space)
    -> std::uint64_t {
    return space.last();
}

/// Builds this node's replica on `node`'s transport, listening on `view`
/// (the one id `membership_group_id`).
template<typename Host>
auto make_membership_group(const node_options& opt, Host& node, std::uint64_t group,
                           typename Host::view_type view) -> std::unique_ptr<membership_group>;

}  // namespace kythira::kinesis_node
