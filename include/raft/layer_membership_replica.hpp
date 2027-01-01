// Copyright (c) 2027 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file layer_membership_replica.hpp
/// @brief A voter's replica of the layer membership group as the capacity
///        loop (layer_capacity_loop.hpp) and a service's routes use it,
///        apart from the loop so a service can hold one without compiling
///        the controller.

#include <raft/layer_membership.hpp>

#include <cstddef>
#include <cstdint>
#include <optional>
#include <vector>

namespace kythira::layers {

/// A voter's replica of the layer membership group, as the loop uses it.
class layer_membership_replica {
public:
    layer_membership_replica() = default;
    layer_membership_replica(const layer_membership_replica&) = delete;
    auto operator=(const layer_membership_replica&) -> layer_membership_replica& = delete;
    layer_membership_replica(layer_membership_replica&&) = delete;
    auto operator=(layer_membership_replica&&) -> layer_membership_replica& = delete;
    virtual ~layer_membership_replica() = default;

    /// The state machine's one-byte answer once the command applied, or
    /// nullopt when this replica cannot commit it (not the leader, no
    /// quorum, timeout). A nullopt write may still commit.
    virtual auto propose(std::vector<std::byte> command)
        -> std::optional<std::vector<std::byte>> = 0;
    /// This replica's member list.
    [[nodiscard]] virtual auto read() -> std::vector<layer_member> = 0;
    /// Whether this replica leads the group now, and its term: the loop's
    /// lease.
    [[nodiscard]] virtual auto leading() -> bool = 0;
    [[nodiscard]] virtual auto term() -> std::uint64_t = 0;
};

}  // namespace kythira::layers
