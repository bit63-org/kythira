// Copyright (c) 2027 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file kinesis_layer_capacity.hpp
/// @brief The elastic capacity loop over one stateless Kinesis layer
///        (.kiro/specs/kinesis-independent-layers/ task 12, Requirements
///        10.4 and 10.5): core's `layers::layer_capacity_loop` over the
///        Docker quorum manager, run on every membership voter and acting
///        only on the group's leader.
///
/// The controller and the quorum manager are instantiated in
/// kinesis_layer_capacity_docker.cpp, so the module's unit does not grow.

#include "config.hpp"
#include "kinesis_membership_group.hpp"

#include <memory>

namespace kythira::kinesis_node {

class layer_capacity_runner {
public:
    layer_capacity_runner() = default;
    layer_capacity_runner(const layer_capacity_runner&) = delete;
    auto operator=(const layer_capacity_runner&) -> layer_capacity_runner& = delete;
    layer_capacity_runner(layer_capacity_runner&&) = delete;
    auto operator=(layer_capacity_runner&&) -> layer_capacity_runner& = delete;
    virtual ~layer_capacity_runner() = default;

    virtual void start() = 0;
    virtual void stop() = 0;
};

/// The loop `opt._capacity` asks for, over `group`, or nullptr when it asks
/// for none. `group` must outlive it.
/// @throws std::invalid_argument for settings the controller or the
///         quorum manager refuses.
[[nodiscard]] auto make_layer_capacity_runner(const node_options& opt, membership_group& group)
    -> std::unique_ptr<layer_capacity_runner>;

}  // namespace kythira::kinesis_node
