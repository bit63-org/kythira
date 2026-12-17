// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file sns_delivery_capacity_factory.hpp
/// @brief The delivery layer's capacity loop with the Docker quorum
///        manager, built in its own translation unit
///        (sns_delivery_capacity_docker.cpp) so the controller is compiled
///        once and the module's unit does not grow.

#include <kythira/sns/sns_delivery_capacity.hpp>

#include <raft/console_logger.hpp>

#include <chrono>
#include <memory>
#include <string>

namespace kythira::sns_node {

/// The loop `opt` asks for over `list`, or nullptr when it asks for none.
/// `placement_group` is the Docker manager's one group (members that report
/// none count in `default`); `stale_after` is how long a member may go
/// without reporting before its numbers stop counting.
/// @throws std::invalid_argument for settings the controller refuses.
[[nodiscard]] auto make_delivery_capacity_loop(const sns::delivery_capacity_options& opt,
                                               const std::string& placement_group,
                                               std::chrono::milliseconds stale_after,
                                               sns::delivery_member_list list, log_level level)
    -> std::unique_ptr<sns::delivery_capacity_loop_base>;

}  // namespace kythira::sns_node
