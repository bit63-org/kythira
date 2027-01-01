// Copyright (c) 2027 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file layer_capacity_options.hpp
/// @brief The settings of `layer_capacity_loop` (layer_capacity_loop.hpp),
///        apart from the loop, so a service's configuration can hold them
///        without compiling the controller.

#include <chrono>
#include <cstddef>

namespace kythira::layers {

/// The loop's settings, as a service reads them from its environment.
struct layer_capacity_loop_options {
    /// Decide, log and count, but call no provider: the controller's first
    /// step of adoption.
    bool dry_run{true};
    bool scale_in{true};
    std::size_t min_members{2};
    /// 0: three times the first size the loop sees.
    std::size_t max_members{0};
    /// Requests per second per serving member; a high mark of 0 turns the
    /// signal off.
    double requests_high{2000.0};
    double requests_low{600.0};
    /// Open streams (or connections) per serving member; 0 turns it off.
    double streams_high{0.0};
    double streams_low{0.0};
    /// CPU share at which a member counts as overloaded; 0 turns it off.
    double overload_cpu{0.85};
    std::chrono::milliseconds sustained{std::chrono::minutes{2}};
    std::chrono::milliseconds scale_in_sustained{std::chrono::minutes{15}};
    std::chrono::milliseconds cooldown{std::chrono::minutes{5}};
    std::chrono::milliseconds drain_deadline{std::chrono::minutes{10}};
    std::chrono::milliseconds interval{std::chrono::seconds{5}};
};

}  // namespace kythira::layers
