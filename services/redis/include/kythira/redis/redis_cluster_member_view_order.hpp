// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file redis_cluster_member_view_order.hpp
/// @brief The order of a Kythira member's views (task 13c): a view read
///        before another never replaces it.

#include <atomic>
#include <cstdint>
#include <map>
#include <string>

namespace kythira {

/// Which of a member's views clients see, when more than one thread reads
/// views and stores them: the worker every tick, and an import or export
/// step as soon as it changes the member. Each read takes a number on the
/// member's own thread, in the same task as the read, so numbers follow
/// the states read; a view is stored only if none read after it was.
/// Stored in arrival order instead, a tick's view read just before an
/// export gave its slots to a Redis node could land just after the
/// export's own, and serve those slots here until the next tick: a key
/// written then stays in Kythira, with the write, once Redis owns it.
/// The caller serialises `admit` and `withdraw`; `number` is any thread's.
class redis_member_view_order {
public:
    /// The number of a read about to be taken (on the member's thread).
    [[nodiscard]] auto number() -> std::uint64_t { return _next.fetch_add(1) + 1; }

    /// Whether `self`'s view read as `read` replaces the one stored, which
    /// it then is: true unless a later read was stored or the view was
    /// withdrawn after it was read.
    [[nodiscard]] auto admit(const std::string& self, std::uint64_t read) -> bool {
        auto& last = _last[self];
        if (read < last) {
            return false;
        }
        last = read;
        return true;
    }

    /// `self` stopped here: no view read before now comes back, and one
    /// read later (the member taken over here again) does.
    void withdraw(const std::string& self) { _last[self] = number(); }

private:
    std::atomic<std::uint64_t> _next{0};
    std::map<std::string, std::uint64_t> _last;
};

}  // namespace kythira
