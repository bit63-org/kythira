// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file sns_delivery_membership.hpp
/// @brief A delivery node in the delivery layer's member list: announcing,
///        reporting backlog and latency, and draining
///        (`.kiro/specs/sns-compatible-notifications/` task 9, Requirement
///        10.4; the drain of task 10, Requirement 11.1).
///
/// The member list is core's layer membership records
/// (`raft/layer_membership.hpp`), kept in the topic state while topics live
/// in one group (`layer_membership_command`), so a delivery node writes and
/// reads it through the same `delivery_state` it delivers through, and the
/// capacity loop on the data leader reads the same list.
///
/// `delivery_membership::after_pass` runs on the delivery thread after each
/// pass (`delivery_runner::set_after_pass`), so it touches the worker with
/// no lock. Every `_interval` it:
///
/// 1. announces the node (id, `delivery` role, address, placement group)
///    until an announce commits, and again whenever its record is missing
///    (a member list restored from before it joined);
/// 2. follows the record's drain state: `draining` (set by an operator or
///    by the capacity controller's drain hooks) makes the worker take no
///    new partition and give back every lease it holds, after the pass
///    that just committed its cursors, then marks the member `drained`;
///    back at `serving`, the worker takes partitions again;
/// 3. reports its load: the worker's backlog (messages waiting on the
///    partitions it holds), the mean publish-to-delivery latency of what it
///    delivered since the last report, and the process's CPU share.
///
/// `leave` takes the member out of the list on a clean stop, after the
/// runner has released the leases.

#include <kythira/sns/sns_delivery.hpp>
#include <kythira/sns/sns_topic_state_machine.hpp>

#include <raft/layer_membership.hpp>
#include <raft/layer_roles.hpp>

#include <sys/resource.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <thread>
#include <utility>

namespace kythira::sns {

struct delivery_member_config {
    /// The member's id in the list: the node id, as the lease owner.
    std::string _id;
    /// Where its SNS listener is (`scheme://host:port`).
    std::string _address;
    std::string _placement_group;
    std::chrono::milliseconds _interval{5000};
};

class delivery_membership {
public:
    using clock_fn = std::function<std::int64_t()>;
    /// The process's CPU time so far, in ms; injectable for tests.
    using cpu_fn = std::function<std::int64_t()>;

    /// `state` and `worker` outlive this.
    delivery_membership(delivery_state& state, delivery_worker& worker,
                        delivery_member_config config,
                        clock_fn now_ms = service_detail::system_now_ms,
                        cpu_fn cpu_ms = process_cpu_ms)
        : _state(state),
          _worker(worker),
          _config(std::move(config)),
          _now_ms(std::move(now_ms)),
          _cpu_ms(std::move(cpu_ms)) {}

    /// The runner's after-pass hook.
    void after_pass(const delivery_stats& totals) {
        const auto now = _now_ms();
        if (_last_at != 0 && now - _last_at < _config._interval.count()) {
            return;
        }
        const auto since = _last_at;
        _last_at = now;
        if (!_announced) {
            _announced = submit(layers::layer_membership_core::encode_announce(self(now)));
            if (!_announced) {
                return;
            }
        }
        const auto me = find_self();
        if (!me) {
            _announced = false;  // gone from the list: announce again next time
            return;
        }
        follow_drain(me->drain);
        report(totals, since, now);
    }

    /// Leaves the list (a clean stop, after the leases are released).
    auto leave() -> bool {
        return submit(layers::layer_membership_core::encode_leave(_config._id));
    }

    /// Whether an announce has committed (read on the delivery thread, or
    /// after the runner stopped).
    [[nodiscard]] auto announced() const -> bool { return _announced; }
    [[nodiscard]] auto reports() const -> std::uint64_t { return _reports.load(); }

    /// The process's CPU time (user and system), ms.
    [[nodiscard]] static auto process_cpu_ms() -> std::int64_t {
        rusage u{};
        if (::getrusage(RUSAGE_SELF, &u) != 0) {
            return 0;
        }
        const auto ms = [](const timeval& t) {
            return static_cast<std::int64_t>(t.tv_sec) * 1000 +
                   static_cast<std::int64_t>(t.tv_usec) / 1000;
        };
        return ms(u.ru_utime) + ms(u.ru_stime);
    }

private:
    delivery_state& _state;
    delivery_worker& _worker;
    delivery_member_config _config;
    clock_fn _now_ms;
    cpu_fn _cpu_ms;
    bool _announced = false;
    std::int64_t _last_at = 0;
    std::int64_t _last_cpu = 0;
    std::uint64_t _last_latency_sum = 0;
    std::uint64_t _last_latency_samples = 0;
    std::atomic<std::uint64_t> _reports{0};

    [[nodiscard]] auto self(std::int64_t now) const -> layers::layer_member {
        layers::layer_member m;
        m.id = _config._id;
        m.roles = layers::role_set{layers::role::delivery};
        m.address = _config._address;
        m.placement_group = _config._placement_group;
        m.announced_at_ms = now;
        return m;
    }

    [[nodiscard]] auto find_self() const -> std::optional<layers::layer_member> {
        for (auto& m : _state.layer_members()) {
            if (m.id == _config._id) {
                return std::move(m);
            }
        }
        return std::nullopt;
    }

    void follow_drain(layers::drain_state s) {
        if (s == layers::drain_state::serving) {
            _worker.set_draining(false);
            return;
        }
        _worker.set_draining(true);
        if (s == layers::drain_state::draining) {
            // The pass that just ran committed its cursors; give the
            // partitions to the other workers now rather than at expiry.
            _worker.release_all();
            static_cast<void>(submit(layers::layer_membership_core::encode_drain(
                _config._id, layers::drain_state::drained)));
        }
    }

    void report(const delivery_stats& totals, std::int64_t since, std::int64_t now) {
        layers::layer_load load;
        load.backlog = _worker.backlog();
        const auto samples = totals._latency_samples - _last_latency_samples;
        if (samples > 0) {
            load.latency_ms = static_cast<double>(totals._latency_ms_sum - _last_latency_sum) /
                              static_cast<double>(samples);
        }
        _last_latency_sum = totals._latency_ms_sum;
        _last_latency_samples = totals._latency_samples;
        const auto cpu = _cpu_ms();
        if (since != 0 && now > since) {
            const auto cores = std::max(1U, std::thread::hardware_concurrency());
            load.cpu = std::clamp(
                static_cast<double>(cpu - _last_cpu) / (static_cast<double>(now - since) * cores),
                0.0, 1.0);
        }
        _last_cpu = cpu;
        if (submit(layers::layer_membership_core::encode_load(_config._id, load, now))) {
            ++_reports;
        }
    }

    auto submit(std::vector<std::byte> command) -> bool {
        const auto r = _state.submit(layer_membership_command{._command = std::move(command)});
        return r && r->_status == apply_status::ok;
    }
};

}  // namespace kythira::sns
