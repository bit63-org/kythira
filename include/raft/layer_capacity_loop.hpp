// Copyright (c) 2027 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file layer_capacity_loop.hpp
/// @brief The elastic capacity loop over one stateless layer, run by the
///        layer membership group's leader
///        (.kiro/specs/kinesis-independent-layers/ task 12, Requirements 10.4
///        and 10.5).
///
/// `layer_capacity.hpp` has the policy and the drain hooks; this header is
/// the loop that runs them. Each voter of the layer membership group builds
/// one. It acts only while its replica leads the group: the lease is the
/// group's Raft leadership, fenced by its term, so two voters never
/// provision at once. Every round it reads the member list, hands the
/// controller one report per fresh member of the layer it scales, and steps
/// it. A member is drained through the group before the controller
/// decommissions it: the drain hooks mark it draining, the layers above stop
/// choosing it, it finishes its calls and marks itself drained, and only
/// then does the quorum manager remove the machine.
///
/// The controller's ledger is in memory, like the group's log. A new leader
/// starts with an empty ledger and reconciles from the quorum manager's own
/// view (the Docker manager labels what it created), the controller's
/// documented recovery path.
///
/// Nothing here names a service: a service wraps its replica of the group
/// in `layer_membership_replica` and its settings in
/// `layer_capacity_loop_options`. (Redis's loop, `redis_layer_capacity_impl.hpp`,
/// predates this header and is the same loop over Redis's settings.)

#include <raft/capacity_lease.hpp>
#include <raft/capacity_ledger.hpp>
#include <raft/console_logger.hpp>
#include <raft/elastic_capacity_controller.hpp>
#include <raft/layer_capacity.hpp>
#include <raft/layer_capacity_options.hpp>
#include <raft/layer_membership.hpp>
#include <raft/layer_membership_replica.hpp>
#include <raft/metrics.hpp>

#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace kythira::layers {

namespace capacity_loop_detail {

/// The shared policy's knobs from the loop's settings.
inline auto policy_config(const layer_capacity_loop_options& c) -> layer_capacity_config {
    layer_capacity_config p;
    p.enabled = true;
    p.requests_per_member = {
        ._high = c.requests_high, ._low = c.requests_low, ._enabled = c.requests_high > 0.0};
    p.connections_per_member = {
        ._high = c.streams_high, ._low = c.streams_low, ._enabled = c.streams_high > 0.0};
    if (c.overload_cpu > 0.0) {
        p.overload_cpu = c.overload_cpu;
    } else {
        p.overloaded._enabled = false;
    }
    p.sustained_for = c.sustained;
    p.sustained_for_scale_in = c.scale_in_sustained;
    p.cooldown = c.cooldown;
    p.min_members = c.min_members;
    return p;
}

/// The controller's settings: one machine at a time, admitted on join (a
/// stateless member never holds a replica), the drain bounded by the
/// loop's own deadline.
inline auto controller_config(const layer_capacity_loop_options& c,
                              std::chrono::milliseconds stale_after) -> elastic_capacity_config {
    elastic_capacity_config e;
    e.enabled = true;
    e.dry_run = c.dry_run;
    e.scale_in_enabled = c.scale_in;
    e.admit_on_join = true;
    e.min_cluster_size = c.min_members;
    e.max_cluster_size = c.max_members;
    e.evaluation_interval = c.interval;
    e.node_report_staleness = stale_after;
    e.min_provider_call_interval = std::min(c.cooldown, e.min_provider_call_interval);
    e.drain_deadline = c.drain_deadline;
    e.assess_interval = std::max(c.interval * 6, std::chrono::milliseconds{30000});
    return e;
}

/// One thread that runs the controller's provider work in order.
class work_queue {
public:
    work_queue() : _thread([this] { run(); }) {}
    ~work_queue() {
        {
            std::lock_guard lock(_m);
            _stop = true;
        }
        _cv.notify_all();
        _thread.join();
    }
    work_queue(const work_queue&) = delete;
    auto operator=(const work_queue&) -> work_queue& = delete;
    work_queue(work_queue&&) = delete;
    auto operator=(work_queue&&) -> work_queue& = delete;

    auto fn() -> std::function<void(std::function<void()>)> {
        return [this](std::function<void()> w) {
            {
                std::lock_guard lock(_m);
                _q.push_back(std::move(w));
            }
            _cv.notify_one();
        };
    }

private:
    void run() {
        for (;;) {
            std::function<void()> w;
            {
                std::unique_lock lock(_m);
                _cv.wait(lock, [this] { return _stop || !_q.empty(); });
                if (_stop && _q.empty()) {
                    return;
                }
                w = std::move(_q.front());
                _q.pop_front();
            }
            try {
                w();
            } catch (...) {  // NOLINT(bugprone-empty-catch): the controller
                // records a failed provider call through its own future; a
                // throw here is a call that never started, retried next step.
            }
        }
    }

    std::mutex _m;
    std::condition_variable _cv;
    std::deque<std::function<void()>> _q;
    bool _stop{false};
    std::thread _thread;
};

}  // namespace capacity_loop_detail

/// @brief The loop over one quorum manager.
template<typename QuorumMgr> class layer_capacity_loop {
public:
    using node_id_type = typename QuorumMgr::node_id_type;
    using policy_type = layer_capacity_policy<std::uint64_t, std::string, node_id_type>;
    using ledger_type = memory_capacity_ledger<node_id_type, std::string>;
    using controller_type =
        elastic_capacity_controller<QuorumMgr, policy_type, ledger_type, raft_leadership_lease,
                                    std::uint64_t, std::string, noop_metrics, console_logger>;
    using clock_fn = std::function<std::chrono::system_clock::time_point()>;
    using executor_fn = std::function<void(std::function<void()>)>;

    /// @param layer       The roles whose members it scales.
    /// @param stale_after How long a member may go without reporting before
    ///                    its numbers stop counting (the layers' own mark).
    /// @param group       Must outlive the loop.
    /// @param executor    Runs provider calls; empty runs them on a thread of
    ///                    the loop's own.
    layer_capacity_loop(QuorumMgr manager, const layer_capacity_loop_options& opt, role_set layer,
                        std::chrono::milliseconds stale_after, layer_membership_replica& group,
                        log_level level, clock_fn clock = {}, executor_fn executor = {})
        : _opt(opt),
          _layer(layer),
          _stale_after(stale_after),
          _group(group),
          _clock(clock ? std::move(clock) : [] { return std::chrono::system_clock::now(); }),
          _work(executor ? nullptr : std::make_unique<capacity_loop_detail::work_queue>()),
          _membership([&group](std::vector<std::byte> c) { return group.propose(std::move(c)); },
                      [&group] { return group.read(); }),
          _controller(std::move(manager), policy_type{capacity_loop_detail::policy_config(opt)},
                      _ledger,
                      raft_leadership_lease{[&group] { return group.leading(); },
                                            [&group] { return group.term(); }},
                      capacity_loop_detail::controller_config(opt, stale_after),
                      executor ? std::move(executor) : _work->fn(), _clock, noop_metrics{},
                      console_logger{level}) {
        _controller.set_drain_hooks(layer_drain_hooks<node_id_type>(
            _membership, [this] { return now_ms(); }, _stale_after.count()));
    }

    ~layer_capacity_loop() { stop(); }
    layer_capacity_loop(const layer_capacity_loop&) = delete;
    auto operator=(const layer_capacity_loop&) -> layer_capacity_loop& = delete;
    layer_capacity_loop(layer_capacity_loop&&) = delete;
    auto operator=(layer_capacity_loop&&) -> layer_capacity_loop& = delete;

    void start() {
        std::lock_guard lock(_m);
        if (_thread.joinable()) {
            return;
        }
        _stopping = false;
        _thread = std::thread([this] {
            std::unique_lock lock(_m);
            while (!_stopping) {
                lock.unlock();
                try {
                    round();
                } catch (...) {  // NOLINT(bugprone-empty-catch): the next
                    // round reads the group again; a throw here is a group
                    // that could not answer this one.
                }
                lock.lock();
                _cv.wait_for(lock, _opt.interval, [this] { return _stopping; });
            }
        });
    }

    void stop() {
        {
            std::lock_guard lock(_m);
            _stopping = true;
        }
        _cv.notify_all();
        if (_thread.joinable()) {
            _thread.join();
        }
    }

    /// One round: on the group's leader, a report per fresh member of the
    /// layer, then a step. Public for unit tests.
    void round() {
        if (!_group.leading()) {
            return;  // the lease would refuse too; this skips reading
        }
        const auto members = _group.read();
        const auto now = now_ms();
        std::set<node_id_type> ours;
        for (const auto& v : _controller.snapshot()._nodes) {
            if (v._draining) {
                ours.insert(v._report._node_id);
            }
        }
        const auto cfg = capacity_loop_detail::policy_config(_opt);
        for (const auto& m : members) {
            if (!m.roles.intersects(_layer) || now - m.reported_at_ms > _stale_after.count()) {
                // A member that stopped reporting ages out of the
                // controller's view on its own, as a stale machine.
                continue;
            }
            auto report = layer_node_report<node_id_type>(m, cfg);
            if (!report) {
                continue;
            }
            // One an operator drained is out of service and not the
            // controller's to count; one the controller drains it keeps
            // watching until it is gone.
            if (m.drain != drain_state::serving && !ours.contains(report->_node_id)) {
                continue;
            }
            _controller.observe_node(*report);
        }
        static_cast<void>(_controller.step());
    }

    [[nodiscard]] auto controller() -> controller_type& { return _controller; }

private:
    [[nodiscard]] auto now_ms() const -> std::int64_t {
        return std::chrono::duration_cast<std::chrono::milliseconds>(_clock().time_since_epoch())
            .count();
    }

    layer_capacity_loop_options _opt;
    role_set _layer;
    std::chrono::milliseconds _stale_after;
    layer_membership_replica& _group;
    clock_fn _clock;
    std::unique_ptr<capacity_loop_detail::work_queue> _work;
    replicated_layer_membership _membership;
    ledger_type _ledger;
    controller_type _controller;

    std::mutex _m;
    std::condition_variable _cv;
    bool _stopping{false};
    std::thread _thread;
};

}  // namespace kythira::layers
