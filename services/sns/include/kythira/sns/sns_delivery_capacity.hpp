// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file sns_delivery_capacity.hpp
/// @brief The elastic capacity loop over SNS's delivery layer
///        (`.kiro/specs/sns-compatible-notifications/` task 9,
///        Requirement 10.4).
///
/// Every data node with `KYTHIRA_SNS_CAPACITY=delivery` builds one; it acts
/// only while its replica leads the topic group, so the lease is the
/// group's Raft leadership fenced by its term, and two data nodes never
/// provision at once. Every round it reads the delivery layer's member list
/// (kept in the topic state, `sns_delivery_membership.hpp`), hands the
/// controller one report per fresh delivery member, and steps it.
///
/// The policy is core's `layer_capacity_policy` over the signals a delivery
/// node reports: its backlog (messages waiting on the partitions it holds),
/// the mean publish-to-delivery latency, and the CPU overload mark. A member
/// is drained through the member list before the quorum manager removes its
/// machine: the drain hooks mark it draining, the node gives its partition
/// leases back and marks itself drained, and only then does the machine go.
///
/// The ledger is in memory. A new leader starts with an empty ledger and
/// reconciles from the quorum manager's own view (the Docker manager labels
/// what it created), which is the controller's documented recovery path.
///
/// The shape is Redis's loop over a stateless layer
/// (`services/redis/cmd/redis_gateway_node/redis_layer_capacity_impl.hpp`);
/// the member list here lives in the topic group rather than a group of its
/// own, so the loop takes four functions over it instead of a group object.

#include <kythira/sns/sns_node_options.hpp>

#include <raft/capacity_lease.hpp>
#include <raft/capacity_ledger.hpp>
#include <raft/console_logger.hpp>
#include <raft/elastic_capacity_controller.hpp>
#include <raft/layer_capacity.hpp>
#include <raft/layer_membership.hpp>
#include <raft/layer_roles.hpp>
#include <raft/metrics.hpp>

#include <algorithm>
#include <atomic>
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

namespace kythira::sns {

/// The member list as the leader's replica sees it.
struct delivery_member_list {
    /// Commits one `layer_membership_core` command: `{1}` once it applied,
    /// `{0}` if the list refused it, nullopt when it could not commit.
    std::function<std::optional<std::vector<std::byte>>(std::vector<std::byte>)> _propose;
    std::function<std::vector<layers::layer_member>()> _read;
    std::function<bool()> _leading;
    std::function<std::uint64_t()> _term;
};

namespace capacity_detail {

/// The shared policy's knobs from the node's settings.
inline auto policy_config(const delivery_capacity_options& c) -> layers::layer_capacity_config {
    layers::layer_capacity_config p;
    p.enabled = true;
    p.requests_per_member._enabled = false;
    p.backlog_per_member = {
        ._high = c._backlog_high, ._low = c._backlog_low, ._enabled = c._backlog_high > 0.0};
    p.latency_ms = {._high = c._latency_high_ms,
                    ._low = c._latency_low_ms,
                    ._enabled = c._latency_high_ms > 0.0};
    if (c._overload_cpu > 0.0) {
        p.overload_cpu = c._overload_cpu;
    } else {
        p.overloaded._enabled = false;
    }
    p.sustained_for = c._sustained;
    p.sustained_for_scale_in = c._scale_in_sustained;
    p.cooldown = c._cooldown;
    p.min_members = c._min_members;
    return p;
}

/// One machine at a time, admitted on join (a delivery node holds no
/// replica), the drain bounded by the settings' deadline.
inline auto controller_config(const delivery_capacity_options& c,
                              std::chrono::milliseconds stale_after) -> elastic_capacity_config {
    elastic_capacity_config e;
    e.enabled = true;
    e.dry_run = c._dry_run;
    e.scale_in_enabled = c._scale_in;
    e.admit_on_join = true;
    e.min_cluster_size = c._min_members;
    e.max_cluster_size = c._max_members;
    e.evaluation_interval = c._interval;
    e.node_report_staleness = stale_after;
    e.min_provider_call_interval = std::min(c._cooldown, e.min_provider_call_interval);
    e.drain_deadline = c._drain_deadline;
    e.assess_interval = std::max(c._interval * 6, std::chrono::milliseconds{30000});
    return e;
}

/// One thread that runs the controller's provider work in order.
class work_queue {
public:
    work_queue() : _thread([this] { run(); }) {}
    ~work_queue() {
        {
            const std::scoped_lock lock(_m);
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
                const std::scoped_lock lock(_m);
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

}  // namespace capacity_detail

/// The loop with its quorum manager erased, as the module holds it.
class delivery_capacity_loop_base {
public:
    delivery_capacity_loop_base() = default;
    delivery_capacity_loop_base(const delivery_capacity_loop_base&) = delete;
    auto operator=(const delivery_capacity_loop_base&) -> delivery_capacity_loop_base& = delete;
    delivery_capacity_loop_base(delivery_capacity_loop_base&&) = delete;
    auto operator=(delivery_capacity_loop_base&&) -> delivery_capacity_loop_base& = delete;
    virtual ~delivery_capacity_loop_base() = default;

    virtual void start() = 0;
    virtual void stop() = 0;
    /// Rounds run on the leader so far.
    [[nodiscard]] virtual auto rounds() const -> std::uint64_t = 0;
};

/// @brief The loop over one quorum manager.
template<typename QuorumMgr>
class delivery_capacity_loop final : public delivery_capacity_loop_base {
public:
    using node_id_type = typename QuorumMgr::node_id_type;
    using policy_type = layers::layer_capacity_policy<std::uint64_t, std::string, node_id_type>;
    using ledger_type = memory_capacity_ledger<node_id_type, std::string>;
    using controller_type =
        elastic_capacity_controller<QuorumMgr, policy_type, ledger_type, raft_leadership_lease,
                                    std::uint64_t, std::string, noop_metrics, console_logger>;
    using clock_fn = std::function<std::chrono::system_clock::time_point()>;
    using executor_fn = std::function<void(std::function<void()>)>;

    /// @param stale_after How long a member may go without reporting before
    ///                    its numbers stop counting.
    /// @param executor    Runs provider calls; empty runs them on a thread of
    ///                    the loop's own.
    delivery_capacity_loop(QuorumMgr manager, const delivery_capacity_options& opt,
                           std::chrono::milliseconds stale_after, delivery_member_list list,
                           log_level level, clock_fn clock = {}, executor_fn executor = {})
        : _opt(opt),
          _stale_after(stale_after),
          _list(std::move(list)),
          _clock(clock ? std::move(clock) : [] { return std::chrono::system_clock::now(); }),
          _work(executor ? nullptr : std::make_unique<capacity_detail::work_queue>()),
          _membership([this](std::vector<std::byte> c) { return _list._propose(std::move(c)); },
                      [this] { return _list._read(); }),
          _controller(std::move(manager), policy_type{capacity_detail::policy_config(opt)}, _ledger,
                      raft_leadership_lease{[this] { return _list._leading(); },
                                            [this] { return _list._term(); }},
                      capacity_detail::controller_config(opt, stale_after),
                      executor ? std::move(executor) : _work->fn(), _clock, noop_metrics{},
                      console_logger{level}) {
        _controller.set_drain_hooks(layers::layer_drain_hooks<node_id_type>(
            _membership, [this] { return now_ms(); }, _stale_after.count()));
    }

    ~delivery_capacity_loop() override { stop(); }
    delivery_capacity_loop(const delivery_capacity_loop&) = delete;
    auto operator=(const delivery_capacity_loop&) -> delivery_capacity_loop& = delete;
    delivery_capacity_loop(delivery_capacity_loop&&) = delete;
    auto operator=(delivery_capacity_loop&&) -> delivery_capacity_loop& = delete;

    void start() override {
        const std::scoped_lock lock(_m);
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
                    // round reads the list again; a throw here is a replica
                    // that could not answer this one.
                }
                lock.lock();
                _cv.wait_for(lock, _opt._interval, [this] { return _stopping; });
            }
        });
    }

    void stop() override {
        {
            const std::scoped_lock lock(_m);
            _stopping = true;
        }
        _cv.notify_all();
        if (_thread.joinable()) {
            _thread.join();
        }
    }

    [[nodiscard]] auto rounds() const -> std::uint64_t override { return _rounds.load(); }

    /// One round: on the leader, a report per fresh delivery member, then a
    /// step. Public for the unit test.
    void round() {
        if (!_list._leading()) {
            return;  // the lease would refuse too; this skips reading
        }
        ++_rounds;
        const auto members = _list._read();
        const auto now = now_ms();
        std::set<node_id_type> ours;
        for (const auto& v : _controller.snapshot()._nodes) {
            if (v._draining) {
                ours.insert(v._report._node_id);
            }
        }
        const auto cfg = capacity_detail::policy_config(_opt);
        for (const auto& m : members) {
            if (!m.roles.has(layers::role::delivery) ||
                now - m.reported_at_ms > _stale_after.count()) {
                // A member that stopped reporting ages out of the
                // controller's view on its own, as a stale machine.
                continue;
            }
            auto report = layers::layer_node_report<node_id_type>(m, cfg);
            if (!report) {
                continue;
            }
            // One an operator drained is out of service and not the
            // controller's to count; one the controller drains it keeps
            // watching until it is gone.
            if (m.drain != layers::drain_state::serving && !ours.contains(report->_node_id)) {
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

    delivery_capacity_options _opt;
    std::chrono::milliseconds _stale_after;
    delivery_member_list _list;
    clock_fn _clock;
    std::unique_ptr<capacity_detail::work_queue> _work;
    layers::replicated_layer_membership _membership;
    ledger_type _ledger;
    controller_type _controller;
    std::atomic<std::uint64_t> _rounds{0};

    std::mutex _m;
    std::condition_variable _cv;
    bool _stopping{false};
    std::thread _thread;
};

}  // namespace kythira::sns
