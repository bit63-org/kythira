// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file sns_local_node.hpp
/// @brief One SNS node on its own, every layer in one process
///        (`.kiro/specs/sns-compatible-notifications/` task 9).
///
/// `local_node_state` is the topic state machine and its publish log behind
/// one mutex, seen two ways: as the handlers' `topic_store` and as the
/// delivery worker's `delivery_state`. The listener's connection threads
/// and the delivery thread call in concurrently; each call takes the lock
/// for itself only, so a delivery that waits on an endpoint holds nothing.
///
/// `delivery_runner` is the delivery thread. It calls
/// `delivery_worker::run_once()` again at once while passes do work, waits
/// `idle` after one that did nothing, and is woken early by `wake()` (the
/// state calls it on every commit, so a publish is delivered without
/// waiting out the idle time). `post()` runs a job on that thread between
/// passes: Subscribe's confirmation messages go there, so the API call
/// never waits on the subscriber's endpoint.
///
/// This is the in-memory mode of `sns_node`, for development and client
/// suites: topics and subscriptions are lost when it stops. The durable
/// module and the split layers build on the same `topic_store` and
/// `delivery_state` interfaces.

#include <kythira/sns/sns_delivery.hpp>
#include <kythira/sns/sns_service.hpp>
#include <kythira/sns/sns_topic_state_machine.hpp>

#include <raft/record_segment_store.hpp>

#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <mutex>
#include <optional>
#include <thread>
#include <utility>
#include <vector>

namespace kythira::sns {

class local_node_state {
public:
    /// `segments` holds the publish log and outlives the state.
    explicit local_node_state(segment_store& segments) : _store(&segments) {}

    local_node_state(const local_node_state&) = delete;
    local_node_state(local_node_state&&) = delete;
    auto operator=(const local_node_state&) -> local_node_state& = delete;
    auto operator=(local_node_state&&) -> local_node_state& = delete;
    ~local_node_state() = default;

    [[nodiscard]] auto topics() -> topic_store& { return _topics; }
    [[nodiscard]] auto delivery() -> delivery_state& { return _deliveries; }

    /// Called after every command the handlers commit (outside the lock):
    /// a publish, a new subscription. The delivery worker's own commits do
    /// not call it.
    void set_on_commit(std::function<void()> f) {
        const std::scoped_lock lock(_mutex);
        _on_commit = std::move(f);
    }

private:
    class topics_view final : public topic_store {
    public:
        explicit topics_view(local_node_state& s) : _s(s) {}
        auto submit(const topic_command& c) -> std::optional<apply_result> override {
            return _s.submit(c, true);
        }
        [[nodiscard]] auto find_topic(std::string_view account, std::string_view name) const
            -> std::optional<topic_record> override {
            const std::scoped_lock lock(_s._mutex);
            return _s._store.find_topic(account, name);
        }
        [[nodiscard]] auto list_topics(std::string_view account, std::string_view start_after,
                                       std::size_t limit) const
            -> std::vector<topic_record> override {
            const std::scoped_lock lock(_s._mutex);
            return _s._store.list_topics(account, start_after, limit);
        }
        [[nodiscard]] auto subscriptions_of(std::uint64_t topic_id) const
            -> std::vector<subscription_record> override {
            const std::scoped_lock lock(_s._mutex);
            return _s._store.subscriptions_of(topic_id);
        }
        [[nodiscard]] auto find_subscription(std::uint64_t id) const
            -> std::optional<subscription_record> override {
            const std::scoped_lock lock(_s._mutex);
            return _s._store.find_subscription(id);
        }
        [[nodiscard]] auto topic_by_id(std::uint64_t id) const
            -> std::optional<topic_record> override {
            const std::scoped_lock lock(_s._mutex);
            return _s._store.topic_by_id(id);
        }
        [[nodiscard]] auto subscriptions_after(std::uint64_t after_id, std::size_t limit) const
            -> std::vector<subscription_record> override {
            const std::scoped_lock lock(_s._mutex);
            return _s._store.subscriptions_after(after_id, limit);
        }
        [[nodiscard]] auto replays_of(std::uint64_t subscription_id) const
            -> std::vector<replay_record> override {
            const std::scoped_lock lock(_s._mutex);
            return _s._store.replays_of(subscription_id);
        }

    private:
        local_node_state& _s;
    };

    class delivery_view final : public delivery_state {
    public:
        explicit delivery_view(local_node_state& s) : _s(s) {}
        auto submit(const topic_command& c) -> std::optional<apply_result> override {
            return _s.submit(c, false);
        }
        [[nodiscard]] auto topic_ids() const -> std::vector<std::uint64_t> override {
            const std::scoped_lock lock(_s._mutex);
            return _s._delivery.topic_ids();
        }
        [[nodiscard]] auto topic_by_id(std::uint64_t id) const
            -> std::optional<topic_record> override {
            const std::scoped_lock lock(_s._mutex);
            return _s._delivery.topic_by_id(id);
        }
        [[nodiscard]] auto subscriptions_in(const delivery_partition& p) const
            -> std::vector<subscription_record> override {
            const std::scoped_lock lock(_s._mutex);
            return _s._delivery.subscriptions_in(p);
        }
        [[nodiscard]] auto cursor(std::uint64_t subscription_id, std::uint32_t partition) const
            -> std::uint64_t override {
            const std::scoped_lock lock(_s._mutex);
            return _s._delivery.cursor(subscription_id, partition);
        }
        [[nodiscard]] auto retries_of(std::uint64_t subscription_id, std::uint32_t partition) const
            -> std::vector<std::pair<std::uint64_t, retry_record>> override {
            const std::scoped_lock lock(_s._mutex);
            return _s._delivery.retries_of(subscription_id, partition);
        }
        [[nodiscard]] auto last_seq(std::uint64_t topic_id, std::uint32_t partition) const
            -> std::uint64_t override {
            const std::scoped_lock lock(_s._mutex);
            return _s._delivery.last_seq(topic_id, partition);
        }
        [[nodiscard]] auto read(std::uint64_t topic_id, std::uint32_t partition,
                                std::uint64_t from_seq, std::size_t max_records) const
            -> std::vector<segment_record> override {
            const std::scoped_lock lock(_s._mutex);
            return _s._delivery.read(topic_id, partition, from_seq, max_records);
        }
        [[nodiscard]] auto replay(std::uint64_t subscription_id, std::uint32_t partition) const
            -> std::optional<replay_record> override {
            const std::scoped_lock lock(_s._mutex);
            return _s._delivery.replay(subscription_id, partition);
        }
        [[nodiscard]] auto first_seq_at(std::uint64_t topic_id, std::uint32_t partition,
                                        std::int64_t timestamp_ms) const -> std::uint64_t override {
            const std::scoped_lock lock(_s._mutex);
            return _s._delivery.first_seq_at(topic_id, partition, timestamp_ms);
        }
        [[nodiscard]] auto lease_of(const delivery_partition& p) const
            -> std::optional<lease_record> override {
            const std::scoped_lock lock(_s._mutex);
            return _s._delivery.lease_of(p);
        }
        [[nodiscard]] auto layer_members() const -> std::vector<layers::layer_member> override {
            const std::scoped_lock lock(_s._mutex);
            return _s._delivery.layer_members();
        }
        [[nodiscard]] auto signing_keys() const -> signing_key_list override {
            const std::scoped_lock lock(_s._mutex);
            return _s._delivery.signing_keys();
        }

    private:
        local_node_state& _s;
    };

    auto submit(const topic_command& c, bool from_handlers) -> std::optional<apply_result> {
        std::optional<apply_result> r;
        std::function<void()> notify;
        {
            const std::scoped_lock lock(_mutex);
            r = _store.submit(c);
            if (from_handlers) {
                notify = _on_commit;
            }
        }
        if (notify) {
            notify();
        }
        return r;
    }

    mutable std::mutex _mutex;
    local_topic_store<> _store;
    local_delivery_state<> _delivery{_store};
    topics_view _topics{*this};
    delivery_view _deliveries{*this};
    std::function<void()> _on_commit;
};

/// The delivery thread (see the file comment).
class delivery_runner {
public:
    /// `worker` outlives the runner.
    delivery_runner(delivery_worker& worker, std::chrono::milliseconds idle)
        : _worker(worker), _idle(idle) {}

    delivery_runner(const delivery_runner&) = delete;
    delivery_runner(delivery_runner&&) = delete;
    auto operator=(const delivery_runner&) -> delivery_runner& = delete;
    auto operator=(delivery_runner&&) -> delivery_runner& = delete;
    ~delivery_runner() { stop(); }

    void start() {
        const std::scoped_lock lock(_mutex);
        if (_thread.joinable()) {
            return;
        }
        _stopping = false;
        _thread = std::thread([this] { loop(); });
    }

    /// Finishes the pass in progress, releases the worker's leases and
    /// joins. Jobs not yet run are dropped.
    void stop() {
        {
            const std::scoped_lock lock(_mutex);
            if (!_thread.joinable()) {
                return;
            }
            _stopping = true;
        }
        _cv.notify_all();
        _thread.join();
        _worker.release_all();
    }

    /// Ends the current idle wait.
    void wake() {
        {
            const std::scoped_lock lock(_mutex);
            _woken = true;
        }
        _cv.notify_all();
    }

    /// Runs `job` on the delivery thread before its next pass.
    void post(std::function<void()> job) {
        {
            const std::scoped_lock lock(_mutex);
            _jobs.push_back(std::move(job));
            _woken = true;
        }
        _cv.notify_all();
    }

    /// Runs `hook` on the delivery thread after every pass, with the totals
    /// so far (set before `start`): the delivery member's report and drain
    /// (`sns_delivery_membership.hpp`).
    void set_after_pass(std::function<void(const delivery_stats&)> hook) {
        _after_pass = std::move(hook);
    }

    /// What every pass so far did, summed.
    [[nodiscard]] auto totals() const -> delivery_stats {
        const std::scoped_lock lock(_mutex);
        return _totals;
    }

private:
    void loop() {
        for (;;) {
            std::deque<std::function<void()>> jobs;
            {
                const std::scoped_lock lock(_mutex);
                if (_stopping) {
                    return;
                }
                jobs.swap(_jobs);
                _woken = false;
            }
            for (auto& job : jobs) {
                try {
                    job();
                } catch (const std::exception&) {  // NOLINT(bugprone-empty-catch)
                    // A job that throws (an endpoint's transport) is the
                    // job's loss only; the thread goes on.
                }
            }
            delivery_stats s;
            try {
                s = _worker.run_once();
            } catch (const std::exception&) {  // NOLINT(bugprone-empty-catch)
                // Nothing was committed past what failed; the next pass
                // starts from the committed cursors.
            }
            const bool busy = s._delivered + s._retried + s._parked + s._filtered +
                                  s._dead_lettered + s._dropped + s._commits >
                              0;
            delivery_stats totals;
            {
                const std::scoped_lock lock(_mutex);
                _totals += s;
                totals = _totals;
            }
            if (_after_pass) {
                try {
                    _after_pass(totals);
                } catch (const std::exception&) {  // NOLINT(bugprone-empty-catch)
                    // A report that could not be made is made next pass.
                }
            }
            std::unique_lock lock(_mutex);
            if (!busy) {
                _cv.wait_for(lock, _idle, [this] { return _stopping || _woken; });
            }
        }
    }

    delivery_worker& _worker;
    std::chrono::milliseconds _idle;
    std::function<void(const delivery_stats&)> _after_pass;
    mutable std::mutex _mutex;
    std::condition_variable _cv;
    std::thread _thread;
    bool _stopping = false;
    bool _woken = false;
    std::deque<std::function<void()>> _jobs;
    delivery_stats _totals;
};

}  // namespace kythira::sns
