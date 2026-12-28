// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file sns_raft_store.hpp
/// @brief The topic state over a `multi_raft` host
///        (`.kiro/specs/sns-compatible-notifications/` task 9): what the
///        handlers and the delivery worker of a durable node commit to and
///        read from.
///
/// `raft_topic_store` is both the handlers' `topic_store` and the worker's
/// `delivery_state`, over the one Raft group the module runs today (every
/// key routes to it; spreading topics over groups is a later part of task
/// 9, as SQS began with one group too).
///
/// - A command is proposed here when this node leads the group. Otherwise
///   it goes to the leader through the forwarder (`sns_forward.hpp`), which
///   answers the result and the leader's applied index, and this node waits
///   until its own replica has applied that far (up to the timeout) before
///   it answers. So a handler that commits and then reads back what it
///   wrote, as Subscribe and ConfirmSubscription do, reads it on this node.
///   With no leader known, or no forwarder, the command fails as not
///   committed: InternalError, which clients retry.
/// - `propose_here` is what the forwarding endpoint calls: it never
///   forwards again, so a leadership change mid-flight cannot bounce a
///   command around the cluster.
/// - Reads run on this node's replica, once it has caught up with its group
///   since it started (`with_current_group_state_machine`); a replica that
///   has not (a learner still being sent its snapshot) answers nothing, as
///   if empty. SNS's own list and attribute reads are eventually
///   consistent, and a follower is at most the entries in flight behind.
///
/// `Host` is a `kythira::multi_raft` whose state machine is
/// `topic_state_machine<std::uint64_t>`; it outlives the store. The unit
/// tests drive it with a fake host of the same shape.

#include <kythira/sns/sns_delivery.hpp>
#include <kythira/sns/sns_forward.hpp>
#include <kythira/sns/sns_service.hpp>
#include <kythira/sns/sns_topic_state_machine.hpp>

#include <raft/shard_exceptions.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

namespace kythira::sns {

template<typename Host> class raft_topic_store final : public topic_store, public delivery_state {
public:
    using node_id_type = typename Host::node_id_type;
    using group_id_type = typename Host::group_id_type;
    /// Sends an encoded command to `leader`'s listener; what it committed,
    /// or nullopt when the leader could not be reached or did not commit.
    using forwarder = std::function<std::optional<forward::committed>(
        const node_id_type& leader, const std::vector<std::byte>& command)>;

    /// The key every command and read of a single-group cluster routes by.
    static constexpr std::string_view k_key = "sns";

    /// `key` is any key inside the group's range: `k_key` with one group,
    /// `topic_group_key(g)` with several (`sns_topic_groups.hpp`).
    raft_topic_store(Host& host, forwarder forward,
                     std::chrono::milliseconds timeout = std::chrono::seconds{5},
                     std::string key = std::string(k_key))
        : _host(host), _forward(std::move(forward)), _timeout(timeout), _key(std::move(key)) {}

    // ---- commits ----------------------------------------------------------

    auto submit(const topic_command& c) -> std::optional<apply_result> override {
        const auto bytes = encode_command(c);
        std::optional<node_id_type> hint;
        try {
            auto out = decode_result(_host.submit_command(_key, bytes, _timeout).get());
            // Proposed here: the answer is this replica applying it.
            raise_committed(applied_index());
            return out;
        } catch (const shard_not_leader_exception<group_id_type, node_id_type>& e) {
            hint = e.leader_hint();
        } catch (const std::exception&) {
            // No route, no replica, a timeout: not now, the client retries.
            return std::nullopt;
        }
        if (!hint || *hint == _host.node_id() || !_forward) {
            return std::nullopt;
        }
        ++_forwarded;
        auto answer = _forward(*hint, bytes);
        if (!answer) {
            ++_forward_failures;
            return std::nullopt;
        }
        raise_committed(answer->_applied_index);
        static_cast<void>(wait_applied(answer->_applied_index));
        return decode_result(answer->_result);
    }

    /// Whether this replica answers reads now: false while it has not
    /// caught up with its group since it started, or leads it without
    /// having applied an entry of its term, when every read answers as if
    /// the group were empty.
    [[nodiscard]] auto answers() const -> bool {
        return on_replica([](const auto&) { return true; }, false);
    }

    /// The highest index a commit through this store reached: the leader's
    /// applied index for a forwarded one, which this replica may not have
    /// applied yet when the wait for it timed out.
    [[nodiscard]] auto committed_index() const -> std::uint64_t {
        return _committed.load(std::memory_order_acquire);
    }

    /// A command another node forwarded: proposed here only. nullopt when
    /// this node does not lead the group or the command did not commit.
    auto propose_here(const std::vector<std::byte>& command) -> std::optional<forward::committed> {
        try {
            forward::committed out;
            out._result = _host.submit_command(_key, command, _timeout).get();
            out._applied_index = applied_index();
            return out;
        } catch (const std::exception&) {
            return std::nullopt;
        }
    }

    /// Whether this node leads the group now.
    [[nodiscard]] auto leads() const -> bool {
        const auto d = _host.resolve(_key);
        if (!d) {
            return false;
        }
        auto* node = _host.group_node(d->_group_id);
        return node != nullptr && node->is_leader();
    }

    /// This replica's current term; 0 with no replica. With `leads`, the
    /// capacity loop's lease (fenced by the term).
    [[nodiscard]] auto term() const -> std::uint64_t {
        const auto d = _host.resolve(_key);
        if (!d) {
            return 0;
        }
        auto* node = _host.group_node(d->_group_id);
        return node == nullptr ? 0 : static_cast<std::uint64_t>(node->get_current_term());
    }

    /// The index this node's replica has applied; 0 with no replica.
    [[nodiscard]] auto applied_index() const -> std::uint64_t {
        return any_read([](const auto& sm) { return std::uint64_t{sm.last_applied_index()}; },
                        std::uint64_t{0});
    }

    /// Waits until this replica has applied `index`, up to `wait` (the
    /// proposal timeout by default); whether it got there. A forwarding
    /// node that times out still answers the leader's result, so a read
    /// right after may miss the write, which SNS's eventual consistency
    /// allows; a data node answering a remote read refuses instead.
    [[nodiscard]] auto wait_applied(
        std::uint64_t index, std::optional<std::chrono::milliseconds> wait = std::nullopt) const
        -> bool {
        const auto deadline = std::chrono::steady_clock::now() + wait.value_or(_timeout);
        auto pause = std::chrono::milliseconds{1};
        while (applied_index() < index) {
            if (std::chrono::steady_clock::now() >= deadline) {
                return false;
            }
            std::this_thread::sleep_for(pause);
            pause = std::min(pause * 2, std::chrono::milliseconds{20});
        }
        return true;
    }

    [[nodiscard]] auto forwarded_count() const -> std::uint64_t { return _forwarded.load(); }
    [[nodiscard]] auto forward_failures() const -> std::uint64_t {
        return _forward_failures.load();
    }

    // ---- the handlers' reads (topic_store) ----------------------------------

    [[nodiscard]] auto find_topic(std::string_view account, std::string_view name) const
        -> std::optional<topic_record> override {
        return on_replica(
            [&](const auto& sm) -> std::optional<topic_record> {
                const auto* t = sm.find_topic(account, name);
                return t == nullptr ? std::nullopt : std::optional<topic_record>(*t);
            },
            std::optional<topic_record>{});
    }

    [[nodiscard]] auto list_topics(std::string_view account, std::string_view start_after,
                                   std::size_t limit) const -> std::vector<topic_record> override {
        return on_replica(
            [&](const auto& sm) {
                std::vector<topic_record> out;
                for (const auto* t : sm.list_topics(account, start_after, limit)) {
                    out.push_back(*t);
                }
                return out;
            },
            std::vector<topic_record>{});
    }

    [[nodiscard]] auto subscriptions_of(std::uint64_t topic_id) const
        -> std::vector<subscription_record> override {
        return on_replica(
            [&](const auto& sm) {
                std::vector<subscription_record> out;
                for (const auto* s : sm.subscriptions_of(topic_id)) {
                    out.push_back(*s);
                }
                return out;
            },
            std::vector<subscription_record>{});
    }

    [[nodiscard]] auto find_subscription(std::uint64_t id) const
        -> std::optional<subscription_record> override {
        return on_replica(
            [&](const auto& sm) -> std::optional<subscription_record> {
                const auto* s = sm.find_subscription(id);
                return s == nullptr ? std::nullopt : std::optional<subscription_record>(*s);
            },
            std::optional<subscription_record>{});
    }

    [[nodiscard]] auto topic_by_id(std::uint64_t id) const -> std::optional<topic_record> override {
        return on_replica(
            [&](const auto& sm) -> std::optional<topic_record> {
                const auto* t = sm.topic_by_id(id);
                return t == nullptr ? std::nullopt : std::optional<topic_record>(*t);
            },
            std::optional<topic_record>{});
    }

    [[nodiscard]] auto subscriptions_after(std::uint64_t after_id, std::size_t limit) const
        -> std::vector<subscription_record> override {
        return on_replica(
            [&](const auto& sm) {
                std::vector<subscription_record> out;
                for (const auto* s : sm.subscriptions_after(after_id, limit)) {
                    out.push_back(*s);
                }
                return out;
            },
            std::vector<subscription_record>{});
    }

    [[nodiscard]] auto replays_of(std::uint64_t subscription_id) const
        -> std::vector<replay_record> override {
        return on_replica(
            [&](const auto& sm) {
                std::vector<replay_record> out;
                const auto* sub = sm.find_subscription(subscription_id);
                const auto* t = sub == nullptr ? nullptr : sm.topic_by_id(sub->_topic_id);
                for (std::uint32_t p = 0; t != nullptr && p < t->_partitions; ++p) {
                    if (const auto* r = sm.replay(subscription_id, p)) {
                        out.push_back(*r);
                    }
                }
                return out;
            },
            std::vector<replay_record>{});
    }

    // ---- the worker's reads (delivery_state) --------------------------------

    [[nodiscard]] auto topic_ids() const -> std::vector<std::uint64_t> override {
        return on_replica([](const auto& sm) { return sm.topic_ids(); },
                          std::vector<std::uint64_t>{});
    }

    [[nodiscard]] auto subscriptions_in(const delivery_partition& p) const
        -> std::vector<subscription_record> override {
        return on_replica(
            [&](const auto& sm) {
                std::vector<subscription_record> out;
                for (const auto* s : sm.subscriptions_in(p)) {
                    out.push_back(*s);
                }
                return out;
            },
            std::vector<subscription_record>{});
    }

    [[nodiscard]] auto cursor(std::uint64_t subscription_id, std::uint32_t partition) const
        -> std::uint64_t override {
        return on_replica([&](const auto& sm) { return sm.cursor(subscription_id, partition); },
                          std::uint64_t{0});
    }

    [[nodiscard]] auto retries_of(std::uint64_t subscription_id, std::uint32_t partition) const
        -> std::vector<std::pair<std::uint64_t, retry_record>> override {
        return on_replica([&](const auto& sm) { return sm.retries_of(subscription_id, partition); },
                          std::vector<std::pair<std::uint64_t, retry_record>>{});
    }

    [[nodiscard]] auto last_seq(std::uint64_t topic_id, std::uint32_t partition) const
        -> std::uint64_t override {
        return on_replica(
            [&](const auto& sm) {
                const auto* p = sm.partition(topic_id, partition);
                return p == nullptr ? std::uint64_t{0} : p->_last_seq;
            },
            std::uint64_t{0});
    }

    // ---- tiering (sns_tiering.hpp) -------------------------------------------

    [[nodiscard]] auto tier_candidates(std::int64_t sealed_before_ms) const
        -> std::vector<tier_candidate> {
        return on_replica([&](const auto& sm) { return sm.tier_candidates(sealed_before_ms); },
                          std::vector<tier_candidate>{});
    }

    [[nodiscard]] auto seal_candidates(std::int64_t sealed_before_ms) const
        -> std::vector<seal_log_command> {
        return on_replica([&](const auto& sm) { return sm.seal_candidates(sealed_before_ms); },
                          std::vector<seal_log_command>{});
    }

    [[nodiscard]] auto tiered_segments() const -> std::vector<record_segment_descriptor> {
        return any_read([](const auto& sm) { return sm.tiered_segments(); },
                        std::vector<record_segment_descriptor>{});
    }

    [[nodiscard]] auto untiered() const -> std::vector<record_segment_descriptor> {
        return on_replica([](const auto& sm) { return sm.untiered(); },
                          std::vector<record_segment_descriptor>{});
    }

    [[nodiscard]] auto read(std::uint64_t topic_id, std::uint32_t partition, std::uint64_t from_seq,
                            std::size_t max_records) const -> std::vector<segment_record> override {
        return on_replica(
            [&](const auto& sm) {
                return read_publish_log(sm, topic_id, partition, from_seq, max_records);
            },
            std::vector<segment_record>{});
    }

    [[nodiscard]] auto replay(std::uint64_t subscription_id, std::uint32_t partition) const
        -> std::optional<replay_record> override {
        return on_replica(
            [&](const auto& sm) -> std::optional<replay_record> {
                const auto* r = sm.replay(subscription_id, partition);
                return r == nullptr ? std::nullopt : std::optional<replay_record>(*r);
            },
            std::optional<replay_record>{});
    }

    [[nodiscard]] auto first_seq_at(std::uint64_t topic_id, std::uint32_t partition,
                                    std::int64_t timestamp_ms) const -> std::uint64_t override {
        return on_replica(
            [&](const auto& sm) {
                return first_publish_seq_at(sm, topic_id, partition, timestamp_ms);
            },
            std::uint64_t{1});
    }

    [[nodiscard]] auto lease_of(const delivery_partition& p) const
        -> std::optional<lease_record> override {
        return on_replica(
            [&](const auto& sm) -> std::optional<lease_record> {
                const auto* l = sm.lease(p);
                return l == nullptr ? std::nullopt : std::optional<lease_record>(*l);
            },
            std::optional<lease_record>{});
    }

    [[nodiscard]] auto layer_members() const -> std::vector<layers::layer_member> override {
        return on_replica([](const auto& sm) { return sm.layer_members(); },
                          std::vector<layers::layer_member>{});
    }

    [[nodiscard]] auto signing_keys() const -> signing_key_list override {
        return on_replica([](const auto& sm) { return sm.signing_keys(); }, signing_key_list{});
    }

private:
    Host& _host;
    forwarder _forward;
    std::chrono::milliseconds _timeout;
    std::string _key;
    std::atomic<std::uint64_t> _forwarded{0};
    std::atomic<std::uint64_t> _committed{0};
    std::atomic<std::uint64_t> _forward_failures{0};

    void raise_committed(std::uint64_t index) {
        auto cur = _committed.load(std::memory_order_relaxed);
        while (cur < index &&
               !_committed.compare_exchange_weak(cur, index, std::memory_order_acq_rel)) {
        }
    }

    /// `f` on the replica once it has caught up; `fallback` when there is
    /// none or it has not.
    template<typename F, typename R> [[nodiscard]] auto on_replica(F&& f, R fallback) const -> R {
        const auto d = _host.resolve(_key);
        if (!d) {
            return fallback;
        }
        const auto run = [&f](auto& sm, const auto& /*descriptor*/) -> R { return f(sm); };
        if constexpr (requires { _host.with_current_group_state_machine(d->_group_id, run); }) {
            auto out = _host.with_current_group_state_machine(d->_group_id, run);
            return out ? std::move(*out) : std::move(fallback);
        } else {
            auto out = _host.with_group_state_machine(d->_group_id, run);
            return out ? std::move(*out) : std::move(fallback);
        }
    }

    /// `f` on the replica whether or not it has caught up (its applied
    /// index is meaningful either way).
    template<typename F, typename R> [[nodiscard]] auto any_read(F&& f, R fallback) const -> R {
        const auto d = _host.resolve(_key);
        if (!d) {
            return fallback;
        }
        auto out = _host.with_group_state_machine(
            d->_group_id, [&f](auto& sm, const auto& /*descriptor*/) -> R { return f(sm); });
        return out ? std::move(*out) : std::move(fallback);
    }
};

}  // namespace kythira::sns
