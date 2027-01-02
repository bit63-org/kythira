// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file multi_raft_impl.hpp
/// @brief Out-of-line definitions for `multi_raft<Types, Key, GroupId>`.
///
/// Include this rather than `multi_raft.hpp` to use the class; the split
/// follows `raft.hpp`'s own declaration/definition pattern.

#include <raft/fault_injection.hpp>
#include <raft/multi_raft.hpp>

#include <algorithm>
#include <array>
#include <chrono>
#include <limits>
#include <thread>
#include <format>
#include <condition_variable>
#include <stdexcept>
#include <utility>

namespace kythira {

namespace detail {

// persistent-state-machine Requirement 6: the host's view of a group state
// machine whose state lives in the node's kv_engine.
template<typename Types>
inline constexpr bool persistent_group_state_machine =
    storage_kind_of<typename Types::state_machine_type, typename Types::log_index_type> ==
    state_machine_storage::persistent;

template<typename Types, typename Key>
inline constexpr bool persistent_split_state_machine =
    persistent_group_state_machine<Types> && std::same_as<Key, std::string> &&
    persistent_splittable_state_machine<typename Types::state_machine_type,
                                        typename Types::log_index_type>;

// A shard range as the engine range its state machine opens on.
template<typename Key> auto engine_range_of(const shard_range<Key>& r) -> key_range {
    static_assert(std::same_as<Key, std::string>,
                  "a persistent state machine needs std::string shard keys");
    return key_range{.start = r._start.value_or(std::string{}), .end = r._end};
}

}  // namespace detail

// ─────────────────────────────────────────────────────────────────────────────
// Construction and lifecycle
// ─────────────────────────────────────────────────────────────────────────────

template<raft_types Types, shard_key Key, raft_group_id GroupId>
multi_raft<Types, Key, GroupId>::multi_raft(config_type cfg)
    : _cfg(std::move(cfg)),
      _client(std::move(_cfg.network_client)),
      _demux(std::move(_cfg.network_server)),
      _stripe_count(_cfg.executor_stripes == 0 ? striped_serial_executor::default_stripe_count()
                                               : _cfg.executor_stripes),
      _executor(std::make_shared<striped_serial_executor>(_stripe_count)) {
    if (!_cfg.store_factory) {
        throw std::invalid_argument(
            "multi_raft: store_factory is required — a group's store is scoped by its "
            "construction argument, so one cannot be derived from a prototype");
    }

    // Clamped once, here, so every later reader sees legal counts and the
    // routing path's `_enabled` test reads a member nothing writes again.
    _cfg.buckets = normalized(_cfg.buckets);

    if (!_cfg.host_data_dir.empty()) {
        std::filesystem::create_directories(_cfg.host_data_dir);
        _tombstones = tombstone_set_type::load_from_file(_cfg.host_data_dir / "tombstones");
    }

    // A tombstoned group's messages are dropped inside the transport, before
    // the unknown-group path can create a replica. That ordering is the whole
    // protection: re-creating a merged-away group gives two shards one range.
    _demux.set_tombstone_predicate([this](const GroupId& g) { return this->is_tombstoned(g); });

    _demux.set_local_node_id(_cfg.node_id);

    // Every inbound message is a wake signal (Requirement 5.5).
    _demux.set_message_observer([this](const GroupId& g) { this->note_activity(g); });

    _demux.set_unknown_group_handler(
        [this](const GroupId& g) { return this->handle_unknown_group(g); });

    if constexpr (is_transactional_state_machine_v<typename Types::state_machine_type>) {
        if (_cfg.oracle_group.has_value() && !_cfg.allocate_timestamps) {
            _oracle = std::make_unique<raft_timestamp_oracle<multi_raft>>(*this, *_cfg.oracle_group,
                                                                          _cfg.oracle_window);
        }
    }

    if constexpr (k_transport_batches) {
        if (_cfg.batching._enabled) {
            _batcher = std::make_unique<batcher_type>(_client, _cfg.batching);
            _batcher->set_info_logger([this](const std::string& msg) { _cfg.logger.info(msg); });
        }
    }

    _automatic_enabled.store(_cfg.automatic_split_merge_enabled);
    _last_policy_run = std::chrono::steady_clock::now();
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
multi_raft<Types, Key, GroupId>::~multi_raft() {
    stop();
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::start() -> void {
    if (_running.exchange(true)) {
        return;
    }
    _started_at_ns.store(std::chrono::steady_clock::now().time_since_epoch().count());
    {
        std::lock_guard lock(_executor_mutex);
        if (!_executor) {
            _executor = std::make_shared<striped_serial_executor>(_stripe_count);
        }
    }
    _demux.start();
    if (_batcher) {
        _batcher->start();
    }
    for (const auto& g : all_groups()) {
        g->_node->start();
        note_activity(*g);
    }
    if constexpr (is_transactional_state_machine_v<typename Types::state_machine_type>) {
        start_resolver();
    }
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::stop() -> void {
    if (!_running.exchange(false)) {
        return;
    }

    // First, while every group still runs: a pass in flight may be waiting on
    // an entry to commit.
    stop_resolver();

    auto executor = current_executor();

    // Drain before stopping the nodes: a queued phase task holds a group_ptr
    // and would otherwise run against a node that stop() has already torn down.
    if (executor) {
        executor->drain_all();
    }

    for (const auto& g : all_groups()) {
        g->_node->stop();
    }
    // After the nodes, which may still have queued a heartbeat on the way
    // out: send what is queued and wait for every batch in flight, so no
    // completion runs against a stopped host.
    if (_batcher) {
        _batcher->stop();
    }
    _demux.stop();

    // Released rather than merely stopped, so `start()` can build a fresh pool.
    // `node` has no destructor, so a joinable thread surviving stop() aborts
    // the process at teardown rather than merely leaking — leaving nothing
    // joinable is the contract, and restartability is the other half of it.
    //
    // The member is cleared first and the local copy stopped after, so a
    // `tick()` that took its own copy a moment ago keeps a live pool rather
    // than a dangling pointer.
    {
        std::lock_guard lock(_executor_mutex);
        _executor.reset();
    }
    if (executor) {
        executor->stop();
    }
    persist_tombstones();
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::current_executor() const
    -> std::shared_ptr<striped_serial_executor> {
    std::lock_guard lock(_executor_mutex);
    return _executor;
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::is_running() const -> bool {
    return _running.load();
}

// ─────────────────────────────────────────────────────────────────────────────
// Registry
// ─────────────────────────────────────────────────────────────────────────────

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::create_group(const descriptor_type& descriptor) -> void {
    create_group(descriptor, {});
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::create_group(
    const descriptor_type& descriptor,
    const std::function<void(typename Types::persistence_engine_type&)>& seed) -> void {
    create_group_impl(descriptor, seed, true);
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::create_group_impl(
    const descriptor_type& descriptor,
    const std::function<void(typename Types::persistence_engine_type&)>& seed, bool publish)
    -> void {
    const auto& group = descriptor._group_id;
    // The oracle group owns no keys: it never enters the routing map
    // (multi-raft-transactions Requirement 7.2).
    if (is_oracle_group(group)) {
        publish = false;
    }

    {
        std::shared_lock lock(_registry_mutex);
        if (_groups.contains(group)) {
            throw unknown_shard_exception<GroupId>{group, "already exists on this node"};
        }
    }

    auto state =
        std::make_shared<group_state>(_cfg.latency_window_count, _cfg.load_split, _cfg.buckets);
    state->_group_id = group;
    state->_descriptor = descriptor;
    state->_stripe = std::hash<GroupId>{}(group) % _stripe_count;

    // Seeded BEFORE the node opens it: a split child begins at the parent's
    // apply index with an empty log and a synthetic snapshot, and
    // `node::start()` reads that snapshot during initialize_from_storage().
    auto store = _cfg.store_factory(group);
    if (seed) {
        seed(store);
    }

    node_config<group_types> node_cfg{
        .node_id = _cfg.node_id,
        .network_client = typename group_types::network_client_type{_client, group, _batcher.get()},
        // The state, not the node, is the owner: it is what holds the node, and
        // it exists already, which the node does not.
        .network_server =
            typename group_types::network_server_type{_demux, group,
                                                      std::weak_ptr<const void>(state)},
        .persistence = std::move(store),
        // Each group gets its OWN logger, metrics sink and membership manager,
        // built by a factory or default-constructed. Never a copy of the host's
        // own: `console_logger` is move-only, and several metrics backends own
        // a connection that two groups must not share.
        .logger = _cfg.logger_factory ? _cfg.logger_factory(group) : typename Types::logger_type{},
        .metrics =
            _cfg.metrics_factory ? _cfg.metrics_factory(group) : typename Types::metrics_type{},
        .membership = _cfg.membership_factory ? _cfg.membership_factory(group)
                                              : typename Types::membership_manager_type{},
    };
    if (_cfg.state_machine_factory) {
        node_cfg.state_machine = _cfg.state_machine_factory(group);
    }
    if constexpr (detail::persistent_group_state_machine<Types>) {
        // The state is already in the engine, under this group's range; the
        // node finds its applied index there when it starts (Requirement 4.1).
        if (!_cfg.state_engine) {
            throw std::invalid_argument(
                "multi_raft: a persistent state machine needs multi_raft_config::state_engine");
        }
        node_cfg.state_machine.open(*_cfg.state_engine, detail::engine_range_of(descriptor._range));
    }
    node_cfg.config = _cfg.config;
    // Each group stages incoming snapshots and keeps its leader checkpoints
    // in its own subdirectory of the host's (file-install-snapshot
    // Requirement 3): a node deletes every staging and checkpoint entry in
    // its directory when it starts, so with one shared directory a group
    // created at run time wiped the transfers and checkpoints of every
    // group already running.
    if constexpr (requires { node_cfg.config._snapshot_staging_directory; } &&
                  std::formattable<GroupId, char>) {
        if (!node_cfg.config._snapshot_staging_directory.empty()) {
            node_cfg.config._snapshot_staging_directory /= std::format("group-{}", group);
        }
    }
    // A group never provisions (`group_scoped_types` shadows its manager with
    // `no_op_quorum_manager`), but `add_learner` and `promote_to_voter` consult
    // `topology()` and fail closed on a group with no declared target — which,
    // with the default empty topology, is every group. One unbounded target
    // under the default placement id is what lets a placement driver's
    // learner → promote sequence work at all. `no_op_quorum_manager` always
    // reports `healthy`, so the single-group quorum loop never acts on it.
    //
    // That holds only with the leader's process-liveness rule off: on its own
    // it counts a voter silent for `quorum_peer_dead_after` unreachable, which
    // against the unbounded target makes the group `critical`. The loop then
    // promoted any learner in the group behind the placement driver's back and
    // called `provision_node` on every assessment, in every group, each call
    // failing and logging an error. Membership here is the placement driver's
    // and capacity the host's `elastic_capacity_controller`'s, so a group has
    // no use for the rule: turn it off.
    if constexpr (requires { node_cfg.config._quorum_peer_dead_after; }) {
        node_cfg.config._quorum_peer_dead_after = std::chrono::milliseconds{0};
    }
    {
        using group_qm = decltype(node_cfg.quorum_manager);
        using pg = typename group_qm::placement_group_id_type;
        node_cfg.quorum_manager = group_qm{desired_topology<pg>{
            .groups = {
                {.group_id = pg{}, .target_count = std::numeric_limits<std::size_t>::max()}}}};
    }

    state->_node = std::make_unique<group_node_type>(std::move(node_cfg));
    if (!descriptor._voters.empty()) {
        if (descriptor._learners.empty()) {
            state->_node->set_cluster_configuration(descriptor._voters);
        } else {
            state->_node->set_cluster_configuration(descriptor._voters, descriptor._learners);
        }
    }
    install_admin_handler(*state);
    note_activity(*state);

    {
        std::unique_lock lock(_registry_mutex);
        auto [it, inserted] = _groups.emplace(group, state);
        if (!inserted) {
            throw unknown_shard_exception<GroupId>{group, "already exists on this node"};
        }
    }
    if (publish) {
        std::unique_lock lock(_map_mutex);
        _shard_map.upsert(descriptor);
    }

    // A group created after a merge tombstoned it is a deliberate re-creation
    // (an operator, or the placement driver placing a fresh replica here), so
    // the tombstone must go — otherwise the transport would drop its messages.
    {
        std::lock_guard lock(_tombstone_mutex);
        _tombstones.erase(group);
    }

    if (_running.load()) {
        state->_node->start();
    }
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::create_group(const GroupId& group,
                                                   const std::vector<node_id_type>& voters)
    -> void {
    create_group(descriptor_type{._group_id = group,
                                 ._range = unbounded_shard_range<Key>(),
                                 ._epoch = shard_epoch{},
                                 ._voters = voters,
                                 ._learners = {},
                                 ._leader_hint = std::nullopt});
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::destroy_group(const GroupId& group, tombstone_reason reason)
    -> bool {
    group_ptr state;
    {
        std::unique_lock lock(_registry_mutex);
        auto it = _groups.find(group);
        if (it == _groups.end()) {
            return false;
        }
        state = it->second;
        _groups.erase(it);
    }

    // Order matters. Mark it destroyed so a tick phase still holding this state
    // skips it, unregister so the transport stops delivering, then tombstone so
    // a message already in flight is dropped rather than re-creating the
    // replica through the unknown-group path, and only then drain and stop.
    state->_destroyed.store(true, std::memory_order_release);
    _demux.unregister_group(group);
    {
        std::lock_guard lock(_tombstone_mutex);
        _tombstones.insert(group, reason, std::chrono::system_clock::now());
    }
    persist_tombstones();
    report_local_layout();

    // Drain the group's own stripe so nothing is executing inside the node we
    // are about to destroy. `post_and_wait` refuses to run from that stripe,
    // which is exactly the case that would deadlock.
    if (auto executor = current_executor();
        executor && !executor->stopped() &&
        striped_serial_executor::current_stripe() != state->_stripe) {
        executor->post_and_wait(state->_stripe, [] {});
    }

    // Stopped, NOT reset. The drain above covers only work already queued on
    // the stripe: a tick that took its registry snapshot before the erase
    // still holds `state`, and posts its next phase after the drain returns.
    // The node is freed with the last reference, which the transport also
    // holds for the length of any dispatch already inside it.
    state->_node->stop();

    // A persistent group's keys live in the shared engine, not in its store,
    // so they outlive the node unless dropped. They must be: a replica
    // created again later would open the range, find a stale applied index,
    // and skip entries it never applied. A merged-away source never comes
    // through here; its keys are the survivor's now.
    if constexpr (detail::persistent_group_state_machine<Types>) {
        if (reason != tombstone_reason::merged_away) {
            state->_node->with_state_machine(
                [](typename Types::state_machine_type& sm) { sm.drop(); });
        }
    }

    {
        std::unique_lock lock(_map_mutex);
        _shard_map.erase_group(group);
    }
    if (_cfg.on_group_destroyed) {
        _cfg.on_group_destroyed(group);
    }
    return true;
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::has_group(const GroupId& group) const -> bool {
    std::shared_lock lock(_registry_mutex);
    return _groups.contains(group);
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::is_member_of(const GroupId& group) const -> bool {
    if (has_group(group)) {
        return true;
    }
    if (is_tombstoned(group)) {
        return false;
    }
    std::shared_lock lock(_map_mutex);
    const auto desc = _shard_map.find(group);
    return desc.has_value() && desc->has_replica(_cfg.node_id);
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::group_count() const -> std::size_t {
    std::shared_lock lock(_registry_mutex);
    return _groups.size();
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::group_ids() const -> std::vector<GroupId> {
    std::shared_lock lock(_registry_mutex);
    std::vector<GroupId> out;
    out.reserve(_groups.size());
    for (const auto& [id, _] : _groups) {
        out.push_back(id);
    }
    std::sort(out.begin(), out.end());
    return out;
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::group_node(const GroupId& group) -> group_node_type* {
    auto state = find_group(group);
    return state ? state->_node.get() : nullptr;
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::find_group(const GroupId& group) const -> group_ptr {
    std::shared_lock lock(_registry_mutex);
    auto it = _groups.find(group);
    return it == _groups.end() ? nullptr : it->second;
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::all_groups() const -> std::vector<group_ptr> {
    std::shared_lock lock(_registry_mutex);
    std::vector<group_ptr> out;
    out.reserve(_groups.size());
    for (const auto& [_, g] : _groups) {
        out.push_back(g);
    }
    return out;
}

// ─────────────────────────────────────────────────────────────────────────────
// Activity and hibernation
// ─────────────────────────────────────────────────────────────────────────────

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::now_ns() -> std::int64_t {
    return std::chrono::duration_cast<std::chrono::nanoseconds>(
               std::chrono::steady_clock::now().time_since_epoch())
        .count();
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::note_activity(group_state& g) -> void {
    g._last_activity_ns.store(now_ns(), std::memory_order_relaxed);
    g._hibernating.store(false, std::memory_order_relaxed);
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::note_activity(const GroupId& group) -> void {
    if (auto g = find_group(group)) {
        note_activity(*g);
    }
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::wake(const GroupId& group) -> bool {
    auto g = find_group(group);
    if (!g) {
        return false;
    }
    const bool was = g->_hibernating.load(std::memory_order_relaxed);
    note_activity(*g);
    return was;
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::is_hibernating(const GroupId& group) const -> bool {
    auto g = find_group(group);
    return g && g->_hibernating.load(std::memory_order_relaxed);
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::hibernating_count() const -> std::size_t {
    std::size_t n = 0;
    for (const auto& g : all_groups()) {
        if (g->_hibernating.load(std::memory_order_relaxed)) {
            ++n;
        }
    }
    return n;
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::hibernation_enabled(std::size_t group_count) const -> bool {
    switch (_cfg.hibernation) {
        case hibernation_mode::off:
            return false;
        case hibernation_mode::on:
            return true;
        case hibernation_mode::auto_above_group_count:
            return group_count > _cfg.hibernation_group_threshold;
    }
    return false;
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::leader_hibernate_after() const -> std::chrono::nanoseconds {
    const auto configured =
        _cfg.hibernate_after.value_or(std::chrono::duration_cast<std::chrono::milliseconds>(
            10 * _cfg.config.heartbeat_interval()));
    return std::chrono::duration_cast<std::chrono::nanoseconds>(configured);
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::follower_hibernate_after() const -> std::chrono::nanoseconds {
    // A follower must go quiet BEFORE it would campaign, or hibernating a
    // leader simply buys an election: the leader stops heartbeating, and the
    // followers' election timers fire long before the leader-side idle window
    // elapses. Half the minimum election timeout is comfortably inside that
    // bound and still several heartbeat intervals away from a live leader, so a
    // follower under an active leader never reaches it — and if a dropped
    // heartbeat does push it over, the next inbound message wakes it again at
    // no cost.
    //
    // This is the part of design §4.3's follower rule that can be implemented
    // without a wire signal. The design's own formulation — a follower that
    // "has been told the leader is hibernating" — needs a field on
    // AppendEntries that `raft.hpp` does not have and that Phase 4 is not
    // allowed to add.
    const auto election_min =
        std::chrono::duration_cast<std::chrono::nanoseconds>(_cfg.config.election_timeout_min());
    const auto half_election = election_min / 2;
    const auto leader_side = leader_hibernate_after();
    return half_election < leader_side ? half_election : leader_side;
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::hibernation_check_interval() const
    -> std::chrono::nanoseconds {
    if (_cfg.hibernation_check_interval) {
        return std::chrono::duration_cast<std::chrono::nanoseconds>(
            *_cfg.hibernation_check_interval);
    }
    return 10 * leader_hibernate_after();
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::liveness_check_due(const group_state& g,
                                                         std::int64_t now) const -> bool {
    // Task 12: "a leader failure still triggers an election" while
    // hibernating. A hibernating follower is not ticked, so its election timer
    // cannot fire, and a dead leader sends nothing that would wake it.
    //
    // The two sides are deliberately asymmetric. A sleeping LEADER wakes once
    // the interval has passed since it fell asleep, and its first tick sends
    // heartbeats. A sleeping FOLLOWER waits one maximum election timeout
    // longer, measured from the last message it received. That message came
    // no later than the moment its leader fell asleep, so a live leader's
    // heartbeat always arrives first and takes the follower out of
    // hibernation through the transport's observer, which resets its election
    // timer too. Only a follower whose leader stayed silent through the grace
    // period wakes on its own. Its election timer has long expired by then, so
    // its first tick campaigns.
    //
    // A symmetric check would wake both sides together, and the follower's
    // expired timer would win that race against the leader's first heartbeat
    // at every interval.
    const auto interval = hibernation_check_interval().count();
    if (g._hibernated_as_leader.load(std::memory_order_relaxed)) {
        return now - g._hibernated_since_ns.load(std::memory_order_relaxed) >= interval;
    }
    const auto grace =
        std::chrono::duration_cast<std::chrono::nanoseconds>(_cfg.config.election_timeout_max())
            .count();
    return now - g._last_activity_ns.load(std::memory_order_relaxed) >= interval + grace;
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::evaluate_hibernation(const std::vector<group_ptr>& groups)
    -> void {
    if (!hibernation_enabled(groups.size())) {
        for (const auto& g : groups) {
            g->_hibernating.store(false, std::memory_order_relaxed);
        }
        return;
    }

    const auto now = now_ns();
    const auto leader_window = leader_hibernate_after().count();
    const auto follower_window = follower_hibernate_after().count();

    for (const auto& g : groups) {
        // `groups` is this tick's snapshot, which can hold a group destroyed
        // since: its node is stopped, and there is nothing left to put to sleep.
        if (g->_hibernating.load(std::memory_order_relaxed) ||
            g->_destroyed.load(std::memory_order_acquire)) {
            continue;
        }
        const auto idle = now - g->_last_activity_ns.load(std::memory_order_relaxed);
        {
            std::lock_guard lock(g->_deferred_mutex);
            if (!g->_deferred.empty()) {
                continue;  // Work is queued; the group is not idle.
            }
        }
        // Eligibility, as close to design §4.3's rule as the signals allow.
        //
        // A CANDIDATE is mid-election and never eligible: hibernating it would
        // abandon the election it just started.
        //
        // A FOLLOWER that has never heard from a leader is not "quiet", it is
        // *leaderless* — the design's rule is that a follower hibernates when
        // it "heard from a hibernating leader within its election timeout", and
        // a follower with no known leader has heard from nobody. Hibernating it
        // would suppress exactly the election the group needs, and since a
        // freshly created group is in this state, it would suppress the FIRST
        // election too and the group would never start.
        //
        // A LEADER idle for ten heartbeat intervals has, by construction, had
        // nothing to replicate for that whole time: its heartbeats carried
        // everything it held. The remaining gap is an unreachable follower,
        // which the `match_index_of` check added in Phase 6 (task 15) closes.
        const auto role = g->_node->get_state();
        if (role == server_state::candidate) {
            continue;
        }
        if (role != server_state::leader && !g->_node->known_leader().has_value()) {
            continue;
        }
        const auto window = role == server_state::leader ? leader_window : follower_window;
        if (idle >= window) {
            g->_hibernated_since_ns.store(now, std::memory_order_relaxed);
            g->_hibernated_as_leader.store(role == server_state::leader, std::memory_order_relaxed);
            g->_hibernating.store(true, std::memory_order_relaxed);
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// The tick
// ─────────────────────────────────────────────────────────────────────────────

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::select_ready(std::vector<group_ptr>& hibernating_out)
    -> std::vector<group_ptr> {
    std::vector<group_ptr> ready;
    const auto now = now_ns();
    for (const auto& g : all_groups()) {
        if (g->_hibernating.load(std::memory_order_relaxed) && liveness_check_due(*g, now)) {
            note_activity(*g);
        }
        bool has_deferred = false;
        {
            std::lock_guard lock(g->_deferred_mutex);
            has_deferred = !g->_deferred.empty();
        }
        if (g->_hibernating.load(std::memory_order_relaxed) && !has_deferred) {
            hibernating_out.push_back(g);
        } else {
            ready.push_back(g);
        }
    }
    return ready;
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::run_phase(const std::vector<group_ptr>& ready,
                                                const std::function<void(group_state&)>& fn)
    -> void {
    if (ready.empty()) {
        return;
    }

    std::mutex m;
    std::condition_variable cv;
    std::size_t remaining = ready.size();

    // One copy for the whole phase: `stop()` may clear the member while this
    // phase is running, and the copy is what keeps the pool alive underneath it.
    auto executor = current_executor();
    if (!executor || executor->stopped()) {
        // No pool: the host is stopped, so there is nothing to serialise
        // against and running inline is equivalent.
        for (const auto& g : ready) {
            try {
                if (!g->_destroyed.load(std::memory_order_acquire)) {
                    fn(*g);
                }
            } catch (...) {
            }
        }
        return;
    }

    for (const auto& g : ready) {
        const bool queued = executor->post(g->_stripe, [&, g] {
            try {
                // Checked on the stripe, not when the phase is queued: a
                // destroy drains this stripe after setting the flag, so a
                // phase that runs after the drain is guaranteed to see it.
                if (!g->_destroyed.load(std::memory_order_acquire)) {
                    fn(*g);
                }
            } catch (...) {
                // One group's failure must not stall the whole tick: the
                // barrier below would never be reached, and every other group
                // would stop being driven. The node's own error handling has
                // already logged whatever this was.
            }
            // Notify INSIDE the lock: `m`, `cv` and `remaining` live on this
            // function's stack, and a notify after the unlock lets the waiter
            // return and unwind them while this thread is still inside
            // `notify_one()`. See the same fix in `striped_serial_executor`.
            std::lock_guard lock(m);
            --remaining;
            cv.notify_one();
        });
        if (!queued) {
            std::lock_guard lock(m);
            --remaining;
            cv.notify_one();
        }
    }

    std::unique_lock lock(m);
    cv.wait(lock, [&] { return remaining == 0; });
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::tick() -> tick_report {
    using clock = std::chrono::steady_clock;

    tick_report report;
    const auto batches_before = _batcher ? _batcher->batches_sent() : 0;
    const auto members_before = _batcher ? _batcher->members_sent() : 0;
    // How long the caller left this host unticked. A gap and a slow phase
    // both starve every leader here of heartbeats, and they have opposite
    // culprits (the driver versus this host's own work), so both are timed;
    // see warn_if_slow_tick().
    const auto tick_started = clock::now();
    const auto previous_tick_ns = _last_tick_started_ns.exchange(
        tick_started.time_since_epoch().count(), std::memory_order_relaxed);
    if (previous_tick_ns != 0) {
        report._gap_since_last_tick =
            tick_started - clock::time_point(clock::duration(previous_tick_ns));
    }
    std::vector<group_ptr> hibernating;
    auto ready = select_ready(hibernating);

    report._ready_count = ready.size();
    report._hibernating_count = hibernating.size();
    report._total_count = ready.size() + hibernating.size();

    // ── PHASE 1: persist ─────────────────────────────────────────────────────
    //
    // Strictly before send: never advertise an append that is not durably
    // taken. **The barrier itself is no longer here**, and the removed
    // `tick_batch_controller` is why — see the note where it used to be
    // declared in multi_raft.hpp. A barrier taken around this phase covers the
    // appends that happen *in* it, and almost none of them do: a proposal
    // appends on the client's thread and a follower on its transport's, and
    // neither is inside this window. `node` now takes the barrier at the
    // boundary where it advertises the append, which is the only place that
    // can see all of them.
    {
        const auto t0 = clock::now();
        run_phase(ready, [](group_state& g) {
            g._node->check_election_timeout();
            g._node->check_heartbeat_timeout();
        });
        report._persist_duration = clock::now() - t0;
    }

    // ── PHASE 2: send ────────────────────────────────────────────────────────
    {
        const auto t0 = clock::now();
        run_phase(ready, [this](group_state& g) {
            // Leadership is sampled here rather than pushed from `node`,
            // because `node` has no hook for it and adding one would widen the
            // consensus core's surface for a statistic.
            const bool leader = g._node->is_leader();
            const auto was = g._leader_since_ns.load(std::memory_order_relaxed);
            if (leader && was == 0) {
                g._leader_since_ns.store(now_ns(), std::memory_order_relaxed);
                publish_report(g);
            } else if (!leader && was != 0) {
                g._leader_since_ns.store(0, std::memory_order_relaxed);
                publish_report(g);
            }
            g._node->replicate_to_followers_if_due();
        });
        // Every AppendEntries this phase produced leaves now, so heartbeats
        // and tick-driven replication never wait past the tick that made
        // them (.kiro/specs/multi-raft-message-batching/ Requirement 3.1).
        if (_batcher) {
            _batcher->flush_all();
            report._batches_sent = _batcher->batches_sent() - batches_before;
            report._batched_members = _batcher->members_sent() - members_before;
        }
        report._send_duration = clock::now() - t0;
    }

    // ── PHASE 3: apply ───────────────────────────────────────────────────────
    //
    // Strictly after send, so a follower's copy is on the wire before the
    // leader spends time in the state machine. `node<Types>` applies committed
    // entries inline on whichever thread drove the commit, so what this phase
    // drains is the host's own per-group work — which from Phase 6 onward is
    // where admin-entry dispatch lands.
    {
        const auto t0 = clock::now();
        run_phase(ready, [](group_state& g) {
            // Apply latency is sampled per GROUP, around that group's share of
            // the phase — not around the phase as a whole. Nothing measured it
            // before, which is why `_p99_apply_latency` has been an unpopulated
            // field since the first draft.
            const auto group_start = clock::now();
            std::vector<std::function<void()>> work;
            {
                std::lock_guard lock(g._deferred_mutex);
                work.swap(g._deferred);
            }
            for (auto& w : work) {
                w();
            }
            g._apply_latency.record(
                std::chrono::duration_cast<std::chrono::nanoseconds>(clock::now() - group_start));
        });
        report._apply_duration = clock::now() - t0;
    }

    // The leader-side transaction resolver (multi-raft-transactions task 7):
    // the tick only says a pass is due. The pass itself proposes entries and
    // waits for them to commit, so it runs on the resolver's own thread; a
    // pass still running when the next falls due simply runs again after.
    if constexpr (is_transactional_state_machine_v<typename Types::state_machine_type>) {
        const auto now = clock::now();
        if (now - _last_resolver_run >= _cfg.resolver_interval) {
            _last_resolver_run = now;
            {
                std::lock_guard lock(_resolver_mutex);
                _resolver_due = true;
            }
            _resolver_cv.notify_one();
        }
    }

    // `_auto_align` merges waiting for colocation. Every tick, not every policy
    // interval: the wait is an operator's command in progress, and the
    // driver's alignment can land on any heartbeat.
    drive_pending_alignments();

    // ── PHASE 4: policy ──────────────────────────────────────────────────────
    {
        const auto t0 = clock::now();
        const auto now = clock::now();
        if (now - _last_policy_run >= _cfg.policy_interval) {
            _last_policy_run = now;
            report._policy_ran = true;

            // A merge whose target leader is unreachable leaves the source
            // frozen: unavailable but CORRECT, which is the right trade and
            // the one design §5.7 makes deliberately. What is not acceptable is
            // leaving an operator to guess, so it is surfaced by name.
            for (const auto& g : ready) {
                if (g->_operation.load(std::memory_order_relaxed) !=
                    shard_operation_state::merging_source) {
                    continue;
                }
                std::chrono::steady_clock::time_point frozen_at{};
                GroupId merge_target{};
                std::function<void()> redrive;
                {
                    std::lock_guard lock(g->_merge_mutex);
                    frozen_at = g->_merge_frozen_at;
                    merge_target = g->_merge_target.value_or(GroupId{});
                    redrive = g->_merge_redrive;
                }
                // The prepare's apply asks the target's leader to propose
                // `merge_commit` once. When leadership of the target moved
                // around that moment, nobody did, and nothing else ever
                // would: the source stayed frozen until an operator abandoned
                // the merge (multi_raft_txn_bank_test, 11 CI retries
                // 2026-11-06..07, "frozen for merge into 1" for 30 s). Ask
                // again on every policy tick; it is a no-op unless this
                // machine leads the target and no commit is under way.
                if (redrive) {
                    if (auto target = find_group(merge_target);
                        target && target->_node->is_leader()) {
                        defer_to_apply_phase(merge_target, std::move(redrive));
                    }
                }
                if (now - frozen_at >= _cfg.merge_stall_warning_after) {
                    _stalled_merges.fetch_add(1, std::memory_order_relaxed);
                    _cfg.metrics.set_metric_name("kythira.multiraft.merge.stalled");
                    _cfg.metrics.add_dimension("group", detail::describe_value(g->_group_id));
                    _cfg.metrics.add_dimension("target", detail::describe_value(merge_target));
                    _cfg.metrics.add_count(1);
                    _cfg.metrics.emit();
                    _cfg.logger.warning(
                        "Merge stalled: the source has been frozen past the warning threshold",
                        {{"source", detail::describe_value(g->_group_id)},
                         {"target", detail::describe_value(merge_target)},
                         {"frozen_ms",
                          std::to_string(
                              std::chrono::duration_cast<std::chrono::milliseconds>(now - frozen_at)
                                  .count())}});
                }
            }

            // Derive load RATES before anything reads them. `_reads` and
            // `_writes` are cumulative, and the policy tick is the only place
            // with two observations and the interval between them — so it is
            // the only place a per-second figure can be computed at all.
            for (const auto& g : ready) {
                update_load_rates(*g, now);
            }
            // Buckets after the rates, before the policy reads either: the
            // stats a policy sees this tick then describe the same window.
            if (_cfg.buckets._enabled) {
                for (const auto& g : ready) {
                    update_buckets(*g, now);
                }
            }

            // Rotate the latency windows here, on the policy tick, so that the
            // percentile a policy reads covers the last
            // `latency_window_count * policy_interval` and nothing older. A
            // lifetime percentile never decays, which would make any
            // latency-derived policy permanently sticky once a shard has had
            // one bad minute.
            for (const auto& g : ready) {
                g->_read_latency.rotate();
                g->_apply_latency.rotate();
            }

            evaluate_policy(ready);
        }
        report._policy_duration = clock::now() - t0;
    }

    // ── PHASE 5: heartbeat ───────────────────────────────────────────────────
    //
    // After policy, deliberately. A shard that this tick's policy just put into
    // `splitting` should be reported as splitting rather than as stable — the
    // driver can then decline to compute an operator that would only be
    // skipped.
    flush_driver_reports();
    maybe_heartbeat();

    evaluate_hibernation(ready);
    if (_batcher) {
        // `_cfg.metrics` is shared with the transaction metrics, which other
        // threads emit under this mutex.
        std::lock_guard lock(_txn_metrics_mutex);
        _batching_metrics.publish(*_batcher, _cfg.metrics);
    }
    warn_if_slow_tick(report);
    return report;
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::warn_if_slow_tick(const tick_report& report) -> void {
    // Half the shortest election timeout: a leader whose host goes that long
    // without driving it is already close to being voted out by followers
    // that stopped hearing from it. A healthy tick takes microseconds, so this
    // never fires on a merely busy machine, only on a stall worth explaining
    // (multi_raft_split_integration_test, 2026-11-18: a leader's tick went
    // silent for 430 ms right after it proposed a split, a follower won the
    // next election, and nothing in the log said where the time went).
    const auto threshold =
        std::chrono::duration_cast<std::chrono::nanoseconds>(_cfg.config.election_timeout_min()) /
        2;
    if (report.total_duration() < threshold && report._gap_since_last_tick < threshold) {
        return;
    }
    const auto ms = [](std::chrono::nanoseconds d) {
        return std::to_string(std::chrono::duration_cast<std::chrono::milliseconds>(d).count());
    };
    _slow_ticks.fetch_add(1, std::memory_order_relaxed);
    _cfg.logger.warning("Slow tick: leaders on this host went without heartbeats",
                        {{"gap_since_last_tick_ms", ms(report._gap_since_last_tick)},
                         {"persist_ms", ms(report._persist_duration)},
                         {"send_ms", ms(report._send_duration)},
                         {"apply_ms", ms(report._apply_duration)},
                         {"policy_ms", ms(report._policy_duration)},
                         {"threshold_ms", ms(threshold)},
                         {"groups", std::to_string(report._ready_count)}});
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::flush_driver_reports() -> void {
    std::vector<pending_driver_report> pending;
    {
        std::lock_guard lock(_driver_reports_mutex);
        pending.swap(_driver_reports);
    }
    for (auto& r : pending) {
        // Every replica applies; only the leader reports — N copies of the
        // same fact would tell the driver nothing extra.
        const auto g = find_group(r._group);
        if (!g || !g->_node || g->_destroyed.load(std::memory_order_acquire) ||
            !g->_node->is_leader()) {
            continue;
        }
        try {
            r._send();
        } catch (const std::exception& e) {
            _cfg.logger.warning(std::string("multi_raft: placement driver report failed: ") +
                                e.what());
        }
    }
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::update_load_rates(group_state& g,
                                                        std::chrono::steady_clock::time_point now)
    -> void {
    const auto reads = g._reads.load(std::memory_order_relaxed);
    const auto writes = g._writes.load(std::memory_order_relaxed);
    const auto read_bytes = g._read_bytes.load(std::memory_order_relaxed);
    const auto write_bytes = g._write_bytes.load(std::memory_order_relaxed);

    if (g._rate_sampled_at.time_since_epoch().count() == 0) {
        // First observation: a rate needs an interval, and there is not one
        // yet. Reporting the cumulative count here would be a figure with the
        // wrong units, which is worse than reporting zero.
        g._rate_sampled_at = now;
        g._prev_reads = reads;
        g._prev_writes = writes;
        g._prev_read_bytes = read_bytes;
        g._prev_write_bytes = write_bytes;
        return;
    }

    const auto seconds =
        std::chrono::duration_cast<std::chrono::duration<double>>(now - g._rate_sampled_at).count();
    if (seconds <= 0.0) {
        return;
    }

    const auto rate = [seconds](std::uint64_t current, std::uint64_t previous) {
        // Counters only ever advance, but a shard whose replica was destroyed
        // and re-created starts again from zero, and a negative "rate" would
        // read as a shard going quiet rather than as a shard that restarted.
        return current >= previous ? static_cast<double>(current - previous) / seconds : 0.0;
    };

    g._read_qps.store(rate(reads, g._prev_reads), std::memory_order_relaxed);
    g._write_qps.store(rate(writes, g._prev_writes), std::memory_order_relaxed);
    g._read_bytes_per_sec.store(rate(read_bytes, g._prev_read_bytes), std::memory_order_relaxed);
    g._write_bytes_per_sec.store(rate(write_bytes, g._prev_write_bytes), std::memory_order_relaxed);

    g._rate_sampled_at = now;
    g._prev_reads = reads;
    g._prev_writes = writes;
    g._prev_read_bytes = read_bytes;
    g._prev_write_bytes = write_bytes;

    // Channel (c′) advances on the same tick, off the rates just computed.
    if (_cfg.load_split._enabled) {
        std::vector<hot_key_sample<Key>> samples;
        {
            std::lock_guard lock(g._sampler_mutex);
            samples = g._load_sampler.evaluate(
                g._read_qps.load(std::memory_order_relaxed),
                g._write_qps.load(std::memory_order_relaxed),
                g._read_bytes_per_sec.load(std::memory_order_relaxed),
                g._write_bytes_per_sec.load(std::memory_order_relaxed), now);
            // Published unconditionally, empty included: a stale hot key left
            // in place would keep proposing a split at a boundary the sampler
            // has since stopped believing in.
            g._hot_keys = samples;
        }
    }
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::update_buckets(group_state& g,
                                                     std::chrono::steady_clock::time_point now)
    -> void {
    if (!g._bucket_set) {
        return;
    }
    // Sampled BEFORE taking `_bucket_mutex`: `is_leader()` takes the node's
    // mutex, and the apply path takes `_bucket_mutex` while holding that one.
    const bool leader = g._node && !g._destroyed.load(std::memory_order_acquire) &&
                        !is_oracle_group(g._group_id) && g._node->is_leader();
    if (!leader) {
        // Leader-local (Requirement 4.1): a follower neither counts nor
        // reports, and starts from nothing if it leads again.
        if (g._buckets_led.exchange(false, std::memory_order_acq_rel)) {
            std::lock_guard lock(g._bucket_mutex);
            g._bucket_set->reset(g._bucket_range, {}, now);
        }
        return;
    }

    const auto range = g._descriptor._range;
    bool rebuilt = false;
    {
        std::lock_guard lock(g._bucket_mutex);
        if (!g._buckets_led.load(std::memory_order_relaxed) || !(g._bucket_range == range)) {
            // Newly leading, or the range moved under a split or merge. Start
            // over on the current range, from the inherited boundaries when a
            // split or merge left some.
            auto inherited = std::exchange(g._inherited_boundaries, std::nullopt);
            const bool have = inherited.has_value() && !inherited->empty();
            g._bucket_set->reset(range, have ? std::move(*inherited) : std::vector<Key>{}, now);
            g._bucket_range = range;
            // Inherited boundaries count as a fresh cut, so a hot child can be
            // split again at once rather than after a refresh interval; with
            // none, cut on this policy phase.
            g._buckets_refreshed_at = have ? now : std::chrono::steady_clock::time_point{};
            g._buckets_led.store(true, std::memory_order_release);
            rebuilt = true;
        }
    }
    if (!rebuilt) {
        g._bucket_set->roll(now);
    }

    // Re-cut every refresh interval, and on every phase while the set is
    // still one bucket: a new leader of a state machine without split hooks
    // has an empty reservoir at first, and waiting a whole interval for its
    // first cut would leave a minute with no location for the load.
    const bool due = g._buckets_refreshed_at == std::chrono::steady_clock::time_point{} ||
                     now - g._buckets_refreshed_at >= _cfg.buckets._refresh_interval ||
                     g._bucket_set->bucket_count() == 1;
    if (due) {
        // No candidates at all keeps the current cut rather than collapsing it
        // to one bucket: "nothing to suggest right now" is not evidence the
        // old boundaries stopped being useful.
        if (auto candidates = bucket_candidates(g, range); !candidates.empty()) {
            (void)g._bucket_set->refresh(std::move(candidates), now);
        }
        g._buckets_refreshed_at = now;
    }

    const auto snapshot = g._bucket_set->snapshot();
    const bool measured = g._bucket_set->window_covered() > std::chrono::steady_clock::duration{};

    // Requirement 5.3: one series per shard, the busiest bucket's share,
    // rather than one per bucket, which would multiply cardinality by up to
    // 256. Nothing until a slot has closed: a share of no evidence is noise.
    if (measured) {
        _cfg.metrics.set_metric_name("kythira.multiraft.shard.hottest_bucket_share");
        _cfg.metrics.add_dimension("group", detail::describe_value(g._group_id));
        _cfg.metrics.add_value(hottest_bucket_share(snapshot));
        _cfg.metrics.emit();
    }

    // Requirement 6.2: when no boundary balances the load, it sits inside one
    // bucket, so the sampler takes its candidates from that bucket alone. The
    // policy declines the bucket split in exactly this case, on the same
    // one-sided rule, so the two never disagree about whose turn it is.
    if (_cfg.load_split._enabled) {
        std::optional<shard_range<Key>> restriction;
        if (measured) {
            const auto cut = best_bucket_cut(snapshot);
            const auto hot = hottest_bucket(snapshot);
            if (cut.has_value() && hot.has_value() && snapshot[*hot].qps() > 0.0 &&
                cut->one_sided_fraction() > _cfg.load_split._one_sided_fraction) {
                restriction = snapshot[*hot].range();
            }
        }
        std::lock_guard lock(g._sampler_mutex);
        g._load_sampler.restrict_to(std::move(restriction));
    }
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::bucket_candidates(group_state& g,
                                                        const shard_range<Key>& range)
    -> std::vector<Key> {
    const auto max = _cfg.buckets._target_buckets - 1;
    std::vector<Key> keys;
    // Requirement 2.1. `suggest_split_keys` is leader-only and advisory, so
    // calling it off the request path takes on no determinism obligation;
    // `can_split_at` keeps a boundary from sitting where no split could go.
    if constexpr (split_policy_state_machine<typename Types::state_machine_type, Key>) {
        g._node->with_state_machine([&](typename Types::state_machine_type& sm) {
            for (auto& k : sm.suggest_split_keys(max)) {
                if (range.is_interior(k) && sm.can_split_at(k)) {
                    keys.push_back(std::move(k));
                }
            }
        });
        keys = bucket_set<Key>::normalize_boundaries(std::move(keys), range, max);
    }
    // Requirement 2.2: fewer than two usable keys falls back to the traffic,
    // unless the traffic has even less to say.
    if (keys.size() < 2) {
        auto traffic = g._bucket_set->reservoir_boundaries();
        if (traffic.size() > keys.size()) {
            keys = std::move(traffic);
        }
    }
    return keys;
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::inherit_split_buckets(
    group_state& parent, const std::vector<descriptor_type>& children) -> void {
    if (!parent._bucket_set || !parent._buckets_led.load(std::memory_order_acquire)) {
        return;  // only the replica that measured the parent has boundaries
    }
    const auto boundaries = parent._bucket_set->boundaries();
    const auto max = _cfg.buckets._target_buckets - 1;
    for (const auto& child : children) {
        group_ptr held;
        group_state* state = &parent;
        if (!(child._group_id == parent._group_id)) {
            held = find_group(child._group_id);
            if (!held || !held->_bucket_set) {
                continue;
            }
            state = held.get();
        }
        // Strictly inside the child's range; the child starts at version 1
        // with empty counters when its leader builds the set.
        auto inside = bucket_set<Key>::normalize_boundaries(boundaries, child._range, max);
        std::lock_guard lock(state->_bucket_mutex);
        state->_inherited_boundaries = std::move(inside);
    }
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::inherit_merge_buckets(group_state& target,
                                                            group_state& source,
                                                            const shard_range<Key>& merged)
    -> void {
    if (!target._bucket_set) {
        return;
    }
    const bool target_led = target._buckets_led.load(std::memory_order_acquire);
    const bool source_led =
        source._bucket_set && source._buckets_led.load(std::memory_order_acquire);
    if (!target_led && !source_led) {
        return;
    }
    std::vector<Key> own;
    std::vector<bucket_counts> own_counts;
    auto own_range = target._descriptor._range;
    if (target_led) {
        own = target._bucket_set->boundaries();
        own_counts = target._bucket_set->window_counts();
    }
    const auto absorbed = source_led ? source._bucket_set->boundaries() : std::vector<Key>{};
    auto boundaries = bucket_set<Key>::merge_boundaries(merged, own_range, own, own_counts,
                                                        absorbed, _cfg.buckets._target_buckets - 1);
    std::lock_guard lock(target._bucket_mutex);
    target._inherited_boundaries = std::move(boundaries);
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::evaluate_policy(const std::vector<group_ptr>& ready) -> void {
    if (!_automatic_enabled.load() || (!_cfg.evaluate_split && !_cfg.evaluate_merge)) {
        return;
    }

    for (const auto& g : ready) {
        if (is_oracle_group(g->_group_id)) {
            continue;  // never split or merged (Requirement 7.2)
        }
        if (!g->_node || g->_destroyed.load(std::memory_order_acquire) || !g->_node->is_leader()) {
            // Leader-only. The policy's answer is frozen into the entry every
            // replica applies, so exactly one replica may decide — and the
            // leader is the only one that can propose.
            continue;
        }
        // The kill switch and the freeze are checked here as well as inside
        // `admit`, so a frozen shard is never even evaluated: an operator who
        // froze a shard should not see policy activity against it in the logs.
        //
        // A shard held by a HIGHER channel is the exception, and is evaluated:
        // if the policy would have acted, the arbiter refuses it as preempted
        // and logs which channel outranked it (Requirement 17.6). Skipping it
        // here would discard the loser silently, and "why didn't my policy
        // fire" would have no answer in the logs.
        if (g->_frozen.load(std::memory_order_relaxed)) {
            continue;
        }
        if (g->_operation.load(std::memory_order_relaxed) != shard_operation_state::stable &&
            !preempting_channel(*g, signal_channel::policy).has_value()) {
            continue;
        }

        auto stats = stats_for(g->_group_id);
        if (!stats.has_value()) {
            continue;
        }

        if (_cfg.evaluate_split) {
            const auto decision = _cfg.evaluate_split(*stats);
            if (decision.should_split()) {
                split_options options{};
                options._channel = signal_channel::policy;
                options._reason = decision.reason();
                options._policy = decision.policy();
                // A load split ALWAYS scatters: children whose leaders both
                // land on the machine that was already hot have accomplished
                // exactly nothing (Requirement 8.6).
                options._scatter_children = decision.reason() == split_reason::read_load ||
                                            decision.reason() == split_reason::write_load;
                // Fire and forget: the arbiter's gates decide whether it
                // happens, and a rejection is already logged with its gate.
                std::ignore = split_shard(g->_group_id, decision.at_keys(), options,
                                          std::chrono::seconds{30});
                continue;
            }
        }

        if (_cfg.evaluate_merge) {
            // Only a left-adjacent sibling can be a merge SOURCE for this
            // shard, and only if this node holds it too — colocation is a
            // precondition and checking it here saves a rejection.
            std::optional<descriptor_type> sibling;
            {
                std::shared_lock lock(_map_mutex);
                sibling = _shard_map.left_sibling(g->_group_id);
            }
            if (!sibling.has_value()) {
                continue;
            }
            auto sibling_stats = stats_for(sibling->_group_id);
            if (!sibling_stats.has_value()) {
                continue;
            }
            const auto decision = _cfg.evaluate_merge(*stats, *sibling_stats);
            if (decision.vetoed()) {
                // Counted, not merely skipped. A veto and an abstention both
                // leave the merge unproposed, and only one of them is a policy
                // actively holding the cluster back — which is the difference
                // an operator needs when merges have stopped happening.
                note_merge_veto(g->_group_id, decision.policy(), decision.reason());
                continue;
            }
            if (decision.should_merge()) {
                merge_options options{};
                options._channel = signal_channel::policy;
                options._reason = decision.reason();
                options._policy = decision.policy();
                _cfg.metrics.set_metric_name("kythira.multiraft.merge.proposed");
                _cfg.metrics.add_dimension("group", detail::describe_value(g->_group_id));
                _cfg.metrics.add_dimension("reason", to_string(decision.reason()));
                _cfg.metrics.add_dimension("channel", to_string(signal_channel::policy));
                _cfg.metrics.add_dimension("policy", policy_label(decision.policy()));
                _cfg.metrics.add_count(1);
                _cfg.metrics.emit();
                std::ignore = merge_shards(sibling->_group_id, g->_group_id, options,
                                           std::chrono::seconds{30});
            }
        }
    }
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::note_merge_veto(const GroupId& group, const char* policy,
                                                      merge_reason reason) -> void {
    const auto label = policy_label(policy);
    {
        std::lock_guard lock(_rejection_mutex);
        ++_merge_vetoes[label];
    }
    _cfg.logger.info("merge_vetoed", {{"group", detail::describe_value(group)},
                                      {"policy", label},
                                      {"reason", to_string(reason)}});
    _cfg.metrics.set_metric_name("kythira.multiraft.merge.vetoed");
    _cfg.metrics.add_dimension("group", detail::describe_value(group));
    _cfg.metrics.add_dimension("policy", label);
    _cfg.metrics.add_count(1);
    _cfg.metrics.emit();
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::load_sampler_state_of(const GroupId& group) const
    -> std::optional<load_sampler_state> {
    auto g = find_group(group);
    if (!g) {
        return std::nullopt;
    }
    std::lock_guard lock(g->_sampler_mutex);
    return g->_load_sampler.state();
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::load_sampler_counters(const GroupId& group) const
    -> std::optional<std::array<std::uint64_t, 4>> {
    auto g = find_group(group);
    if (!g) {
        return std::nullopt;
    }
    std::lock_guard lock(g->_sampler_mutex);
    return std::array<std::uint64_t, 4>{
        g->_load_sampler.windows_started(), g->_load_sampler.abandoned_spike_count(),
        g->_load_sampler.single_hot_key_count(), g->_load_sampler.proposal_count()};
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::merge_veto_count(const std::string& policy) const
    -> std::uint64_t {
    std::lock_guard lock(_rejection_mutex);
    auto it = _merge_vetoes.find(policy);
    return it == _merge_vetoes.end() ? 0 : it->second;
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::merge_veto_count() const -> std::uint64_t {
    std::lock_guard lock(_rejection_mutex);
    std::uint64_t total = 0;
    for (const auto& [_, n] : _merge_vetoes) {
        total += n;
    }
    return total;
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::defer_to_apply_phase(const GroupId& group,
                                                           std::function<void()> work) -> bool {
    auto g = find_group(group);
    if (!g) {
        return false;
    }
    {
        std::lock_guard lock(g->_deferred_mutex);
        g->_deferred.push_back(std::move(work));
    }
    // Deferred work is itself activity: a hibernating group with queued work
    // would otherwise never be selected to run it.
    note_activity(*g);
    return true;
}

// ─────────────────────────────────────────────────────────────────────────────
// The arbiter (design §6.6)
// ─────────────────────────────────────────────────────────────────────────────

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::note_rejection(const GroupId& group, arbiter_gate gate,
                                                     signal_channel channel, const char* operation,
                                                     std::optional<signal_channel> preempted_by)
    -> void {
    {
        std::lock_guard lock(_rejection_mutex);
        ++_rejections[static_cast<std::uint8_t>(gate)];
    }
    // Every decision, accepted or rejected, gets a line AND a metric with the
    // reason as a dimension (Requirement 17.7). Thresholds are untunable
    // without this: an operator who cannot see `split.rejected{gate=cooldown}`
    // will conclude the feature is broken.
    //
    // A preempted loser additionally names the channel that outranked it
    // (Requirement 17.6): "why didn't my policy fire" is answered by seeing
    // that the placement driver or an operator held the shard.
    std::vector<std::pair<std::string, std::string>> fields{
        {"group", detail::describe_value(group)},
        {"gate", to_string(gate)},
        {"channel", to_string(channel)}};
    if (preempted_by.has_value()) {
        fields.emplace_back("preempted_by", to_string(*preempted_by));
    }
    std::vector<std::pair<std::string_view, std::string_view>> view(fields.begin(), fields.end());
    _cfg.logger.info(std::string{operation} + ".rejected", view);
    _cfg.metrics.set_metric_name(std::string{"kythira.multiraft."} + operation + ".rejected");
    for (const auto& [name, value] : fields) {
        _cfg.metrics.add_dimension(name, value);
    }
    _cfg.metrics.add_count(1);
    _cfg.metrics.emit();
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::operations_in_flight() const -> std::size_t {
    std::size_t n = 0;
    for (const auto& g : all_groups()) {
        switch (g->_operation.load(std::memory_order_relaxed)) {
            case shard_operation_state::splitting:
            case shard_operation_state::merging_source:
            case shard_operation_state::merging_target:
                ++n;
                break;
            default:
                break;
        }
    }
    return n;
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::preempting_channel(const group_state& g,
                                                         signal_channel channel) const
    -> std::optional<signal_channel> {
    // An admin command that has been accepted and has not resolved suspends
    // the automatic channels for the shards it affects (Requirement 17.3),
    // even while it is not yet itself holding the operation state — an
    // `_auto_align` merge spends its whole alignment wait in exactly that
    // position, and a policy split landing in the middle of it would move the
    // epoch the merge is waiting to propose against.
    if (channel != signal_channel::admin && g._admin_holds.load(std::memory_order_acquire) > 0) {
        return signal_channel::admin;
    }
    switch (g._operation.load(std::memory_order_acquire)) {
        case shard_operation_state::splitting:
        case shard_operation_state::merging_source:
        case shard_operation_state::merging_target: {
            const auto holder = g._holder.load(std::memory_order_acquire);
            if (outranks(holder, channel)) {
                return holder;
            }
            return std::nullopt;
        }
        default:
            return std::nullopt;
    }
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::admit(group_state& g, signal_channel channel,
                                            shard_operation_state to, bool override_cooldown)
    -> arbiter_decision<GroupId> {
    using decision = arbiter_decision<GroupId>;

    // The kill switch stops the AUTOMATIC channels only. An operator who has
    // turned it off wants the cluster to stop moving on its own, not to lose
    // their own escape hatch.
    if (channel != signal_channel::admin && !_automatic_enabled.load()) {
        return decision{
            ._admitted = false, ._gate = arbiter_gate::globally_disabled, ._channel = channel};
    }

    // `freeze_shard` blocks the automatic channels and not admin, for the same
    // reason.
    if (channel != signal_channel::admin && g._frozen.load(std::memory_order_relaxed)) {
        return decision{._admitted = false, ._gate = arbiter_gate::state, ._channel = channel};
    }

    // Precedence, ahead of every gate that is about timing or load: a loser to
    // a higher-precedence channel is told so by name, not by whichever
    // incidental gate it would also have tripped (Requirement 17.6).
    if (auto by = preempting_channel(g, channel)) {
        return decision{._admitted = false,
                        ._gate = arbiter_gate::preempted,
                        ._channel = channel,
                        ._preempted_by = by};
    }

    // The cooldown. Enforced HERE, by the host, so that a custom policy which
    // forgets it still cannot oscillate — the one knob whose misconfiguration
    // is unbounded gets defence in depth.
    if (!override_cooldown) {
        const auto now = now_ns();
        const auto interval =
            std::chrono::duration_cast<std::chrono::nanoseconds>(_cfg.split_merge_interval).count();
        const auto last_split = g._last_split_ns.load(std::memory_order_relaxed);
        const auto last_merge = g._last_merge_ns.load(std::memory_order_relaxed);
        if ((last_split != 0 && now - last_split < interval) ||
            (last_merge != 0 && now - last_merge < interval)) {
            return decision{
                ._admitted = false, ._gate = arbiter_gate::cooldown, ._channel = channel};
        }
    }

    // The concurrency limit, checked BEFORE the transition and never enforced
    // by aborting something already committed.
    if (operations_in_flight() >= _cfg.max_concurrent_split_merge) {
        return decision{
            ._admitted = false, ._gate = arbiter_gate::concurrency_limit, ._channel = channel};
    }

    // The capacity gate (`.kiro/specs/elastic-shard-capacity/` Requirement 6).
    // Splits only — a merge reduces consumption — and every channel, admin
    // included: a machine that cannot write a child's snapshot cannot write it
    // for an administrator either. It consults the local probe and nothing
    // else; a split never waits on, or calls, anything that provisions.
    if (to == shard_operation_state::splitting && capacity_gate_refuses(g)) {
        g._capacity_refusals.fetch_add(1, std::memory_order_relaxed);
        return decision{._admitted = false, ._gate = arbiter_gate::capacity, ._channel = channel};
    }

    // The state gate is a TRANSITION, not a check. Two channels racing in the
    // same interval cannot both proceed, because only one compare-exchange can
    // win — conflicting operations are impossible by construction rather than
    // by check-then-act.
    //
    // The holder is published right after the transition. A reader landing
    // between the two sees the previous holder, which can only cost it a
    // `state` refusal where `preempted` would have been more precise — never
    // an admission.
    auto expected = shard_operation_state::stable;
    if (g._operation.compare_exchange_strong(expected, to)) {
        g._holder.store(channel, std::memory_order_release);
        return decision{._admitted = true, ._gate = arbiter_gate::admitted, ._channel = channel};
    }

    // `frozen` admits an explicit admin command and nothing else, transitioning
    // straight into the operation. `release` puts it back to `frozen` rather
    // than to `stable`, so the operator's freeze survives their own command.
    if (channel == signal_channel::admin) {
        auto frozen = shard_operation_state::frozen;
        if (g._operation.compare_exchange_strong(frozen, to)) {
            g._holder.store(channel, std::memory_order_release);
            return decision{
                ._admitted = true, ._gate = arbiter_gate::admitted, ._channel = channel};
        }
    }

    // Lost the transition. If the winner outranks this channel, that is a
    // preemption and is reported as one; otherwise the winner was an equal or
    // lower channel that got there first, and a proposed operation is never
    // aborted to make room (Requirement 17.4) — the plain state gate.
    if (auto by = preempting_channel(g, channel)) {
        return decision{._admitted = false,
                        ._gate = arbiter_gate::preempted,
                        ._channel = channel,
                        ._preempted_by = by};
    }
    return decision{._admitted = false, ._gate = arbiter_gate::state, ._channel = channel};
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::capacity_gate_refuses(group_state& g) -> bool {
    // Unset floor: the gate does not exist. No probe: the host does not know
    // its free space, and refusing every split on a guess would be worse than
    // not gating — so that is "open" too, not "closed".
    if (!_cfg.split_capacity_floor_bytes.has_value() || !_cfg.capacity_probe) {
        return false;
    }
    const auto floor = *_cfg.split_capacity_floor_bytes;
    const auto available = _cfg.capacity_probe().second;
    if (available < floor) {
        return true;
    }

    // The projected shortfall: the children's synthetic snapshots together
    // hold what the parent holds, so the parent's approximate size is the
    // estimate of what the split is about to write. Only a state machine with
    // sizing hooks can say; without them the floor check above is all there is.
    std::uint64_t projected = 0;
    if constexpr (split_policy_state_machine<typename Types::state_machine_type, Key>) {
        if (g._node) {
            g._node->with_state_machine([&](typename Types::state_machine_type& sm) {
                projected = static_cast<std::uint64_t>(sm.approximate_size_bytes());
            });
        }
    }
    return available - floor < projected;
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::release(group_state& g) -> void {
    // A shard an operator froze returns to FROZEN, not to stable: an admin
    // command run against a frozen shard must not quietly thaw it.
    g._operation.store(g._frozen.load(std::memory_order_relaxed) ? shard_operation_state::frozen
                                                                 : shard_operation_state::stable);
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::would_admit(const GroupId& group,
                                                  signal_channel channel) const
    -> arbiter_decision<GroupId> {
    using decision = arbiter_decision<GroupId>;
    auto g = find_group(group);
    if (!g) {
        return decision{._admitted = false, ._gate = arbiter_gate::state, ._channel = channel};
    }
    if (channel != signal_channel::admin && !_automatic_enabled.load()) {
        return decision{
            ._admitted = false, ._gate = arbiter_gate::globally_disabled, ._channel = channel};
    }
    if (channel != signal_channel::admin && g->_frozen.load(std::memory_order_relaxed)) {
        return decision{._admitted = false, ._gate = arbiter_gate::state, ._channel = channel};
    }
    if (auto by = preempting_channel(*g, channel)) {
        return decision{._admitted = false,
                        ._gate = arbiter_gate::preempted,
                        ._channel = channel,
                        ._preempted_by = by};
    }
    const auto state = g->_operation.load(std::memory_order_relaxed);
    const bool startable =
        state == shard_operation_state::stable ||
        (channel == signal_channel::admin && state == shard_operation_state::frozen);
    if (!startable) {
        return decision{._admitted = false, ._gate = arbiter_gate::state, ._channel = channel};
    }
    const auto now = now_ns();
    const auto interval =
        std::chrono::duration_cast<std::chrono::nanoseconds>(_cfg.split_merge_interval).count();
    const auto last_split = g->_last_split_ns.load(std::memory_order_relaxed);
    const auto last_merge = g->_last_merge_ns.load(std::memory_order_relaxed);
    if ((last_split != 0 && now - last_split < interval) ||
        (last_merge != 0 && now - last_merge < interval)) {
        return decision{._admitted = false, ._gate = arbiter_gate::cooldown, ._channel = channel};
    }
    if (operations_in_flight() >= _cfg.max_concurrent_split_merge) {
        return decision{
            ._admitted = false, ._gate = arbiter_gate::concurrency_limit, ._channel = channel};
    }
    return decision{._admitted = true, ._gate = arbiter_gate::admitted, ._channel = channel};
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::freeze_shard(const GroupId& group) -> bool {
    auto g = find_group(group);
    if (!g) {
        return false;
    }
    g->_frozen.store(true, std::memory_order_relaxed);
    auto expected = shard_operation_state::stable;
    // Only an idle shard changes state now; one mid-operation picks the frozen
    // state up when it releases.
    std::ignore = g->_operation.compare_exchange_strong(expected, shard_operation_state::frozen);
    _cfg.logger.info("Shard frozen: automatic channels blocked, admin commands still accepted",
                     {{"group", detail::describe_value(group)}});
    return true;
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::thaw_shard(const GroupId& group) -> bool {
    auto g = find_group(group);
    if (!g) {
        return false;
    }
    g->_frozen.store(false, std::memory_order_relaxed);
    auto expected = shard_operation_state::frozen;
    std::ignore = g->_operation.compare_exchange_strong(expected, shard_operation_state::stable);
    _cfg.logger.info("Shard thawed", {{"group", detail::describe_value(group)}});
    return true;
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::set_automatic_split_merge_enabled(bool enabled) -> void {
    _automatic_enabled.store(enabled);
    _cfg.logger.info(enabled ? "Automatic split and merge enabled"
                             : "Automatic split and merge disabled; admin commands unaffected",
                     {});
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::automatic_split_merge_enabled() const -> bool {
    return _automatic_enabled.load();
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::rejection_count(arbiter_gate gate) const -> std::uint64_t {
    std::lock_guard lock(_rejection_mutex);
    auto it = _rejections.find(static_cast<std::uint8_t>(gate));
    return it == _rejections.end() ? 0 : it->second;
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::set_report_listener(
    std::function<void(const group_report<GroupId, node_id_type>&)> listener) -> void {
    _report_listener = std::move(listener);
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::publish_report(group_state& g) -> void {
    if (!_report_listener || !g._node) {
        return;
    }
    group_report<GroupId, node_id_type> report{
        ._group_id = g._group_id,
        ._role = g._node->get_state(),
        ._term = static_cast<std::uint64_t>(g._node->get_current_term()),
        ._commit_index = static_cast<std::uint64_t>(g._node->last_applied_index()),
        ._voters = g._descriptor._voters,
        ._operation = g._operation.load(std::memory_order_relaxed)};
    _report_listener(report);
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::stats_for(const GroupId& group) const
    -> std::optional<shard_stats<GroupId, Key, node_id_type>> {
    auto g = find_group(group);
    if (!g || !g->_node) {
        return std::nullopt;
    }

    shard_stats<GroupId, Key, node_id_type> stats;
    stats._descriptor = g->_descriptor;
    stats._last_applied_index = g->_node->last_applied_index();

    // Sizes come from the state machine's extension, and `_size_available`
    // stays false without it. That flag is deliberate: a silent no-op is the
    // worst failure mode a policy layer can have, so the absence is a fact the
    // policy can see rather than a zero it would misread as "small".
    if constexpr (split_policy_state_machine<typename Types::state_machine_type, Key>) {
        g->_node->with_state_machine([&](typename Types::state_machine_type& sm) {
            stats._approximate_size_bytes = sm.approximate_size_bytes();
            stats._approximate_key_count = sm.approximate_key_count();
        });
        stats._size_available = true;
    }

    // Load is measured HERE, at the routing layer, which is what makes
    // load-based split work for any state machine — including one with no
    // sizing hooks at all.
    stats._read_qps = g->_read_qps.load(std::memory_order_relaxed);
    stats._write_qps = g->_write_qps.load(std::memory_order_relaxed);
    stats._read_bytes_per_sec = g->_read_bytes_per_sec.load(std::memory_order_relaxed);
    stats._write_bytes_per_sec = g->_write_bytes_per_sec.load(std::memory_order_relaxed);
    {
        std::lock_guard lock(g->_sampler_mutex);
        stats._hot_key_samples = g->_hot_keys;
    }
    // Empty unless this replica leads and has built its set (Requirement 1.3):
    // a follower's set holds nothing current.
    if (g->_bucket_set && g->_buckets_led.load(std::memory_order_acquire)) {
        stats._buckets = g->_bucket_set->snapshot();
        stats._buckets_version = g->_bucket_set->version();
        stats._buckets_window =
            std::chrono::duration_cast<std::chrono::milliseconds>(g->_bucket_set->window_covered());
    }
    if (_cfg.load_split._enabled) {
        std::lock_guard lock(g->_sampler_mutex);
        stats._load_split_backoff = g->_load_sampler.state() == load_sampler_state::backoff;
    }

    const auto now = now_ns();
    const auto since = [now](std::int64_t stamp) {
        return stamp == 0 ? std::chrono::milliseconds::max()
                          : std::chrono::duration_cast<std::chrono::milliseconds>(
                                std::chrono::nanoseconds{now - stamp});
    };
    stats._time_since_last_split = since(g->_last_split_ns.load(std::memory_order_relaxed));
    stats._time_since_last_merge = since(g->_last_merge_ns.load(std::memory_order_relaxed));
    stats._leader_since = since(g->_leader_since_ns.load(std::memory_order_relaxed));

    stats._p99_read_latency = g->_read_latency.p99();
    stats._p99_apply_latency = g->_apply_latency.p99();

    stats._voter_count = g->_descriptor._voters.size();
    stats._learner_count = g->_descriptor._learners.size();
    return stats;
}

// ─────────────────────────────────────────────────────────────────────────────
// Split (design §5.3 propose, §5.4 apply)
// ─────────────────────────────────────────────────────────────────────────────

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::handle_unknown_group(const GroupId& group)
    -> unknown_group_action {
    if (!_cfg.lazy_replica_creation) {
        return unknown_group_action::drop;
    }
    // The tombstone check already happened in the transport, before this was
    // called: a merged-away group must never be re-created here, and putting
    // that check upstream is what guarantees this function never sees one.

    // 1. The local routing map. A node that missed a split still learns the
    //    child from the first peer that tells it about one.
    std::optional<descriptor_type> desc;
    {
        std::shared_lock lock(_map_mutex);
        desc = _shard_map.find(group);
    }

    // 2. One rate-limited external lookup. An unknown group id arriving at
    //    message rate must not become a control-plane query at message rate —
    //    a partitioned peer retrying an AppendEntries would otherwise be a
    //    denial of service against the placement driver.
    if (!desc.has_value() && _cfg.lookup_descriptor) {
        bool may_query = false;
        {
            const auto now = std::chrono::steady_clock::now();
            std::lock_guard lock(_lookup_mutex);
            auto it = _last_lookup.find(group);
            if (it == _last_lookup.end() ||
                now - it->second >= _cfg.unknown_group_lookup_interval) {
                _last_lookup[group] = now;
                may_query = true;
            }
        }
        if (may_query) {
            _descriptor_lookups.fetch_add(1, std::memory_order_relaxed);
            desc = _cfg.lookup_descriptor(group);
        }
    }

    if (!desc.has_value()) {
        return unknown_group_action::drop;
    }

    // 3. Membership. A message naming a group this node is not a member of must
    //    never create a replica: doing so would place a replica the cluster's
    //    configuration does not know about, and no membership change would ever
    //    remove it.
    if (!desc->has_replica(_cfg.node_id)) {
        return unknown_group_action::drop;
    }

    // 3a. A persistent state machine keeps every group of the host in one
    //     engine, each on its own range. A replica created over a range that
    //     a local group still covers would share its keys with a group that
    //     has not cut them off yet: a node back from a restart, its parent
    //     still applying the entries before a split the others made while
    //     it was down, got the child from the first inbound message, the
    //     child's snapshot installed the split's later state into the range,
    //     and the parent's replayed writes then found their items already
    //     there. Its conditional puts failed and logged no stream record, so
    //     this node's copy of the parent's stream held fewer records than
    //     every other replica's (the DynamoDB chaos scenario's "items with no
    //     stream record", with no hole in any shard). The local group makes
    //     the child itself when it applies the split; until then the leader
    //     retries, and this replica is simply behind.
    if constexpr (detail::persistent_group_state_machine<Types>) {
        if (const auto owner = local_group_overlapping(*desc)) {
            // The leader retries at heartbeat rate: warn once per lookup
            // interval, not once per message.
            const auto now = std::chrono::steady_clock::now();
            bool warn = false;
            {
                std::lock_guard lock(_lookup_mutex);
                auto it = _last_overlap_warning.find(group);
                if (it == _last_overlap_warning.end() ||
                    now - it->second >= _cfg.unknown_group_lookup_interval) {
                    _last_overlap_warning[group] = now;
                    warn = true;
                }
            }
            if (warn) {
                _cfg.logger.warning(
                    "Not creating a replica over a range a local group still covers",
                    {{"group", detail::describe_value(group)},
                     {"local_group", detail::describe_value(*owner)}});
            }
            return unknown_group_action::drop;
        }
    }

    // 4. An UNINITIALISED replica: empty store, empty log. It is populated by
    //    the InstallSnapshot the leader sends once it sees how far behind this
    //    replica is — exactly the one snapshot transfer design §9 prices this
    //    recovery at.
    //
    //    Counted BEFORE `create_group()` publishes the replica, and uncounted
    //    if it fails. Counting after let a caller that saw the new replica in
    //    the registry still read the old count.
    _lazy_replicas.fetch_add(1, std::memory_order_relaxed);
    try {
        create_group(*desc);
    } catch (const std::exception& e) {
        _lazy_replicas.fetch_sub(1, std::memory_order_relaxed);
        _cfg.logger.warning("Lazy replica creation failed",
                            {{"group", detail::describe_value(group)}, {"error", e.what()}});
        return unknown_group_action::drop;
    }
    _cfg.logger.info("Created a replica from an inbound message",
                     {{"group", detail::describe_value(group)}});
    return unknown_group_action::created;
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::lazily_created_replica_count() const -> std::uint64_t {
    return _lazy_replicas.load(std::memory_order_relaxed);
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::descriptor_lookup_count() const -> std::uint64_t {
    return _descriptor_lookups.load(std::memory_order_relaxed);
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::encode_key_or_default(const Key& k) const
    -> std::vector<std::byte> {
    if (_cfg.encode_key) {
        return _cfg.encode_key(k);
    }
    return default_shard_key_codec<Key>{}.encode(k);
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::make_key_codec() const -> key_codec_adapter<Key> {
    return key_codec_adapter<Key>{
        [this](const Key& k) { return encode_key_or_default(k); },
        [this](const std::vector<std::byte>& b) { return decode_key_or_default(b); }};
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::decode_key_or_default(
    const std::vector<std::byte>& bytes) const -> Key {
    if (_cfg.decode_key) {
        return _cfg.decode_key(bytes);
    }
    return default_shard_key_codec<Key>{}.decode(bytes);
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::operation_state(const GroupId& group) const
    -> std::optional<shard_operation_state> {
    auto g = find_group(group);
    return g ? std::optional{g->_operation.load(std::memory_order_relaxed)} : std::nullopt;
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::applied_split_count() const -> std::uint64_t {
    return _applied_splits.load(std::memory_order_relaxed);
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::node_id() const -> const node_id_type& {
    return _cfg.node_id;
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::replay_admin_entry(const GroupId& group,
                                                         const log_entry_type& entry,
                                                         log_index_type index) -> bool {
    auto g = find_group(group);
    if (!g || !is_admin_entry_type(entry.type())) {
        return false;
    }
    // Every administration entry type, not only `split`. Handling one and
    // silently ignoring the rest while still returning `true` was worse than
    // not handling them at all: a caller replaying a `merge_commit` after a
    // crash got a success report for work that never happened, and the source
    // shard stayed alive holding a range the survivor had already absorbed.
    //
    // Through `with_state_machine` so the replay takes the same lock and sees
    // the same state machine reference the apply loop would hand the handler.
    g->_node->with_state_machine([&](typename Types::state_machine_type& sm) {
        switch (entry.type()) {
            case entry_type::split: {
                auto cmd = decode_split_command<GroupId, Key, node_id_type>(entry.command(),
                                                                            make_key_codec());
                apply_split(*g, cmd, index, entry.term(), sm);
                break;
            }
            case entry_type::merge_prepare: {
                auto cmd = decode_merge_prepare_command<GroupId, Key, node_id_type>(
                    entry.command(), make_key_codec());
                apply_merge_prepare(*g, cmd, index);
                break;
            }
            case entry_type::merge_commit: {
                auto cmd = decode_merge_commit_command<GroupId, Key, node_id_type, log_entry_type>(
                    entry.command(), make_key_codec());
                apply_merge_commit(*g, cmd, sm);
                break;
            }
            case entry_type::merge_rollback: {
                auto cmd = decode_merge_rollback_command<GroupId>(entry.command());
                apply_merge_rollback(*g, cmd);
                break;
            }
            case entry_type::merge_abandoned: {
                auto cmd = decode_merge_abandoned_command<GroupId>(entry.command());
                apply_merge_abandoned(*g, cmd);
                break;
            }
            default:
                break;
        }
    });
    return true;
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::install_admin_handler(group_state& g) -> void {
    // Captured by raw pointer, not by `shared_ptr`: the handler lives on the
    // node, the node lives on the group_state, and a strong reference here
    // would make the pair immortal. `destroy_group` tears the node down before
    // the group_state goes, so the handler cannot outlive what it points at.
    auto* state = &g;
    g._node->set_admin_entry_handler([this, state](const log_entry_type& entry,
                                                   log_index_type index,
                                                   typename Types::state_machine_type& sm) {
        switch (entry.type()) {
            case entry_type::split: {
                auto cmd = decode_split_command<GroupId, Key, node_id_type>(entry.command(),
                                                                            make_key_codec());
                apply_split(*state, cmd, index, entry.term(), sm);
                break;
            }
            case entry_type::merge_prepare: {
                auto cmd = decode_merge_prepare_command<GroupId, Key, node_id_type>(
                    entry.command(), make_key_codec());
                apply_merge_prepare(*state, cmd, index);
                break;
            }
            case entry_type::merge_commit: {
                auto cmd = decode_merge_commit_command<GroupId, Key, node_id_type, log_entry_type>(
                    entry.command(), make_key_codec());
                apply_merge_commit(*state, cmd, sm);
                break;
            }
            case entry_type::merge_rollback: {
                auto cmd = decode_merge_rollback_command<GroupId>(entry.command());
                apply_merge_rollback(*state, cmd);
                break;
            }
            case entry_type::merge_abandoned: {
                auto cmd = decode_merge_abandoned_command<GroupId>(entry.command());
                apply_merge_abandoned(*state, cmd);
                break;
            }
            default:
                // Reaching here means a peer is running a newer binary and
                // proposed an entry type this build does not know. Worth saying
                // so: the alternative is silently diverging from the rest of
                // the cluster about what that entry did.
                _cfg.logger.warning("Administration entry type not handled by this build",
                                    {{"group", detail::describe_value(state->_group_id)},
                                     {"entry_type", std::to_string(static_cast<int>(entry.type()))},
                                     {"index", std::to_string(index)}});
                break;
        }
    });
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::split_shard(const GroupId& group, std::vector<Key> at_keys,
                                                  std::chrono::milliseconds timeout)
    -> future_type {
    return split_shard(group, std::move(at_keys), split_options{}, timeout);
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::pre_split(const GroupId& group, std::vector<Key> boundaries,
                                                std::chrono::milliseconds timeout) -> future_type {
    auto g = find_group(group);
    if (!g) {
        return failed_future(
            std::make_exception_ptr(unknown_shard_exception<GroupId>{group, "no local replica"}));
    }

    // Refused on a non-empty shard, deliberately. Pre-split exists for the
    // bulk-load case — cut the range up BEFORE the writes arrive — and allowing
    // it on a populated shard would make it a second, weaker `split_shard` that
    // skips the state machine's veto entirely.
    bool empty = true;
    if constexpr (split_policy_state_machine<typename Types::state_machine_type, Key>) {
        g->_node->with_state_machine([&](typename Types::state_machine_type& sm) {
            empty = sm.approximate_key_count() == 0;
        });
    }
    if (!empty) {
        note_rejection(group, arbiter_gate::state, signal_channel::admin, "pre_split");
        return failed_future(std::make_exception_ptr(shard_busy_exception<GroupId>{
            group, "not empty; pre_split is for a shard that has not been written to yet"}));
    }

    split_options options{};
    options._reason = split_reason::pre_split;
    // The cooldown guards against automatic oscillation; a pre-split happens
    // once, before the shard has ever been written to, and waiting an hour to
    // do it would defeat the point.
    options._override_cooldown = true;
    // Empty means "you choose", and a state machine with no keys has nothing to
    // suggest — so a pre-split with no boundaries is a no-op the caller should
    // hear about rather than a silent success.
    if (boundaries.empty()) {
        return failed_future(
            std::make_exception_ptr(no_valid_split_key_exception<GroupId>{group, 0}));
    }
    return split_shard(group, std::move(boundaries), options, timeout);
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::split_shard(const GroupId& group, std::vector<Key> at_keys,
                                                  split_options options,
                                                  std::chrono::milliseconds timeout)
    -> future_type {
    auto g = find_group(group);
    if (!g) {
        return failed_future(
            std::make_exception_ptr(unknown_shard_exception<GroupId>{group, "no local replica"}));
    }
    if (is_oracle_group(group)) {
        return failed_future(std::make_exception_ptr(
            unknown_shard_exception<GroupId>{group, "the timestamp oracle group is not a shard"}));
    }

    // ── step 1: gate ─────────────────────────────────────────────────────────
    if (!g->_node->is_leader()) {
        note_rejection(group, arbiter_gate::not_leader, options._channel, "split");
        return failed_future(std::make_exception_ptr(
            shard_not_leader_exception<GroupId, node_id_type>{group, g->_node->known_leader()}));
    }
    // Exclusive on the proposal gate: every write already past its freeze
    // check is in the log before the split entry can be.
    const auto admitted = [&] {
        std::unique_lock<std::shared_mutex> gate(g->_proposal_gate);
        return admit(*g, options._channel, shard_operation_state::splitting,
                     options._override_cooldown);
    }();
    if (!admitted) {
        note_rejection(group, admitted._gate, options._channel, "split", admitted._preempted_by);
        return failed_future(std::make_exception_ptr(
            shard_busy_exception<GroupId>{group, to_string(admitted._gate)}));
    }

    // From here every failure path must put the state back, or the shard is
    // wedged in `splitting` with nothing running.
    auto release_gate = [this, g] { this->release(*g); };

    const auto parent = g->_descriptor;

    // ── step 2: keys ─────────────────────────────────────────────────────────
    //
    // Requested keys minus the state machine's vetoes; if that leaves nothing,
    // the state machine's own suggestions minus its vetoes. The veto comes
    // FIRST and the suggestion is the fallback, which is what Requirement 9.4
    // buys the application: a policy saying "split at K" cannot cut through an
    // entity the state machine says is indivisible.
    std::size_t candidates_considered = at_keys.size();
    for (const auto& k : at_keys) {
        // `is_interior`, not `contains`: the start bound is inside the range but
        // is not a place it can be cut, because the left child would be empty.
        if (!parent._range.is_interior(k)) {
            release_gate();
            return failed_future(std::make_exception_ptr(
                split_key_out_of_range_exception<GroupId, Key>{group, k, parent._range}));
        }
    }

    std::vector<Key> chosen;
    if constexpr (split_policy_state_machine<typename Types::state_machine_type, Key>) {
        const auto limit = _cfg.batch_split_limit;
        const auto& range = parent._range;
        const bool allow_fallback = options._allow_state_machine_veto || at_keys.empty();
        g->_node->with_state_machine([&](typename Types::state_machine_type& sm) {
            for (const auto& k : at_keys) {
                if (sm.can_split_at(k)) {
                    chosen.push_back(k);
                }
            }
            // The fallback is what `_allow_state_machine_veto` controls: on by
            // default, an operator naming a forbidden key gets a nearby valid
            // one; off, they get the failure they asked for.
            if (chosen.empty() && allow_fallback) {
                auto suggested = sm.suggest_split_keys(limit);
                candidates_considered += suggested.size();
                for (const auto& k : suggested) {
                    // A state machine suggesting its own smallest key is the
                    // common case, not an odd one, and that key is the shard's
                    // lower bound whenever the shard is bounded below.
                    if (range.is_interior(k) && sm.can_split_at(k)) {
                        chosen.push_back(k);
                    }
                }
            }
        });
    } else {
        // Without the extension there is no veto and no suggestion: the caller
        // must name the keys, and an empty request cannot be served.
        chosen = at_keys;
    }

    std::sort(chosen.begin(), chosen.end());
    chosen.erase(std::unique(chosen.begin(), chosen.end()), chosen.end());

    // `batch_split_limit` is a HOST gate, not only a knob of the default
    // policy's own config (Requirement 7.8). A composition unions its members'
    // split keys, so the proposal that actually reaches Raft can exceed a limit
    // every member respected individually — each of them behaving correctly.
    //
    // It truncates rather than refusing: the shard genuinely does need
    // splitting, and fewer children is a worse answer than what was asked for
    // but a far better one than no split at all. Truncation is counted and
    // logged because it overrides a decision a policy actually made.
    if (chosen.size() > _cfg.batch_split_limit) {
        const auto proposed = chosen.size();
        chosen.resize(_cfg.batch_split_limit);
        note_rejection(group, arbiter_gate::split_keys_truncated, options._channel, "split");
        _cfg.logger.warning("Split key list truncated to batch_split_limit",
                            {{"group", detail::describe_value(group)},
                             {"proposed_keys", std::to_string(proposed)},
                             {"kept_keys", std::to_string(chosen.size())},
                             {"policy", policy_label(options._policy)},
                             {"channel", to_string(options._channel)}});
        _cfg.metrics.set_metric_name("kythira.multiraft.split.truncated");
        _cfg.metrics.add_dimension("group", detail::describe_value(group));
        _cfg.metrics.add_dimension("proposed_keys", std::to_string(proposed));
        _cfg.metrics.add_dimension("kept_keys", std::to_string(chosen.size()));
        _cfg.metrics.add_count(1);
        _cfg.metrics.emit();
    }

    if (chosen.empty()) {
        release_gate();
        note_rejection(group, arbiter_gate::no_valid_split_key, options._channel, "split");
        return failed_future(std::make_exception_ptr(
            no_valid_split_key_exception<GroupId>{group, candidates_considered}));
    }

    // ── step 3: ids ──────────────────────────────────────────────────────────
    //
    // Not optional and not local. Every replica must derive identical group
    // ids, and only a cluster-scope authority can guarantee uniqueness — so an
    // unavailable authority ABANDONS the split rather than queueing it with
    // locally invented ids, which is how two partitions end up with two
    // different shards sharing one group id.
    const std::size_t child_count = chosen.size() + 1;
    const std::size_t new_ids_needed = child_count - 1;  // one child reuses the parent's id
    std::vector<GroupId> new_ids;
    if (new_ids_needed > 0) {
        if (_cfg.allocate_shard_ids) {
            for (const auto& allocation : _cfg.allocate_shard_ids(new_ids_needed)) {
                note_allocation_suggestions(parent, allocation);
                new_ids.push_back(allocation._group_id);
            }
        } else if (!_cfg.allocate_group_ids) {
            release_gate();
            return failed_future(std::make_exception_ptr(std::runtime_error(
                "multi_raft: split needs allocate_group_ids; ids must come from a "
                "cluster-scope authority, never from the proposing node")));
        } else {
            new_ids = _cfg.allocate_group_ids(new_ids_needed);
        }
        if (new_ids.size() < new_ids_needed) {
            release_gate();
            note_rejection(group, arbiter_gate::pd_unavailable, options._channel, "split");
            _cfg.logger.warning("Split abandoned: id authority unavailable",
                                {{"group", detail::describe_value(group)},
                                 {"needed", std::to_string(new_ids_needed)},
                                 {"got", std::to_string(new_ids.size())}});
            return failed_future(std::make_exception_ptr(std::runtime_error(
                "multi_raft: split abandoned, the shard-id authority is unavailable")));
        }
    }

    // ── step 4: derive ───────────────────────────────────────────────────────
    //
    // Children take `version = parent.version + N`, a single value rather than
    // a per-child increment: it keeps epoch ordering total, so "did I miss a
    // split" is a comparison rather than a set difference.
    const shard_epoch child_epoch{._version = parent._epoch._version + child_count,
                                  ._conf_version = parent._epoch._conf_version};

    std::vector<descriptor_type> children;
    children.reserve(child_count);
    for (std::size_t i = 0; i < child_count; ++i) {
        descriptor_type child;
        child._range._start = i == 0 ? parent._range._start : std::optional{chosen[i - 1]};
        child._range._end = i + 1 == child_count ? parent._range._end : std::optional{chosen[i]};
        child._epoch = child_epoch;
        // Members one-for-one with the parent's: a child replica is created on
        // exactly the machines that already hold a parent replica, so no data
        // moves.
        child._voters = parent._voters;
        child._learners = parent._learners;
        child._leader_hint = std::nullopt;
        children.push_back(std::move(child));
    }

    const std::size_t derived_index = _cfg.right_derive ? child_count - 1 : 0;
    children[derived_index]._group_id = parent._group_id;
    children[derived_index]._leader_hint = parent._leader_hint;
    for (std::size_t i = 0, next = 0; i < child_count; ++i) {
        if (i != derived_index) {
            children[i]._group_id = new_ids[next++];
        }
    }

    // ── step 6: propose ──────────────────────────────────────────────────────
    split_command_type cmd{._parent_group = parent._group_id,
                           ._parent_epoch = parent._epoch,
                           ._at_keys = chosen,
                           ._children = children,
                           ._right_derive = _cfg.right_derive,
                           ._reason = options._reason,
                           ._pd_operation_id = std::nullopt};

    auto payload = encode_split_command<GroupId, Key, node_id_type>(cmd, make_key_codec());

    _cfg.logger.info("Proposing split", {{"group", detail::describe_value(group)},
                                         {"children", std::to_string(child_count)},
                                         {"parent_version", std::to_string(parent._epoch._version)},
                                         {"child_version", std::to_string(child_epoch._version)},
                                         {"reason", to_string(options._reason)},
                                         {"channel", to_string(options._channel)},
                                         {"policy", policy_label(options._policy)}});

    _cfg.metrics.set_metric_name("kythira.multiraft.split.proposed");
    _cfg.metrics.add_dimension("group", detail::describe_value(group));
    _cfg.metrics.add_dimension("reason", to_string(options._reason));
    _cfg.metrics.add_dimension("channel", to_string(options._channel));
    _cfg.metrics.add_dimension("policy", policy_label(options._policy));
    _cfg.metrics.add_count(1);
    _cfg.metrics.emit();

    auto future = g->_node->propose_admin_entry(entry_type::split, std::move(payload), timeout);

    // The operation state is cleared by apply on success. A proposal that never
    // commits would otherwise wedge the shard, so the release is chained onto
    // the future's failure path too.
    auto self = this;
    const bool scatter_children = options._scatter_children;
    const auto child_ids = [&] {
        std::vector<GroupId> ids;
        ids.reserve(children.size());
        for (const auto& c : children) {
            ids.push_back(c._group_id);
        }
        return ids;
    }();
    return std::move(future).thenTry(
        [self, g, scatter_children, child_ids, timeout](auto&& result) {
            if (result.hasException()) {
                self->release(*g);
            } else if (scatter_children) {
                // Scatter is what a load split is *for*: children whose leaders
                // both land on the machine that was already hot have accomplished
                // nothing. Only the children this host actually leads are moved —
                // which, straight after apply, is the derived child, the one whose
                // leadership is concentrated by construction rather than by an
                // election. The non-derived children hold ordinary elections, and
                // an election is not concentrated to begin with.
                for (const auto& id : child_ids) {
                    auto child = self->find_group(id);
                    if (child && child->_node && child->_node->is_leader()) {
                        self->scatter(id, timeout);
                    }
                }
            }
            return std::forward<decltype(result)>(result).value();
        });
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::apply_split(group_state& parent,
                                                  const split_command_type& cmd,
                                                  log_index_type at_index, term_id_type at_term,
                                                  typename Types::state_machine_type& parent_sm)
    -> void {
    std::size_t derived_index = 0;
    for (std::size_t i = 0; i < cmd._children.size(); ++i) {
        if (cmd._children[i]._group_id == cmd._parent_group) {
            derived_index = i;
        }
    }

    // ── B: idempotence ───────────────────────────────────────────────────────
    //
    // Checked before ANYTHING else happens — including before step A's
    // stale-epoch guard, and that order is load-bearing.
    //
    // "The parent's epoch does not match the entry" is true in two situations
    // that call for opposite responses: something ELSE moved the epoch, so the
    // entry is stale and must be skipped; or **this very entry** moved it, so
    // the entry is already applied and recovery must still finish whatever the
    // original apply did not reach. Checking A first collapsed the second case
    // into the first, which made step B unreachable in precisely the situation
    // it was written for — a replay after a crash. A crash in the last step
    // (rows published, parent not yet unfrozen) then wedged the shard in
    // `splitting` forever, and replaying could not fix it.
    //
    // B's own condition is what distinguishes them: it holds only when the
    // parent already carries the epoch THIS entry produces and every child it
    // names already exists.
    bool all_present = true;
    for (const auto& child : cmd._children) {
        if (child._group_id == cmd._parent_group) {
            continue;
        }
        auto existing = find_group(child._group_id);
        if (!existing || existing->_descriptor._epoch != child._epoch) {
            all_present = false;
            break;
        }
    }
    if (all_present && parent._descriptor._epoch == cmd._children[derived_index]._epoch) {
        // Already applied — but RELEASE before returning. A crash in the last
        // step of the original apply (after the rows were published, before
        // step H unfroze the parent) leaves the shard in `splitting` with
        // nothing running, and replay is the documented recovery for exactly
        // that. An early return that skipped the release would leave the shard
        // wedged permanently, refusing every future split, merge and operator
        // with `gate=state`, and no amount of replaying would help.
        //
        // `release` is idempotent and returns a frozen shard to `frozen`, so
        // this costs nothing on the ordinary already-applied path.
        release(parent);
        // A replay after a crash between creating the children and saving
        // the layout finishes the save too.
        report_local_layout();
        return;
    }

    // ── A: epoch ─────────────────────────────────────────────────────────────
    //
    // An entry proposed under one epoch can commit after the epoch moved
    // (Requirement 3.7). Applying it anyway would cut a shard whose membership
    // the entry no longer describes. Reached only when B ruled out "this entry
    // is what moved it".
    if (parent._descriptor._epoch != cmd._parent_epoch) {
        _cfg.logger.warning(
            "Skipping split entry: parent epoch moved",
            {{"group", detail::describe_value(parent._group_id)},
             {"entry_version", std::to_string(cmd._parent_epoch._version)},
             {"local_version", std::to_string(parent._descriptor._epoch._version)}});
        return;
    }

    // ── C: freeze ────────────────────────────────────────────────────────────
    parent._holder.store(channel_of(cmd._reason), std::memory_order_release);
    parent._operation.store(shard_operation_state::splitting);

    // ── D: cut ───────────────────────────────────────────────────────────────
    //
    // Deterministic across replicas by contract (the round-trip law); every
    // replica therefore produces byte-identical children.
    //
    // A persistent state machine cuts by range instead (persistent-state-
    // machine Requirement 6.1): `split_at` narrows the parent to the part
    // below the first key and writes each child's metadata in one engine
    // batch. No key moves and nothing is copied. Its children open on their
    // ranges of the same engine when they are created below.
    std::vector<std::vector<std::byte>> blobs;
    std::size_t parts = 0;
    log_index_type child_applied{0};
    if constexpr (detail::persistent_split_state_machine<Types, Key>) {
        if (_cfg.right_derive) {
            parent._operation.store(shard_operation_state::stable);
            throw shard_exception(
                "split apply: a persistent state machine keeps the lowest part on the parent, "
                "so right_derive is not supported");
        }
        // split_at narrows the parent and writes every child's metadata in
        // one batch, so a replay after a crash anywhere below finds the parent
        // already cut to the derived child's range. Cutting again would see
        // every key outside the narrowed range and produce nothing; the
        // children's metadata is already in the engine, so skip it. A host
        // that reopens its groups from a saved layout older than the split
        // opens the parent on its old range instead, so `split_at` runs
        // again and must itself leave alone the children the engine holds
        // (dynamo_item_state_machine::split_at does).
        const auto derived_range = detail::engine_range_of(cmd._children[derived_index]._range);
        if (parent_sm.range() == derived_range) {
            parts = cmd._children.size();
        } else {
            // The parent's own part plus one per cut.
            parts = parent_sm.split_at(cmd._at_keys).size() + 1;
        }
        child_applied = parent_sm.applied_index();
    } else if constexpr (splittable_state_machine<typename Types::state_machine_type, Key>) {
        blobs = parent_sm.split_state(cmd._at_keys);
        parts = blobs.size();
    }
    if (parts != cmd._children.size()) {
        // A state machine that cannot cut cannot be split. Failing loudly beats
        // creating children with no state, which would silently lose every key
        // in their ranges.
        parent._operation.store(shard_operation_state::stable);
        throw shard_exception("split apply: state machine produced " + std::to_string(parts) +
                              " parts for " + std::to_string(cmd._children.size()) + " children");
    }

    // ── E: durable state ─────────────────────────────────────────────────────
    //
    // The children's initial state and the parent's advanced descriptor must
    // land together. Without a store that spans groups they cannot, so the
    // order is children FIRST and the parent afterwards: a crash between them
    // replays the entry, and step B finds the children already present. The
    // reverse order loses a child permanently and silently — nothing notices
    // until a client asks for a key in that range.
    //
    // The synthetic snapshot is why a split moves no data. The child does not
    // copy the parent's log; it begins at the parent's apply index with an
    // EMPTY log and a snapshot that *is* its share of the parent's state.
    for (std::size_t i = 0; i < cmd._children.size(); ++i) {
        const auto& child = cmd._children[i];
        if (i == derived_index) {
            continue;
        }
        // This node holds a replica of the child only where it holds one of the
        // parent — which is everywhere, since members are one-for-one.
        if (!child.has_replica(_cfg.node_id)) {
            continue;
        }
        if (find_group(child._group_id)) {
            continue;  // replayed
        }

        fiu_do_on("raft/multiraft/split/before_children",
                  throw shard_exception("chaos: split/before_children"););

        std::vector<std::byte> blob;
        auto snapshot_index = at_index;
        if constexpr (detail::persistent_split_state_machine<Types, Key>) {
            // Metadata only: the child's state is its range of the engine,
            // and its applied index is the parent's, which split_at wrote
            // into the child's metadata. The snapshot must not claim more
            // than that, or the child's start would refuse it
            // (Requirement 4.2).
            blob = persistent_snapshot_marker();
            snapshot_index = child_applied;
        } else {
            blob = blobs[i];
        }
        const auto members = child._voters;
        const auto learners = child._learners;
        // Created WITHOUT publishing: the routing rows for every child go in
        // together at step F/G below, after the parent has narrowed. Publishing
        // here would let a child's row evict the parent's overlapping one while
        // the parent still owns the whole range, leaving the part the child does
        // not cover routed to nothing.
        create_group_impl(
            child,
            [&](typename Types::persistence_engine_type& store) {
                snapshot_type snap{};
                snap._last_included_index = snapshot_index;
                snap._last_included_term = at_term;
                snap._configuration = typename Types::cluster_configuration_type{
                    members, false, std::nullopt, learners};
                snap._state_machine_state = blob;
                store.save_snapshot(snap);
                store.save_current_term(at_term);
            },
            false);

        fiu_do_on("raft/multiraft/split/between_children",
                  throw shard_exception("chaos: split/between_children"););
    }

    fiu_do_on("raft/multiraft/split/after_children_before_parent",
              throw shard_exception("chaos: split/after_children_before_parent"););

    // Load buckets: hand the parent's boundaries down while the parent still
    // describes its old range and every local child exists.
    if (_cfg.buckets._enabled) {
        inherit_split_buckets(parent, cmd._children);
    }

    // The derived child keeps the parent's group id, log and term; only its
    // range narrows and its state machine is reduced to its own share.
    if constexpr (detail::persistent_split_state_machine<Types, Key>) {
        // split_at already narrowed it.
    } else if constexpr (splittable_state_machine<typename Types::state_machine_type, Key>) {
        parent_sm.restore_from_snapshot(blobs[derived_index], at_index);
    }
    parent._descriptor = cmd._children[derived_index];

    // ── F/G: publish ─────────────────────────────────────────────────────────
    {
        std::unique_lock lock(_map_mutex);
        for (const auto& child : cmd._children) {
            _shard_map.upsert(child);
        }
    }
    fiu_do_on("raft/multiraft/split/after_publish",
              throw shard_exception("chaos: split/after_publish"););

#ifndef NDEBUG
    if (auto problem = shard_map_snapshot().check_tiling(); problem.has_value()) {
        _cfg.logger.error(
            "Split broke the tiling invariant",
            {{"group", detail::describe_value(parent._group_id)}, {"problem", *problem}});
    }
#endif

    // ── H: unfreeze ──────────────────────────────────────────────────────────
    //
    // The history stamp goes here, at APPLY, not at proposal: the cooldown is
    // about how recently the shard actually changed shape, and a proposal that
    // never committed changed nothing.
    parent._last_split_ns.store(now_ns(), std::memory_order_relaxed);
    release(parent);
    _applied_splits.fetch_add(1, std::memory_order_relaxed);
    publish_report(parent);
    report_local_layout();

    _cfg.logger.info("Applied split",
                     {{"group", detail::describe_value(parent._group_id)},
                      {"children", std::to_string(cmd._children.size())},
                      {"at_index", std::to_string(at_index)},
                      {"new_version", std::to_string(cmd._children.front()._epoch._version)}});

    // Told now rather than waited for on the next heartbeat: a split changes
    // the routing table for the whole cluster, and up to a heartbeat interval
    // of clients holding a descriptor for a range that no longer exists is a
    // cost with no benefit. Every replica applies, but only the leader reports
    // — N copies of the same fact would tell the driver nothing extra.
    //
    // Queued, not sent: this runs inside the node's apply path, under its
    // mutex. See `flush_driver_reports()`.
    if (_cfg.report_split) {
        std::lock_guard lock(_driver_reports_mutex);
        _driver_reports.push_back(
            {._group = parent._descriptor._group_id,
             ._send = [this, derived = cmd._children[derived_index], children = cmd._children] {
                 _cfg.report_split(derived, children);
             }});
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Routing table and tombstones
// ─────────────────────────────────────────────────────────────────────────────

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::shard_map_snapshot() const -> shard_map_type {
    std::shared_lock lock(_map_mutex);
    return _shard_map;
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::learn_descriptors(
    const std::vector<descriptor_type>& descriptors) -> bool {
    std::unique_lock lock(_map_mutex);
    return _shard_map.upsert_all(descriptors);
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::is_tombstoned(const GroupId& group) const -> bool {
    std::lock_guard lock(_tombstone_mutex);
    return _tombstones.contains(group);
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::gc_tombstones(std::chrono::system_clock::time_point now)
    -> std::size_t {
    std::size_t removed = 0;
    {
        std::lock_guard lock(_tombstone_mutex);
        removed = _tombstones.gc(now, _cfg.tombstone_horizon);
    }
    if (removed > 0) {
        persist_tombstones();
    }
    return removed;
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::report_local_layout() -> void {
    if (!_cfg.on_local_layout_changed) {
        return;
    }
    // Collected under the lock too: the report handed over last is then
    // always the newest, so what the host saved last is what a restart
    // finds.
    const std::lock_guard lock(_layout_report_mutex);
    std::vector<descriptor_type> layout;
    for (const auto& g : all_groups()) {
        if (!g->_destroyed.load(std::memory_order_acquire)) {
            layout.push_back(g->_descriptor);
        }
    }
    _cfg.on_local_layout_changed(layout);
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::persist_tombstones() -> void {
    if (_cfg.host_data_dir.empty()) {
        return;
    }
    std::lock_guard lock(_tombstone_mutex);
    _tombstones.save_to_file(_cfg.host_data_dir / "tombstones");
}

// ─────────────────────────────────────────────────────────────────────────────
// Merge (design §5.5)
// ─────────────────────────────────────────────────────────────────────────────

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::applied_merge_count() const -> std::uint64_t {
    return _applied_merges.load(std::memory_order_relaxed);
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::rolled_back_merge_count() const -> std::uint64_t {
    return _rolled_back_merges.load(std::memory_order_relaxed);
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::stalled_merge_report_count() const -> std::uint64_t {
    return _stalled_merges.load(std::memory_order_relaxed);
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::merge_target_of(const GroupId& source) const
    -> std::optional<GroupId> {
    auto g = find_group(source);
    if (!g) {
        return std::nullopt;
    }
    std::lock_guard lock(g->_merge_mutex);
    return g->_merge_target;
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::check_merge_preconditions(const descriptor_type& source,
                                                                const descriptor_type& target,
                                                                const group_ptr& source_state,
                                                                const group_ptr& target_state) const
    -> std::exception_ptr {
    // Adjacency. Either order is legal — a shard may merge into the neighbour
    // on either side, which is what `merge_direction` exists to express.
    if (!source._range.is_adjacent_left_of(target._range) &&
        !target._range.is_adjacent_left_of(source._range)) {
        return std::make_exception_ptr(shard_not_adjacent_exception<GroupId, Key>{
            source._group_id, target._group_id, source._range, target._range});
    }

    // Colocation. Each target replica absorbs state from the source replica ON
    // ITS OWN MACHINE, so a target replica with no local source peer simply
    // cannot apply `merge_commit`. This fails fast rather than shipping state
    // across the network mid-merge, which is the operation the whole design is
    // built to avoid.
    if (!is_colocated(source, target)) {
        return std::make_exception_ptr(shard_alignment_required_exception<GroupId, node_id_type>{
            source._group_id, target._group_id, source._voters, target._voters});
    }

    // Operation state. Only `stable` admits a new operation, on both sides.
    if (source_state) {
        const auto st = source_state->_operation.load(std::memory_order_relaxed);
        if (st != shard_operation_state::stable) {
            return std::make_exception_ptr(
                shard_busy_exception<GroupId>{source._group_id, to_string(st)});
        }
    }
    if (target_state) {
        const auto st = target_state->_operation.load(std::memory_order_relaxed);
        if (st != shard_operation_state::stable) {
            return std::make_exception_ptr(
                shard_busy_exception<GroupId>{target._group_id, to_string(st)});
        }
    }

    // Joint consensus. A membership change in flight on either side would move
    // the replica sets out from under the colocation check we just made.
    if (source_state && source_state->_node->get_cluster_size() != source._voters.size()) {
        return std::make_exception_ptr(
            shard_busy_exception<GroupId>{source._group_id, "configuration change in flight"});
    }
    if (target_state && target_state->_node->get_cluster_size() != target._voters.size()) {
        return std::make_exception_ptr(
            shard_busy_exception<GroupId>{target._group_id, "configuration change in flight"});
    }
    return nullptr;
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::merge_shards(const GroupId& source, const GroupId& target,
                                                   std::chrono::milliseconds timeout)
    -> future_type {
    return merge_shards(source, target, merge_options{}, timeout);
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::merge_shards(const GroupId& source, const GroupId& target,
                                                   merge_options options,
                                                   std::chrono::milliseconds timeout)
    -> future_type {
    const auto channel = options._channel;
    auto source_state = find_group(source);
    auto target_state = find_group(target);
    for (const auto& id : {source, target}) {
        if (is_oracle_group(id)) {
            return failed_future(std::make_exception_ptr(
                unknown_shard_exception<GroupId>{id, "the timestamp oracle group is not a shard"}));
        }
    }
    if (!source_state) {
        return failed_future(std::make_exception_ptr(
            unknown_shard_exception<GroupId>{source, "no local replica of the source"}));
    }
    if (!source_state->_node->is_leader()) {
        note_rejection(source, arbiter_gate::not_leader, channel, "merge");
        return failed_future(
            std::make_exception_ptr(shard_not_leader_exception<GroupId, node_id_type>{
                source, source_state->_node->known_leader()}));
    }

    // Precedence first, on BOTH shards: a merge touches the target too, so an
    // operator holding either one outranks an automatic merge of the pair.
    for (const auto* g : {source_state.get(), target_state.get()}) {
        if (g == nullptr) {
            continue;
        }
        if (auto by = preempting_channel(*g, channel)) {
            note_rejection(source, arbiter_gate::preempted, channel, "merge", by);
            return failed_future(std::make_exception_ptr(
                shard_busy_exception<GroupId>{g->_group_id, "preempted_by=" + to_string(*by)}));
        }
    }

    const auto source_desc = source_state->_descriptor;
    std::exception_ptr problem;
    std::optional<descriptor_type> target_desc;
    if (!target_state) {
        // Colocation is a precondition, so a host that leads the source and has
        // no target replica is telling us the sets are not aligned.
        target_desc = shard_map_snapshot().find(target);
        problem = std::make_exception_ptr(shard_alignment_required_exception<GroupId, node_id_type>{
            source, target, source_desc._voters,
            target_desc.has_value() ? target_desc->_voters : std::vector<node_id_type>{}});
    } else {
        target_desc = target_state->_descriptor;
        problem = check_merge_preconditions(source_desc, *target_desc, source_state, target_state);
    }
    if (problem) {
        bool alignment = false;
        try {
            std::rethrow_exception(problem);
        } catch (const shard_alignment_required_exception<GroupId, node_id_type>&) {
            alignment = true;
        } catch (...) {
        }
        // Only an alignment refusal is worth waiting on: no amount of replica
        // movement makes two shards adjacent or ends a split in flight.
        if (alignment && options._auto_align && target_desc.has_value()) {
            return await_alignment(source_desc, *target_desc, source_state, target_state, options,
                                   timeout, problem);
        }
        note_rejection(source, alignment ? arbiter_gate::alignment_required : arbiter_gate::state,
                       channel, "merge");
        return failed_future(problem);
    }

    // `min_index` over the source's VOTERS bounds what `merge_commit` carries:
    // every voter is known to hold everything up to it, so only the tail
    // beyond it has to travel. Without it the commit entry would carry the
    // source's whole log or its whole state.
    //
    // A down voter's stale match index drags this figure down and makes the
    // carried tail larger — correct but wasteful. Design §12 open question 3
    // covers the alternative; taking the minimum over live voters only would
    // need a rule for a source replica that is behind `min_index`, and getting
    // that wrong loses entries.
    log_index_type min_index = std::numeric_limits<log_index_type>::max();
    for (const auto& voter : source_desc._voters) {
        const auto m = source_state->_node->match_index_of(voter);
        min_index = std::min(min_index, m.value_or(log_index_type{0}));
    }
    if (min_index == std::numeric_limits<log_index_type>::max()) {
        min_index = 0;
    }

    // Claim the source through the arbiter: every gate in one place, and the
    // state gate is a transition rather than a check, so two channels racing in
    // the same interval cannot both proceed. Apply sets it again, idempotently,
    // on every replica.
    // Exclusive on the proposal gate, as for a split: every write already
    // past its freeze check is in the source's log before `merge_prepare`.
    const auto admitted = [&] {
        std::unique_lock<std::shared_mutex> gate(source_state->_proposal_gate);
        return admit(*source_state, channel, shard_operation_state::merging_source, false);
    }();
    if (!admitted) {
        note_rejection(source, admitted._gate, channel, "merge", admitted._preempted_by);
        return failed_future(std::make_exception_ptr(
            shard_busy_exception<GroupId>{source, to_string(admitted._gate)}));
    }

    merge_prepare_command_type cmd{._source = source_desc,
                                   ._target = *target_desc,
                                   ._min_index = static_cast<std::uint64_t>(min_index),
                                   ._reason = options._reason};

    _cfg.logger.info("Proposing merge_prepare", {{"source", detail::describe_value(source)},
                                                 {"target", detail::describe_value(target)},
                                                 {"min_index", std::to_string(min_index)}});

    auto payload = encode_merge_prepare_command<GroupId, Key, node_id_type>(cmd, make_key_codec());
    auto future = source_state->_node->propose_admin_entry(entry_type::merge_prepare,
                                                           std::move(payload), timeout);

    // A proposal that never commits would leave the source wedged in
    // `merging_source` with nothing running, so the release is chained onto the
    // failure path. On success, apply owns the state.
    auto self = this;
    return std::move(future).thenTry([self, source_state](auto&& result) {
        if (result.hasException()) {
            self->release(*source_state);
        }
        return std::forward<decltype(result)>(result).value();
    });
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::await_alignment(
    const descriptor_type& source, const descriptor_type& target, const group_ptr& source_state,
    const group_ptr& target_state, merge_options options, std::chrono::milliseconds timeout,
    std::exception_ptr refusal) -> future_type {
    // Asking is the opt-in `_auto_align` stands for: the driver moves replicas,
    // which moves data, and nothing else in the merge path ever does. A driver
    // that cannot or will not align fails the merge now rather than leaving the
    // caller to wait out `_align_timeout` for operators that are never coming.
    bool asked = false;
    if (_cfg.request_merge_alignment) {
        try {
            asked = _cfg.request_merge_alignment(source, target);
        } catch (const std::exception& e) {
            _cfg.logger.warning(std::string("multi_raft: alignment request failed: ") + e.what());
        }
    }
    if (!asked) {
        note_rejection(source._group_id, arbiter_gate::alignment_required, options._channel,
                       "merge");
        return failed_future(std::move(refusal));
    }

    auto pending = std::make_shared<pending_alignment>();
    pending->_source = source._group_id;
    pending->_target = target._group_id;
    pending->_options = options;
    pending->_options._auto_align = false;  // the retry is a plain merge
    pending->_timeout = timeout;
    pending->_deadline = std::chrono::steady_clock::now() + options._align_timeout;
    // An admin merge is "accepted" from here, and it suspends the automatic
    // channels on both shards until it resolves (Requirement 17.3). Without
    // that, a policy split landing mid-wait would move the source's epoch and
    // turn a merge the operator explicitly asked for into a refusal.
    if (options._channel == signal_channel::admin) {
        for (const auto& g : {source_state, target_state}) {
            if (g) {
                g->_admin_holds.fetch_add(1, std::memory_order_acq_rel);
                pending->_held.push_back(g);
            }
        }
    }
    auto future = pending->_promise.getFuture();
    {
        std::lock_guard lock(_alignment_mutex);
        _pending_alignments.push_back(pending);
    }
    _cfg.logger.info("Merge waiting for the placement driver to colocate the replica sets",
                     {{"source", detail::describe_value(source._group_id)},
                      {"target", detail::describe_value(target._group_id)},
                      {"channel", to_string(options._channel)},
                      {"align_timeout_ms", std::to_string(options._align_timeout.count())}});
    return future;
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::drop_admin_holds(const std::vector<group_ptr>& held) -> void {
    for (const auto& g : held) {
        g->_admin_holds.fetch_sub(1, std::memory_order_acq_rel);
    }
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::pending_alignment_count() const -> std::size_t {
    std::lock_guard lock(_alignment_mutex);
    return _pending_alignments.size();
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::drive_pending_alignments() -> void {
    std::vector<std::shared_ptr<pending_alignment>> work;
    {
        std::lock_guard lock(_alignment_mutex);
        if (_pending_alignments.empty()) {
            return;
        }
        work = _pending_alignments;
    }

    const auto now = std::chrono::steady_clock::now();
    std::vector<std::shared_ptr<pending_alignment>> done;
    for (auto& p : work) {
        // Phase two: the merge was proposed on an earlier tick. Settle the
        // caller from it, and only THEN drop the holds — "until it resolves"
        // means the proposal's outcome, not the moment it was sent.
        if (p->_proposed.has_value()) {
            if (!p->_proposed->isReady()) {
                continue;
            }
            try {
                p->_promise.setValue(std::move(*p->_proposed).get());
            } catch (...) {
                p->_promise.setException(std::current_exception());
            }
            drop_admin_holds(p->_held);
            done.push_back(p);
            continue;
        }

        auto source = find_group(p->_source);
        auto target = find_group(p->_target);
        const bool aligned =
            source && target && is_colocated(source->_descriptor, target->_descriptor);
        if (aligned) {
            _cfg.logger.info("Replica sets colocated; proposing the waiting merge",
                             {{"source", detail::describe_value(p->_source)},
                              {"target", detail::describe_value(p->_target)}});
            // The holds stay up across the proposal: `merge_shards` on the
            // admin channel is not stopped by them, and the automatic channels
            // still are.
            p->_proposed.emplace(merge_shards(p->_source, p->_target, p->_options, p->_timeout));
            continue;
        }
        if (now >= p->_deadline || !source) {
            const auto source_voters =
                source ? source->_descriptor._voters : std::vector<node_id_type>{};
            const auto target_voters =
                target ? target->_descriptor._voters : std::vector<node_id_type>{};
            note_rejection(p->_source, arbiter_gate::alignment_required, p->_options._channel,
                           "merge");
            _cfg.logger.warning("Merge abandoned: replica sets not colocated within _align_timeout",
                                {{"source", detail::describe_value(p->_source)},
                                 {"target", detail::describe_value(p->_target)}});
            p->_promise.setException(
                std::make_exception_ptr(shard_alignment_required_exception<GroupId, node_id_type>{
                    p->_source, p->_target, source_voters, target_voters}));
            drop_admin_holds(p->_held);
            done.push_back(p);
        }
    }

    if (!done.empty()) {
        std::lock_guard lock(_alignment_mutex);
        std::erase_if(_pending_alignments, [&](const auto& p) {
            return std::find(done.begin(), done.end(), p) != done.end();
        });
    }
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::apply_merge_prepare(group_state& source,
                                                          const merge_prepare_command_type& cmd,
                                                          log_index_type at_index) -> void {
    // Re-checked at apply, not merely at proposal: an entry proposed under one
    // epoch can commit after the epoch has moved.
    if (source._descriptor._epoch != cmd._source._epoch) {
        _cfg.logger.warning("Skipping merge_prepare: source epoch moved",
                            {{"source", detail::describe_value(source._group_id)}});
        return;
    }

    {
        std::lock_guard lock(source._merge_mutex);
        if (source._merge_target.has_value()) {
            return;  // replayed
        }
        source._merge_target = cmd._target._group_id;
        source._merge_prepare_index = at_index;
        source._merge_min_index = static_cast<log_index_type>(cmd._min_index);
        source._merge_frozen_at = std::chrono::steady_clock::now();
        source._merge_redrive = [this, cmd] { this->maybe_propose_merge_commit(cmd); };
    }
    // From here the source rejects proposals and reads. It is released ONLY by
    // a `merge_rollback` in its own log — never by a timer. There is no
    // lease-based variant; see `multi_raft_config`'s merge section for why.
    source._holder.store(channel_of(cmd._reason), std::memory_order_release);
    source._operation.store(shard_operation_state::merging_source);

    fiu_do_on("raft/multiraft/merge/after_prepare",
              throw shard_exception("chaos: merge/after_prepare"););

    _cfg.logger.info("Source frozen for merge",
                     {{"source", detail::describe_value(source._group_id)},
                      {"target", detail::describe_value(cmd._target._group_id)},
                      {"prepare_index", std::to_string(at_index)}});

    // The prepare entry IS the notification. Colocation guarantees the machine
    // leading the target holds a source replica, so it learns of the merge by
    // applying this entry — no out-of-band channel, and no second place for the
    // two sides to disagree about whether the merge started.
    //
    // DEFERRED, not called inline. This runs inside the SOURCE node's apply
    // loop with the source's mutex held, and proposing on the target takes the
    // TARGET's mutex. `apply_merge_commit` crosses the same two locks in the
    // opposite direction — target's held, source's wanted — so doing both
    // inline is a textbook ABBA deadlock. Deferring this one leaves exactly one
    // crossing direction (target then source), which cannot deadlock, and the
    // apply phase runs it on the target's own stripe with no node lock held.
    defer_to_apply_phase(cmd._target._group_id,
                         [this, cmd] { this->maybe_propose_merge_commit(cmd); });
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::maybe_propose_merge_commit(
    const merge_prepare_command_type& cmd) -> void {
    auto target = find_group(cmd._target._group_id);
    if (!target || !target->_node->is_leader()) {
        // Some other machine leads the target, and its own call does this. If
        // it misses (it led the target only after applying the prepare), the
        // policy tick calls this again through the source's `_merge_redrive`.
        return;
    }

    {
        std::lock_guard lock(target->_merge_mutex);
        if (target->_merge_abandoned) {
            // This target already committed `merge_abandoned` for this merge.
            // Once abandoned, never committed: both decisions are made by this
            // one log, which is what makes them mutually exclusive.
            return;
        }
        const auto now = std::chrono::steady_clock::now();
        if (target->_merge_commit_proposed &&
            now - target->_merge_commit_proposed_at < k_merge_commit_retry_after) {
            return;  // already under way
        }
        // A proposal older than that was lost (the leader that made it lost
        // its term before the entry committed), or this is the first. Proposing
        // again is safe: a second `merge_commit` that applies after the first
        // finds the range absorbed and the source gone, and returns. The flag
        // stays set throughout, so the target still refuses to abandon.
        target->_merge_commit_proposed = true;
        target->_merge_commit_proposed_at = now;
        target->_merge_source = cmd._source._group_id;
    }
    target->_holder.store(channel_of(cmd._reason), std::memory_order_release);
    target->_operation.store(shard_operation_state::merging_target);

    auto source = find_group(cmd._source._group_id);
    if (!source) {
        return;
    }

    // Carry the tail `(min_index, prepare_index]` so that every target replica
    // can bring its own local source replica to exactly the prepare index
    // before reading its state. That is what makes the absorb deterministic
    // across target replicas — they all read the same source.
    merge_commit_command_type commit{
        ._source = cmd._source, ._target = cmd._target, ._prepare_index = 0, ._entries = {}};
    {
        std::lock_guard lock(source->_merge_mutex);
        commit._prepare_index = static_cast<std::uint64_t>(source->_merge_prepare_index);
    }
    const auto from = static_cast<log_index_type>(cmd._min_index) + 1;
    const auto to = static_cast<log_index_type>(commit._prepare_index);
    commit._entries = source->_node->log_entries_between(from, to);

    _cfg.logger.info("Proposing merge_commit",
                     {{"source", detail::describe_value(cmd._source._group_id)},
                      {"target", detail::describe_value(cmd._target._group_id)},
                      {"tail_entries", std::to_string(commit._entries.size())}});

    auto payload = encode_merge_commit_command<GroupId, Key, node_id_type, log_entry_type>(
        commit, make_key_codec());
    std::ignore = target->_node->propose_admin_entry(entry_type::merge_commit, std::move(payload),
                                                     std::chrono::seconds{30});
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::destroy_merged_source(group_state& target,
                                                            const GroupId& source_group) -> void {
    auto source = find_group(source_group);
    if (!source) {
        return;
    }

    // The correctness-critical half happens NOW, synchronously: the source is
    // unregistered from the transport and tombstoned, so it can neither serve
    // nor be resurrected. The expensive half — stopping the node, which joins
    // threads — is deferred to the host's apply phase, because doing it here
    // would join threads while holding the target node's mutex, and would
    // deadlock outright if the source happened to share the target's stripe.
    source->_destroyed.store(true, std::memory_order_release);
    _demux.unregister_group(source_group);
    {
        std::lock_guard lock(_tombstone_mutex);
        _tombstones.insert(source_group, tombstone_reason::merged_away,
                           std::chrono::system_clock::now());
    }
    {
        std::unique_lock lock(_registry_mutex);
        _groups.erase(source_group);
    }
    {
        std::unique_lock lock(_map_mutex);
        _shard_map.erase_group(source_group);
        _shard_map.upsert(target._descriptor);
    }
    // `source` is the last strong reference; handing it to the apply phase is
    // what keeps the node alive until it can be stopped off this thread.
    // Stopped but not reset, for the reason `destroy_group()` gives: the
    // source's own stripe is a different one, and a tick phase can still be
    // queued there holding it. The hook is copied rather than reached through
    // `this`: the deferred teardown must not depend on the host outliving it.
    defer_to_apply_phase(target._group_id,
                         [source, source_group, on_destroyed = _cfg.on_group_destroyed]() mutable {
                             source->_node->stop();
                             if (on_destroyed) {
                                 on_destroyed(source_group);
                             }
                         });
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::apply_merge_commit(
    group_state& target, const merge_commit_command_type& cmd,
    typename Types::state_machine_type& target_sm) -> void {
    // Idempotence, in two parts — and the second part is the one a naive
    // implementation gets wrong.
    //
    // "The target's range already covers the source's" means the absorb and the
    // range extension are done. It does NOT mean the whole entry is done: the
    // source teardown in step (e) comes afterwards, and a crash between them
    // leaves the survivor holding the data while the source is still alive and
    // still owns its old range. Treating "absorbed" alone as "already applied"
    // makes the replay a no-op and leaves that double ownership permanent —
    // which is exactly the state `raft/multiraft/merge/after_absorb_before_destroy`
    // exists to produce, and which the crash-consistency test found.
    //
    // The entry is fully applied only when the range is extended AND the local
    // source replica is gone.
    const bool absorbed = target._descriptor._range.covers(cmd._source._range);
    auto source = find_group(cmd._source._group_id);
    if (absorbed && !source) {
        return;
    }
    if (!absorbed && !source) {
        // No local source replica means colocation was violated between the
        // proposal and now. Absorbing nothing would silently lose the source's
        // whole range, so this fails loudly instead.
        throw shard_alignment_required_exception<GroupId, node_id_type>{
            cmd._source._group_id, target._group_id, cmd._source._voters,
            target._descriptor._voters};
    }

    if (absorbed) {
        // Recovery from a crash between (d) and (e). The data and the range are
        // already the survivor's; re-absorbing would apply the source's state a
        // second time, so this jumps straight to the teardown.
        destroy_merged_source(target, cmd._source._group_id);
        return;
    }

    // (a) Force-apply the carried tail to the LOCAL source replica, so it
    //     stands exactly at the prepare index. Only entries this replica has
    //     NOT applied are replayed: re-applying a command is safe only for a
    //     state machine whose commands happen to be idempotent, which the
    //     `state_machine` concept does not require.
    std::vector<std::byte> source_state_bytes;
    const auto already_applied = source->_node->last_applied_index();
    source->_node->with_state_machine([&](typename Types::state_machine_type& source_sm) {
        for (const auto& e : cmd._entries) {
            if (e.index() > already_applied && e.type() == entry_type::normal &&
                !e.command().empty()) {
                std::ignore = source_sm.apply(e.command(), e.index());
            }
        }
        fiu_do_on("raft/multiraft/merge/mid_commit_catchup",
                  throw shard_exception("chaos: merge/mid_commit_catchup"););
        if constexpr (!detail::persistent_group_state_machine<Types>) {
            source_state_bytes = source_sm.get_state();
        }
    });

    // (b) Absorb. Deterministic by contract, and the exact inverse of
    //     `split_state` — the round-trip law is what makes this safe.
    //
    //     A persistent target adopts the source's range of the same engine
    //     instead: the source's keys are already there, so nothing is read or
    //     copied (persistent-state-machine Requirement 6.2). The source's
    //     teardown below leaves those keys alone.
    if constexpr (detail::persistent_split_state_machine<Types, Key>) {
        target_sm.adopt(detail::engine_range_of(cmd._source._range));
    } else if constexpr (splittable_state_machine<typename Types::state_machine_type, Key>) {
        target_sm.absorb(source_state_bytes, cmd._source._range);
    } else {
        throw shard_exception(
            "merge apply: the state machine cannot absorb; "
            "splittable_state_machine is required for merge");
    }

    // (c) Extend the range over the source's, and (d) take
    //     `version = max(src, tgt).version + 1`.
    auto survivor = target._descriptor;
    if (cmd._source._range.is_adjacent_left_of(survivor._range)) {
        survivor._range._start = cmd._source._range._start;
    } else {
        survivor._range._end = cmd._source._range._end;
    }
    survivor._epoch._version =
        std::max(cmd._source._epoch._version, target._descriptor._epoch._version) + 1;
    if (_cfg.buckets._enabled) {
        inherit_merge_buckets(target, *source, survivor._range);
    }
    target._descriptor = survivor;

    fiu_do_on("raft/multiraft/merge/after_absorb_before_destroy",
              throw shard_exception("chaos: merge/after_absorb_before_destroy"););

    // (e) Destroy and tombstone the local source replica.
    destroy_merged_source(target, cmd._source._group_id);

    target._last_merge_ns.store(now_ns(), std::memory_order_relaxed);
    if (_cfg.report_merge) {
        // The command's own copy of the source descriptor, not a lookup: by
        // this point the local source replica has been torn down, and the
        // descriptor the merge was computed against is the one the driver needs
        // in order to retire its routing row. Queued for the same reason as a
        // split's report: this is the apply path, under the node's mutex.
        std::lock_guard lock(_driver_reports_mutex);
        _driver_reports.push_back(
            {._group = target._descriptor._group_id,
             ._send = [this, source = cmd._source, survivor = target._descriptor] {
                 _cfg.report_merge(source, survivor);
             }});
    }
    release(target);
    {
        std::lock_guard lock(target._merge_mutex);
        target._merge_source.reset();
        target._merge_commit_proposed = false;
    }
    _applied_merges.fetch_add(1, std::memory_order_relaxed);
    publish_report(target);
    report_local_layout();
    persist_tombstones();

#ifndef NDEBUG
    if (auto problem = shard_map_snapshot().check_tiling(); problem.has_value()) {
        _cfg.logger.error(
            "Merge broke the tiling invariant",
            {{"target", detail::describe_value(target._group_id)}, {"problem", *problem}});
    }
#endif

    _cfg.logger.info("Applied merge", {{"source", detail::describe_value(cmd._source._group_id)},
                                       {"target", detail::describe_value(target._group_id)},
                                       {"new_version", std::to_string(survivor._epoch._version)}});
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::apply_merge_rollback(group_state& source,
                                                           const merge_rollback_command_type& cmd)
    -> void {
    {
        std::lock_guard lock(source._merge_mutex);
        if (!source._merge_target.has_value()) {
            return;  // replayed, or never frozen
        }
        source._merge_target.reset();
        source._merge_prepare_index = 0;
        source._merge_min_index = 0;
        source._merge_redrive = nullptr;
    }
    release(source);
    _rolled_back_merges.fetch_add(1, std::memory_order_relaxed);
    publish_report(source);
    _cfg.logger.info("Merge rolled back; source resumes serving",
                     {{"source", detail::describe_value(source._group_id)},
                      {"target", detail::describe_value(cmd._target_group)}});
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::apply_merge_abandoned(group_state& target,
                                                            const merge_abandoned_command_type& cmd)
    -> void {
    // A committed fact in the TARGET's own log. A target leader failover cannot
    // lose it: the new leader replays this entry and inherits the refusal to
    // commit. That is the whole reason the abandon is a log entry rather than a
    // message.
    {
        std::lock_guard lock(target._merge_mutex);
        target._merge_abandoned = true;
        target._merge_source.reset();
        target._merge_commit_proposed = false;
    }
    if (target._operation.load(std::memory_order_relaxed) ==
        shard_operation_state::merging_target) {
        target._operation.store(shard_operation_state::stable);
    }
    _cfg.logger.info("Merge abandoned by the target",
                     {{"source", detail::describe_value(cmd._source_group)},
                      {"target", detail::describe_value(target._group_id)}});
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::abandon_merge(const GroupId& source,
                                                    std::chrono::milliseconds timeout)
    -> future_type {
    auto source_state = find_group(source);
    if (!source_state) {
        return failed_future(
            std::make_exception_ptr(unknown_shard_exception<GroupId>{source, "no local replica"}));
    }

    GroupId target_group{};
    {
        std::lock_guard lock(source_state->_merge_mutex);
        if (!source_state->_merge_target.has_value()) {
            return failed_future(std::make_exception_ptr(
                shard_busy_exception<GroupId>{source, "not frozen for a merge"}));
        }
        target_group = *source_state->_merge_target;
    }

    auto target_state = find_group(target_group);
    if (!target_state || !target_state->_node->is_leader()) {
        // The abandon has to be recorded in the TARGET's log, so only the
        // target's leader can do it. A source stuck here stays frozen —
        // unavailable but correct — which is the trade design §5.7 makes.
        _cfg.logger.warning("Merge stalled: cannot reach the target's leader to abandon",
                            {{"source", detail::describe_value(source)},
                             {"target", detail::describe_value(target_group)}});
        return failed_future(
            std::make_exception_ptr(shard_merging_exception<GroupId>{source, target_group}));
    }

    {
        std::lock_guard lock(target_state->_merge_mutex);
        if (target_state->_merge_commit_proposed) {
            // Commit always wins. Once proposed, the target refuses to abandon,
            // because a source that resumed while a target replica had already
            // applied the commit would mean two shards owning one range.
            return failed_future(std::make_exception_ptr(
                shard_busy_exception<GroupId>{target_group, "merge_commit already proposed"}));
        }
    }

    merge_abandoned_command_type abandoned{._source_group = source, ._target_group = target_group};
    auto payload = encode_merge_abandoned_command<GroupId>(abandoned);
    auto future = target_state->_node->propose_admin_entry(entry_type::merge_abandoned,
                                                           std::move(payload), timeout);

    // The source proposes `merge_rollback` only after OBSERVING the committed
    // abandon record — never on the strength of having asked for it.
    auto self = this;
    const auto src = source;
    const auto tgt = target_group;
    return std::move(future).thenValue([self, src, tgt, timeout](auto&& value) {
        auto source_state = self->find_group(src);
        if (!source_state || !source_state->_node->is_leader()) {
            return std::forward<decltype(value)>(value);
        }
        fiu_do_on("raft/multiraft/merge/after_abandon_before_rollback",
                  throw shard_exception("chaos: merge/after_abandon_before_rollback"););
        merge_rollback_command_type rollback{._source_group = src, ._target_group = tgt};
        auto rollback_payload = encode_merge_rollback_command<GroupId>(rollback);
        std::ignore = source_state->_node->propose_admin_entry(
            entry_type::merge_rollback, std::move(rollback_payload), timeout);
        return std::forward<decltype(value)>(value);
    });
}

// ─────────────────────────────────────────────────────────────────────────────
// Client routing
// ─────────────────────────────────────────────────────────────────────────────

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::failed_future(std::exception_ptr error) -> future_type {
    typename Types::promise_type promise;
    auto future = promise.getFuture();
    promise.setException(std::move(error));
    return future;
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::resolve(const Key& key) const
    -> std::optional<descriptor_type> {
    return resolve_position(position_of(key));
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::resolve_position(const Key& position) const
    -> std::optional<descriptor_type> {
    std::shared_lock lock(_map_mutex);
    return _shard_map.lookup(position);
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::update_descriptor(const GroupId& group,
                                                        const descriptor_type& descriptor) -> bool {
    auto g = find_group(group);
    if (!g) {
        return false;
    }
    g->_descriptor = descriptor;
    std::unique_lock lock(_map_mutex);
    _shard_map.upsert(descriptor);
    return true;
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::set_local_descriptor(const GroupId& group,
                                                           const descriptor_type& descriptor)
    -> bool {
    auto g = find_group(group);
    if (!g) {
        return false;
    }
    g->_descriptor = descriptor;
    return true;
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::publish_descriptor(const GroupId& group) -> bool {
    auto g = find_group(group);
    if (!g) {
        return false;
    }
    std::unique_lock lock(_map_mutex);
    return _shard_map.upsert(g->_descriptor);
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::forget_routing_row(const GroupId& group) -> bool {
    std::unique_lock lock(_map_mutex);
    return _shard_map.erase_group(group);
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::local_descriptor(const GroupId& group) const
    -> std::optional<descriptor_type> {
    auto g = find_group(group);
    return g ? std::optional{g->_descriptor} : std::nullopt;
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::refresh_map_from_local_groups() -> bool {
    std::vector<descriptor_type> rows;
    for (const auto& g : all_groups()) {
        if (is_oracle_group(g->_group_id)) {
            continue;
        }
        rows.push_back(g->_descriptor);
    }
    std::unique_lock lock(_map_mutex);
    return _shard_map.upsert_all(rows);
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::load_counters(const GroupId& group) const
    -> std::pair<std::uint64_t, std::uint64_t> {
    auto g = find_group(group);
    if (!g) {
        return {0, 0};
    }
    return {g->_reads.load(std::memory_order_relaxed), g->_writes.load(std::memory_order_relaxed)};
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::route_and_run(
    std::optional<Key> key, std::optional<GroupId> group, std::optional<shard_epoch> expected_epoch,
    const std::vector<std::byte>* command, bool is_read, std::chrono::milliseconds timeout,
    const std::vector<Key>* txn_keys, bool plain_with_keys, bool barrier_only) -> future_type {
    std::exception_ptr last_error;

    for (std::size_t attempt = 0; attempt <= _cfg.max_route_retries; ++attempt) {
        // ── resolve ──────────────────────────────────────────────────────────
        std::optional<descriptor_type> desc;
        if (key.has_value()) {
            const Key position = position_of(*key);
            std::shared_lock lock(_map_mutex);
            desc = _shard_map.lookup(position);
        } else {
            std::shared_lock lock(_map_mutex);
            desc = _shard_map.find(*group);
        }

        if (!desc.has_value()) {
            // A hole in the map is repairable from the local groups exactly
            // once; if it survives that, the shard genuinely is not here.
            if (attempt == 0 && refresh_map_from_local_groups()) {
                continue;
            }
            last_error = key.has_value()
                             ? std::make_exception_ptr(unrouted_key_exception<Key>{*key})
                             : std::make_exception_ptr(
                                   unknown_shard_exception<GroupId>{*group, "no routing row"});
            break;
        }

        auto local = find_group(desc->_group_id);
        if (!local) {
            // The routing row exists but the replica is elsewhere. Nothing this
            // host can do; the caller must reach one of the shard's voters.
            last_error = std::make_exception_ptr(unknown_shard_exception<GroupId>{
                desc->_group_id, "no local replica; try one of its voters"});
            break;
        }

        // ── the split freeze ─────────────────────────────────────────────────
        //
        // A split in flight is a freeze for writes. The split entry is in the
        // log from the moment it is proposed, and a write appended after it
        // applies after the cut: to the narrowed parent, for a key that may
        // now be a child's, where nothing ever reads it again. Reads are
        // unaffected until the split applies, so they are still served.
        //
        // A write holds `_proposal_gate` shared from here until its entry is
        // appended; see the member for why. The gate is taken, and the freeze
        // checked, BEFORE the epoch and range checks below, not after them.
        // In the other order a write could pass the epoch check, lose the CPU
        // while the split was admitted, committed and applied (about a
        // millisecond on an idle in-process cluster), then take the gate, see
        // the shard back to `stable`, and append to the narrowed parent under
        // the epoch it had already validated: acknowledged, and lost (1 in
        // ~200 runs of a_write_racing_a_split_is_never_lost under load).
        //
        // The acquire load pairs with the store in `release()`. A write that
        // finds the shard no longer `splitting` after a split was admitted
        // therefore also sees the descriptor that split's apply wrote, and the
        // epoch check below redirects it to the child.
        std::shared_lock<std::shared_mutex> gate;
        if (!is_read) {
            gate = std::shared_lock<std::shared_mutex>(local->_proposal_gate);
            if (local->_operation.load(std::memory_order_acquire) ==
                shard_operation_state::splitting) {
                gate = {};
                last_error = std::make_exception_ptr(
                    shard_busy_exception<GroupId>{desc->_group_id, "split in flight"});
                if (attempt < _cfg.max_route_retries) {
                    std::this_thread::sleep_for(_cfg.route_retry_backoff);
                    refresh_map_from_local_groups();
                    continue;
                }
                break;
            }
        }

        // ── an inherited split ───────────────────────────────────────────────
        //
        // The freeze above is set by the leader that ADMITTED a split. A
        // leader elected with that split entry in its log, uncommitted, never
        // admitted anything: its shard reads `stable` and its epoch is the
        // parent's until the entry applies. A write let through now is
        // appended after the inherited entry and applies after the cut, to
        // the narrowed parent, for a key a child may own: acknowledged, and
        // lost. The same holds for an inherited `merge_prepare`. So a write
        // waits until no admin entry from an earlier term is left unapplied,
        // which is as soon as this leader's election no-op commits. After
        // that the split has applied, and the epoch check below redirects.
        //
        // Only a leader is asked: anywhere else the leadership check below
        // gives the better answer. `submit_command` repeats this check under
        // the node's own lock, so a node that lost and regained leadership
        // between here and there still cannot append behind such an entry.
        if (!is_read && local->_node->is_leader() &&
            local->_node->has_inherited_admin_entry_pending()) {
            gate = {};
            last_error = std::make_exception_ptr(shard_busy_exception<GroupId>{
                desc->_group_id, "inherited split or merge not yet applied"});
            if (attempt < _cfg.max_route_retries) {
                std::this_thread::sleep_for(_cfg.route_retry_backoff);
                refresh_map_from_local_groups();
                continue;
            }
            break;
        }

        // ── epoch ────────────────────────────────────────────────────────────
        //
        // The local replica's own descriptor is the authority; the map is a
        // cache of it. A disagreement means the map is stale, so repair it and
        // re-resolve — that is what makes a split cost an in-flight request one
        // extra resolution instead of a placement-driver query.
        if (local->_descriptor._epoch != desc->_epoch) {
            last_error =
                std::make_exception_ptr(shard_epoch_mismatch_exception<GroupId, Key, node_id_type>{
                    desc->_group_id,
                    desc->_epoch,
                    local->_descriptor._epoch,
                    {local->_descriptor}});
            refresh_map_from_local_groups();
            continue;
        }
        if (expected_epoch.has_value() && *expected_epoch != local->_descriptor._epoch) {
            // The caller computed this request against a descriptor that has
            // since moved. Serving it would apply a command to a range the
            // caller no longer believes is there.
            last_error =
                std::make_exception_ptr(shard_epoch_mismatch_exception<GroupId, Key, node_id_type>{
                    desc->_group_id,
                    *expected_epoch,
                    local->_descriptor._epoch,
                    {local->_descriptor}});
            break;
        }

        // ── cross-shard admission ────────────────────────────────────────────
        //
        // There is no distributed transaction here, and pretending otherwise
        // would be the worst available failure: a command silently applied to a
        // shard that does not own its key produces a state no invariant catches.
        //
        // A transaction op names its own keys, all of which must be here. One
        // that is not means the coordinator partitioned against a routing
        // table that has since moved: refuse with the descriptors now covering
        // the stray keys, so it re-partitions without asking anyone else
        // (multi-raft-transactions Requirement 3.5).
        if (txn_keys != nullptr) {
            std::vector<descriptor_type> covering{local->_descriptor};
            bool outside = false;
            for (const auto& k : *txn_keys) {
                const Key position = position_of(k);
                if (local->_descriptor._range.contains(position)) {
                    continue;
                }
                outside = true;
                std::optional<descriptor_type> other;
                {
                    std::shared_lock lock(_map_mutex);
                    other = _shard_map.lookup(position);
                }
                if (other.has_value() &&
                    std::none_of(covering.begin(), covering.end(),
                                 [&](const auto& d) { return d._group_id == other->_group_id; })) {
                    covering.push_back(*other);
                }
            }
            if (outside) {
                last_error = std::make_exception_ptr(
                    shard_epoch_mismatch_exception<GroupId, Key, node_id_type>{
                        desc->_group_id, desc->_epoch, local->_descriptor._epoch,
                        std::move(covering)});
                break;
            }
        } else if (command != nullptr && _cfg.partitioner) {
            const auto command_key = _cfg.partitioner(*command);
            if (!local->_descriptor._range.contains(position_of(command_key))) {
                last_error = std::make_exception_ptr(cross_shard_command_exception<GroupId, Key>{
                    desc->_group_id, command_key, local->_descriptor._range});
                break;
            }
        }

        // ── the merge freeze ─────────────────────────────────────────────────
        //
        // A source that has applied `merge_prepare` no longer owns its range in
        // any useful sense: the target is about to take it. Serving a proposal
        // or a read here would produce a write the survivor never absorbs, or a
        // read of state that is about to move. The client backs off and retries;
        // the retry either succeeds against the source again (the merge rolled
        // back) or is redirected by an epoch mismatch (it committed).
        //
        // The split freeze is checked above, before the epoch check.
        if (local->_operation.load(std::memory_order_relaxed) ==
            shard_operation_state::merging_source) {
            gate = {};
            GroupId merge_target{};
            {
                std::lock_guard merge_lock(local->_merge_mutex);
                merge_target = local->_merge_target.value_or(GroupId{});
            }
            last_error = std::make_exception_ptr(
                shard_merging_exception<GroupId>{desc->_group_id, merge_target});
            if (attempt < _cfg.max_route_retries) {
                std::this_thread::sleep_for(_cfg.route_retry_backoff);
                refresh_map_from_local_groups();
                continue;
            }
            break;
        }

        // ── leadership ───────────────────────────────────────────────────────
        note_activity(*local);
        if (!local->_node->is_leader()) {
            last_error = std::make_exception_ptr(shard_not_leader_exception<GroupId, node_id_type>{
                desc->_group_id, local->_node->known_leader()});
            break;
        }

        // ── submit ───────────────────────────────────────────────────────────
        //
        // Load is counted here, at the routing layer, so that load-based split
        // works for ANY state machine — including one with no sizing hooks.
        // Channel (c′). The `_enabled` test is a load from an immutable config
        // member and is what Requirement 9.7's "one predictable branch when
        // off" buys: with sampling off the host never takes the lock, and the
        // sampler never runs.
        if (_cfg.load_split._enabled && key.has_value()) {
            std::lock_guard lock(local->_sampler_mutex);
            local->_load_sampler.observe(position_of(*key));
        }
        // Load buckets (Requirement 3.1): the same keyed requests `_reads` and
        // `_writes` count below, into the bucket holding the key. Keyless
        // requests stay shard-level only (Requirement 3.4). One branch on an
        // immutable member when off (Requirement 1.2); no lock when on.
        const bool count_bucket = _cfg.buckets._enabled && key.has_value();
        if (count_bucket) {
            local->_bucket_set->count(position_of(*key), is_read ? 0 : command->size(), is_read);
        }

        if (is_read) {
            local->_reads.fetch_add(1, std::memory_order_relaxed);
            // Latency is sampled HERE, not in `node<Types>::read_state`, for
            // three reasons in order of weight (design §6.1.4): the node cannot
            // see the shard-map lookup or the epoch validation the client
            // actually paid for; the node cannot attribute a read rejected
            // before it ran; and `node<Types>` is closed to changes beyond the
            // admin-entry hook and the group-id field.
            //
            // The clock starts at the top of the retry loop, so a read that
            // resolved twice reports what the caller waited, not what the last
            // attempt took.
            const auto started = std::chrono::steady_clock::now();
            const auto& g = local;
            auto bucket_key = count_bucket ? key : std::nullopt;
            // A barrier skips the state copy (node::read_barrier); it is
            // still a read for the counters, of zero bytes.
            auto read = barrier_only ? local->_node->read_barrier(timeout)
                                     : local->_node->read_state(timeout);
            return std::move(read).thenTry(
                [g, started, timeout, bucket_key = std::move(bucket_key)](auto&& result) {
                    // A completed read AND a timed-out read are both samples;
                    // the timeout is clamped at its deadline. A percentile over
                    // the requests that survived reports the health of the
                    // survivors. Rejections before execution are excluded, and
                    // they never reach here — `not_leader` and epoch mismatch
                    // are refused above, before this continuation exists.
                    auto elapsed = std::chrono::duration_cast<std::chrono::nanoseconds>(
                        std::chrono::steady_clock::now() - started);
                    if (result.hasException()) {
                        elapsed = std::min(
                            elapsed, std::chrono::duration_cast<std::chrono::nanoseconds>(timeout));
                    }
                    g->_read_latency.record(elapsed);
                    auto value = std::forward<decltype(result)>(result).value();
                    g->_read_bytes.fetch_add(value.size(), std::memory_order_relaxed);
                    if (bucket_key.has_value()) {
                        g->_bucket_set->add_bytes(*bucket_key, value.size(), true);
                    }
                    return value;
                });
        }
        local->_writes.fetch_add(1, std::memory_order_relaxed);
        local->_write_bytes.fetch_add(command->size(), std::memory_order_relaxed);
        if constexpr (is_transactional_state_machine_v<typename Types::state_machine_type>) {
            if (txn_keys == nullptr || plain_with_keys) {
                return submit_plain_enveloped(*local->_node, *command, timeout);
            }
        }
        if constexpr (is_transactional_state_machine_v<typename Types::state_machine_type>) {
            // Every transaction op's result feeds Requirement 12's metrics.
            // The op code is the envelope's third byte (magic, version, op).
            const std::uint8_t op =
                command->size() > 2 ? static_cast<std::uint8_t>((*command)[2]) : 0;
            const auto started = std::chrono::steady_clock::now();
            return local->_node->submit_command(*command, timeout)
                .thenValue([this, op, started](std::vector<std::byte> bytes) {
                    note_txn_result(op, bytes,
                                    std::chrono::duration_cast<std::chrono::nanoseconds>(
                                        std::chrono::steady_clock::now() - started));
                    return bytes;
                });
        } else {
            return local->_node->submit_command(*command, timeout);
        }
    }

    if (!last_error) {
        last_error = std::make_exception_ptr(
            std::runtime_error("multi_raft: routing exhausted its retries with no recorded error"));
    }
    return failed_future(std::move(last_error));
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::submit_command(const Key& key,
                                                     const std::vector<std::byte>& command,
                                                     std::chrono::milliseconds timeout)
    -> future_type {
    return route_and_run(key, std::nullopt, std::nullopt, &command, false, timeout);
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::submit_command(const GroupId& group,
                                                     shard_epoch expected_epoch,
                                                     const std::vector<std::byte>& command,
                                                     std::chrono::milliseconds timeout)
    -> future_type {
    return route_and_run(std::nullopt, group, expected_epoch, &command, false, timeout);
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::submit_command(const std::vector<std::byte>& command,
                                                     std::chrono::milliseconds timeout)
    -> future_type {
    if (!_cfg.partitioner) {
        return failed_future(std::make_exception_ptr(std::logic_error(
            "multi_raft: submit_command(command) needs a partitioner; name the key instead")));
    }
    return route_and_run(_cfg.partitioner(command), std::nullopt, std::nullopt, &command, false,
                         timeout);
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::submit_txn(const std::vector<Key>& keys,
                                                 const std::vector<std::byte>& envelope,
                                                 std::chrono::milliseconds timeout) -> future_type
requires is_transactional_state_machine_v<typename Types::state_machine_type>
{
    if (keys.empty()) {
        return failed_future(std::make_exception_ptr(
            std::invalid_argument("multi_raft: submit_txn needs at least one key")));
    }
    return route_and_run(keys.front(), std::nullopt, std::nullopt, &envelope, false, timeout,
                         &keys);
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::submit_multi_key_command(
    const std::vector<Key>& keys, const std::vector<std::byte>& command,
    std::chrono::milliseconds timeout) -> future_type {
    if (keys.empty()) {
        return failed_future(std::make_exception_ptr(
            std::invalid_argument("multi_raft: submit_multi_key_command needs a key")));
    }
    return route_and_run(keys.front(), std::nullopt, std::nullopt, &command, false, timeout, &keys,
                         true);
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::submit_plain_enveloped(group_node_type& node,
                                                             const std::vector<std::byte>& command,
                                                             std::chrono::milliseconds timeout)
    -> future_type {
    using sm_type = typename Types::state_machine_type;
    using codec_type = typename sm_type::key_codec_type;
    static_assert(std::same_as<typename sm_type::key_type, Key>,
                  "multi_raft: a transactional_state_machine's Key must be the host's Key");

    const auto decode_checked = [this](std::vector<std::byte> bytes) -> txn_result<Key> {
        auto res = decode_txn_result<Key, codec_type>(bytes);
        if (res._status == txn_result_status::write_conflict && res._holder.has_value()) {
            // A prepare's answer to a held key.
            res._status = txn_result_status::key_locked;
        }
        if (res._status == txn_result_status::key_locked) {
            emit_txn_metric("kythira.multiraft.txn.conflict", {{"kind", "key_locked"}}, 1);
            const auto holder = res._holder.value_or(txn_lock_holder<Key>{});
            throw key_locked_exception<Key>(res._key, holder._txn, holder._primary);
        }
        return res;
    };

    if constexpr (sm_type::k_mvcc == mvcc::on) {
        // Every write carries a commit timestamp under mvcc::on (design "all
        // writes carry timestamps"), and the timestamp must be taken after
        // the write is visible as an intent: a reader whose start timestamp
        // is later then finds the intent and waits, where a one-phase entry
        // could still be in flight when it reads. So a plain write is a
        // one-key transaction: prepare, timestamp, commit.
        if (!_cfg.partitioner) {
            return failed_future(std::make_exception_ptr(std::logic_error(
                "multi_raft: a plain write under mvcc::on needs config partitioner")));
        }
        try {
            const auto deadline = std::chrono::steady_clock::now() + timeout;
            const auto left = [deadline] {
                return std::max(std::chrono::duration_cast<std::chrono::milliseconds>(
                                    deadline - std::chrono::steady_clock::now()),
                                std::chrono::milliseconds{1});
            };
            const Key key = _cfg.partitioner(command);
            const txn_id id = make_txn_id();
            const auto encode = [](const txn_envelope<Key>& env) {
                return encode_txn_envelope<Key, codec_type>(env);
            };

            // The intent lives until the deadline, so a write lost with this
            // host is aborted by a resolver once the caller has given up.
            const auto ttl_deadline = txn_now_ms() + static_cast<std::uint64_t>(timeout.count());
            auto prepared = decode_checked(
                node.submit_command(
                        encode(txn_envelope<Key>{txn_prepare<Key>{
                            id, key, {txn_write<Key>{key, command}}, {}, 0, ttl_deadline, true}}),
                        left())
                    .get());
            if (prepared._status != txn_result_status::ok &&
                prepared._status != txn_result_status::validated) {
                throw std::logic_error("multi_raft: a plain write's prepare returned status " +
                                       std::to_string(static_cast<int>(prepared._status)));
            }

            std::uint64_t commit_ts = 0;
            try {
                commit_ts = plain_write_timestamp(left());
            } catch (...) {
                // Best effort: a resolver aborts it at the deadline anyway.
                try {
                    std::ignore =
                        node.submit_command(
                                encode(txn_envelope<Key>{txn_abort<Key>{id, key, {key}}}), left())
                            .get();
                } catch (...) {
                }
                throw;
            }

            auto committed = decode_checked(
                node.submit_command(
                        encode(txn_envelope<Key>{txn_commit_primary<Key>{id, key, commit_ts}}),
                        left())
                    .get());
            if (committed._status != txn_result_status::ok) {
                // A resolver aborted it first: the caller outlived its own
                // timeout. Nothing was written.
                throw std::runtime_error(
                    "multi_raft: a plain write was aborted before its "
                    "commit (status " +
                    std::to_string(static_cast<int>(committed._status)) + ")");
            }
            promise_default<std::vector<std::byte>> p;
            auto f = p.getFuture();
            p.setValue(std::move(committed._payload));
            return f;
        } catch (...) {
            return failed_future(std::current_exception());
        }
    } else {
        const auto envelope =
            encode_txn_envelope<Key, codec_type>(txn_envelope<Key>{txn_plain{command}});
        return node.submit_command(envelope, timeout)
            .thenValue([decode_checked](std::vector<std::byte> bytes) -> std::vector<std::byte> {
                auto res = decode_checked(std::move(bytes));
                if (res._status != txn_result_status::ok) {
                    throw std::logic_error(
                        "multi_raft: a plain command returned transaction status " +
                        std::to_string(static_cast<int>(res._status)));
                }
                return std::move(res._payload);
            });
    }
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::plain_write_timestamp(std::chrono::milliseconds timeout)
    -> std::uint64_t {
    try {
        return allocate_timestamps(1, timeout).get()._first;
    } catch (const shard_not_leader_exception<GroupId, node_id_type>&) {
        timestamp_forwarder forwarder;
        {
            std::lock_guard lock(_resolver_mutex);
            forwarder = _timestamp_forwarder;
        }
        if (!forwarder) {
            throw;
        }
        return forwarder(1, timeout)._first;
    }
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::set_timestamp_forwarder(timestamp_forwarder forwarder)
    -> void {
    std::lock_guard lock(_resolver_mutex);
    _timestamp_forwarder = std::move(forwarder);
}

// ─────────────────────────────────────────────────────────────────────────────
// Leader-side transaction resolver (multi-raft-transactions task 7)
// ─────────────────────────────────────────────────────────────────────────────
//
// Each pass, on every group this host leads:
//
//   1. Read the shard's open and finished transactions (one hold of the
//      node's lock, nothing proposed).
//   2. For each open transaction whose earliest intent deadline has passed,
//      oldest first and at most `resolver_batch`: propose
//      `check_and_resolve(txn, primary, now)` on the primary's shard, here
//      or through the forwarder. Its answer is the transaction's fate
//      (Requirement 4.3): `committed` rolls this shard's intents forward with
//      `commit_secondary`, `aborted` removes them with `abort`, `pending`
//      means a live coordinator is heartbeating the record, so they stay
//      (Requirement 4.5).
//   3. For each finished transaction this leader has seen finished for
//      `txn_record_retention`, propose `txn_cleanup` (Requirement 4.7).
//
// Bound (Requirement 4.6): an intent expires at its deadline; the resolver
// next looks within one interval; the resolve's entries then commit within
// the next. Hence TTL plus two intervals while the primary is reachable.

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::set_txn_forwarder(txn_forwarder forwarder) -> void {
    std::lock_guard lock(_resolver_mutex);
    _txn_forwarder = std::move(forwarder);
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::set_foreign_txn(std::function<bool(const Key&)> is_foreign,
                                                      txn_forwarder send) -> void {
    std::lock_guard lock(_resolver_mutex);
    _is_foreign_key = std::move(is_foreign);
    _foreign_txn_send = std::move(send);
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::create_oracle_group(const std::vector<node_id_type>& voters)
    -> void
requires is_transactional_state_machine_v<typename Types::state_machine_type>
{
    if (!_cfg.oracle_group.has_value()) {
        throw std::logic_error("multi_raft: create_oracle_group needs config oracle_group");
    }
    // An empty range: the group owns no keys. It is never published, so the
    // range only matters to anything that reads the local descriptor.
    create_group_impl(descriptor_type{._group_id = *_cfg.oracle_group,
                                      ._range = shard_range<Key>{._start = Key{}, ._end = Key{}},
                                      ._epoch = shard_epoch{},
                                      ._voters = voters,
                                      ._learners = {},
                                      ._leader_hint = std::nullopt},
                      {}, false);
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::local_group_overlapping(const descriptor_type& desc) const
    -> std::optional<GroupId> {
    const auto& want = desc._range;
    std::shared_lock lock(_registry_mutex);
    for (const auto& [id, g] : _groups) {
        if (id == desc._group_id || is_oracle_group(id) ||
            g->_destroyed.load(std::memory_order_acquire)) {
            continue;
        }
        const auto& have = g->_descriptor._range;
        // [a, b) and [c, d) share a key when a < d and c < b, an absent
        // bound being unbounded on its side.
        const bool below =
            !want.end().has_value() || !have.start().has_value() || *have.start() < *want.end();
        const bool above =
            !have.end().has_value() || !want.start().has_value() || *want.start() < *have.end();
        if (below && above) {
            return id;
        }
    }
    return std::nullopt;
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::is_oracle_group(const GroupId& group) const -> bool {
    return _cfg.oracle_group.has_value() && *_cfg.oracle_group == group;
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::allocate_timestamps(std::size_t n,
                                                          std::chrono::milliseconds timeout)
    -> future_default<timestamp_range> {
    if (_cfg.allocate_timestamps) {
        return hook_timestamp_oracle{_cfg.allocate_timestamps}.allocate(n);
    }
    if (!_oracle) {
        promise_default<timestamp_range> p;
        auto f = p.getFuture();
        p.setException(std::make_exception_ptr(timestamp_oracle_unavailable_exception(
            "multi_raft: no timestamp oracle (set oracle_group or allocate_timestamps)")));
        return f;
    }
    return _oracle->allocate(n, timeout);
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::oracle_stats() const -> timestamp_oracle_counts {
    return _oracle ? _oracle->stats() : timestamp_oracle_counts{};
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::txn_now_ms() const -> std::uint64_t {
    if (_cfg.txn_clock_ms) {
        return _cfg.txn_clock_ms();
    }
    return static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
                                          std::chrono::system_clock::now().time_since_epoch())
                                          .count());
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::txn_resolver_stats() const -> txn_resolver_counts {
    return txn_resolver_counts{
        ._passes = _resolver_passes.load(std::memory_order_relaxed),
        ._committed = _resolved_committed.load(std::memory_order_relaxed),
        ._aborted = _resolved_aborted.load(std::memory_order_relaxed),
        ._pending = _resolved_pending.load(std::memory_order_relaxed),
        ._unreachable = _resolve_unreachable.load(std::memory_order_relaxed),
        ._cleaned = _txn_cleaned.load(std::memory_order_relaxed),
    };
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::start_resolver() -> void {
    std::lock_guard lock(_resolver_mutex);
    if (_resolver_thread.joinable()) {
        return;
    }
    _resolver_stopping = false;
    _resolver_due = false;
    _last_resolver_run = std::chrono::steady_clock::now();
    _resolver_thread = std::thread([this] { resolver_loop(); });
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::stop_resolver() -> void {
    std::thread worker;
    {
        std::lock_guard lock(_resolver_mutex);
        _resolver_stopping = true;
        worker = std::move(_resolver_thread);
    }
    _resolver_cv.notify_all();
    if (worker.joinable()) {
        worker.join();
    }
    // Leader-local memory: a restarted host relearns it, as a new leader does.
    _resolver_memory.clear();
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::resolver_loop() -> void {
    for (;;) {
        {
            std::unique_lock lock(_resolver_mutex);
            _resolver_cv.wait(lock, [this] { return _resolver_stopping || _resolver_due; });
            if (_resolver_stopping) {
                return;
            }
            _resolver_due = false;
        }
        try {
            resolver_pass();
        } catch (const std::exception& e) {
            // A pass is best effort: whatever it did not finish, the next
            // one finds again.
            _cfg.logger.warning("multi_raft: transaction resolver pass failed",
                                {{"error", e.what()}});
        }
    }
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::resolver_pass() -> void {
    _resolver_passes.fetch_add(1, std::memory_order_relaxed);
    std::unordered_map<GroupId, resolver_group_memory> kept;
    gc_points safe_point;
    bool gc_sampled = false;
    if constexpr (is_transactional_state_machine_v<typename Types::state_machine_type>) {
        if constexpr (Types::state_machine_type::k_mvcc == mvcc::on) {
            // Only a host that leads a shard proposes gc, so only it samples.
            const bool leads_a_shard = std::ranges::any_of(all_groups(), [this](const auto& g) {
                return !is_oracle_group(g->_group_id) && g->_node->is_leader();
            });
            if (leads_a_shard) {
                safe_point = gc_safe_point();
                gc_sampled = true;
            }
        }
    }
    for (const auto& g : all_groups()) {
        {
            std::lock_guard lock(_resolver_mutex);
            if (_resolver_stopping) {
                return;
            }
        }
        if (!g->_node->is_leader()) {
            continue;
        }
        auto memory = std::move(_resolver_memory[g->_group_id]);
        resolve_group(*g, memory);
        if (gc_sampled && !is_oracle_group(g->_group_id)) {
            collect_group(*g, memory, safe_point);
        }
        kept.emplace(g->_group_id, std::move(memory));
    }
    // Groups this host no longer leads (or no longer has) forget theirs.
    _resolver_memory = std::move(kept);
}

// Garbage collection (multi-raft-transactions task 13, Requirement 8.6).
//
// The safe point is "the oracle's current value minus the lifetime", but the
// oracle counts, it does not tell time. So each pass on a host that leads a
// shard takes one timestamp and remembers when; the safe point is the newest
// sample at least `txn_gc_lifetime` old. Any transaction that started after
// that sample was taken has a larger start timestamp, so a transaction
// younger than the lifetime is never below the safe point. Hosts sample
// independently: a safe point is only ever a real oracle value from at least
// one lifetime ago, whichever host proposes it, and the wrapper ignores one
// that does not raise its own.
//
// Version pressure. A shard whose old versions pass
// `txn_gc_version_budget_bytes` takes the sample `txn_gc_pressure_lifetime`
// old instead, held at or below the oldest start timestamp of a transaction
// with an intent on the shard. A transaction that started after that sample
// keeps its snapshot by the same argument; one older that holds nothing on
// the shard is past every transaction timeout or an idle WATCH, and it fails
// with `snapshot_too_old` rather than reading a version that is gone. The
// change feed, replication, SCAN and the RDB export read each key's newest
// value, never an old version, so early collection takes nothing from them.

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::gc_safe_point() -> gc_points {
    using steady = std::chrono::steady_clock;
    const auto now = steady::now();
    try {
        const auto ts =
            plain_write_timestamp(std::max(_cfg.resolver_interval, std::chrono::milliseconds{100}));
        _gc_samples.push_back(gc_sample{now, ts});
    } catch (const std::exception& e) {
        // No oracle reachable this pass; older samples still count.
        _cfg.logger.debug("multi_raft: gc could not sample the oracle", {{"error", e.what()}});
    }
    gc_points out;
    const auto cutoff = now - _cfg.txn_gc_lifetime;
    while (_gc_samples.size() >= 2 && _gc_samples[1]._at <= cutoff) {
        _gc_samples.pop_front();
    }
    if (!_gc_samples.empty() && _gc_samples.front()._at <= cutoff) {
        out._normal = _gc_samples.front()._ts;
    }
    if (_cfg.txn_gc_pressure_lifetime < _cfg.txn_gc_lifetime) {
        // The newest sample at least the pressure lifetime old.
        const auto pressure_cutoff = now - _cfg.txn_gc_pressure_lifetime;
        for (auto it = _gc_samples.rbegin(); it != _gc_samples.rend(); ++it) {
            if (it->_at <= pressure_cutoff) {
                out._pressure = it->_ts;
                break;
            }
        }
    }
    return out;
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::collect_group(group_state& g, resolver_group_memory& memory,
                                                    const gc_points& points) -> void {
    using sm_type = typename Types::state_machine_type;
    using codec_type = typename sm_type::key_codec_type;
    const auto now = std::chrono::steady_clock::now();
    const auto group = detail::describe_value(g._group_id);

    // How much the shard's old versions hold, and the oldest transaction
    // an early safe point must not pass.
    std::optional<std::size_t> version_bytes;
    std::optional<std::uint64_t> oldest_start;
    if constexpr (requires(const sm_type& sm) {
                      { sm.inner().version_bytes() } -> std::convertible_to<std::size_t>;
                  }) {
        g._node->with_state_machine([&](sm_type& sm) {
            version_bytes = sm.inner().version_bytes();
            oldest_start = sm.oldest_intent_start_ts();
        });
        std::lock_guard lock(_txn_metrics_mutex);
        _cfg.metrics.set_metric_name("kythira.multiraft.txn.gc.version_bytes");
        _cfg.metrics.add_dimension("group", group);
        _cfg.metrics.add_value(static_cast<double>(*version_bytes));
        _cfg.metrics.emit();
    }

    std::optional<std::uint64_t> safe_point = points._normal;
    auto interval = _cfg.txn_gc_interval;
    bool early = false;
    if (version_bytes && _cfg.txn_gc_version_budget_bytes != 0 &&
        *version_bytes > _cfg.txn_gc_version_budget_bytes && points._pressure) {
        auto pressure = *points._pressure;
        if (oldest_start) {
            pressure = std::min(pressure, *oldest_start);
        }
        if (!safe_point || pressure > *safe_point) {
            safe_point = pressure;
            interval = _cfg.txn_gc_pressure_interval;
            early = true;
        }
    }
    if (!safe_point || *safe_point <= memory._gc_proposed ||
        (memory._gc_proposed != 0 && now - memory._gc_at < interval)) {
        return;
    }
    try {
        const auto res = decode_txn_result<Key, codec_type>(
            g._node
                ->submit_command(
                    encode_txn_envelope<Key, codec_type>(txn_envelope<Key>{txn_gc{*safe_point}}),
                    std::max(_cfg.resolver_interval, std::chrono::milliseconds{100}))
                .get());
        std::uint64_t dropped = 0;
        for (std::size_t i = 0; i < res._payload.size() && i < 8; ++i) {
            dropped |= static_cast<std::uint64_t>(res._payload[i]) << (8 * i);
        }
        memory._gc_proposed = *safe_point;
        memory._gc_at = now;
        emit_txn_metric("kythira.multiraft.txn.gc.versions",
                        {{"group", group}, {"trigger", early ? "pressure" : "lifetime"}},
                        static_cast<std::int64_t>(dropped));
        if (early) {
            _cfg.logger.debug("multi_raft: collected old versions early under version pressure",
                              {{"group", group},
                               {"version_bytes", std::to_string(*version_bytes)},
                               {"budget", std::to_string(_cfg.txn_gc_version_budget_bytes)},
                               {"dropped", std::to_string(dropped)}});
        }
    } catch (const std::exception& e) {
        _cfg.logger.debug("multi_raft: gc entry failed; retrying next pass",
                          {{"group", group}, {"error", e.what()}});
    }
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::resolve_group(group_state& g, resolver_group_memory& memory)
    -> void {
    using sm_type = typename Types::state_machine_type;
    using codec_type = typename sm_type::key_codec_type;
    using steady = std::chrono::steady_clock;

    struct view {
        std::vector<txn_open_view<Key>> _open;
        std::vector<txn_cleanup_item<Key>> _finished;
    };
    // Only on a leader that has applied an entry of its own term: before
    // that, its state can lack an intent or a record the old leader had.
    auto seen = g._node->with_leader_state_machine(
        [](sm_type& sm) { return view{sm.open_transactions(), sm.finished_transactions()}; });
    if (!seen.has_value()) {
        return;
    }
    const auto now = steady::now();
    const auto now_ms = txn_now_ms();
    const auto group = detail::describe_value(g._group_id);

    // ── lock ages, and Requirement 12's held / oldest gauges ─────────────────
    std::map<txn_id, steady::time_point> open_since;
    std::chrono::milliseconds oldest{0};
    for (const auto& t : seen->_open) {
        const auto it = memory._open_since.find(t._txn);
        const auto since = it == memory._open_since.end() ? now : it->second;
        open_since.emplace(t._txn, since);
        oldest =
            std::max(oldest, std::chrono::duration_cast<std::chrono::milliseconds>(now - since));
    }
    memory._open_since = std::move(open_since);
    std::size_t held = 0;
    for (const auto& t : seen->_open) {
        held += t._keys.size();
    }
    {
        std::lock_guard lock(_txn_metrics_mutex);
        _cfg.metrics.set_metric_name("kythira.multiraft.txn.intents.held");
        _cfg.metrics.add_dimension("group", group);
        _cfg.metrics.add_value(static_cast<double>(held));
        _cfg.metrics.emit();
        _cfg.metrics.set_metric_name("kythira.multiraft.txn.intents.oldest_age_ms");
        _cfg.metrics.add_dimension("group", group);
        _cfg.metrics.add_value(static_cast<double>(oldest.count()));
        _cfg.metrics.emit();
    }

    // ── resolve expired intents ──────────────────────────────────────────────
    std::vector<const txn_open_view<Key>*> due;
    for (const auto& t : seen->_open) {
        if (t._deadline_ms <= now_ms) {
            due.push_back(&t);
        }
    }
    std::sort(due.begin(), due.end(),
              [](const auto* a, const auto* b) { return a->_deadline_ms < b->_deadline_ms; });
    if (due.size() > _cfg.resolver_batch) {
        due.resize(_cfg.resolver_batch);
    }
    const auto stopping = [this] {
        std::lock_guard lock(_resolver_mutex);
        return _resolver_stopping;
    };
    for (const auto* t : due) {
        if (stopping()) {
            return;
        }
        const auto resolve_outcome = [&](std::string_view outcome) {
            emit_txn_metric("kythira.multiraft.txn.resolve",
                            {{"group", group}, {"outcome", std::string{outcome}}}, 1);
        };
        txn_result<Key> fate;
        try {
            fate = decode_txn_result<Key, codec_type>(send_txn_op(
                {t->_primary},
                encode_txn_envelope<Key, codec_type>(
                    txn_envelope<Key>{txn_check_and_resolve<Key>{t->_txn, t->_primary, now_ms}}),
                true));
        } catch (const std::exception& e) {
            _resolve_unreachable.fetch_add(1, std::memory_order_relaxed);
            resolve_outcome("unreachable");
            _cfg.logger.debug("multi_raft: resolver could not reach a primary",
                              {{"txn", t->_txn.to_string()},
                               {"primary", detail::describe_value(t->_primary)},
                               {"error", e.what()}});
            continue;
        }
        if (fate._status != txn_result_status::record) {
            continue;  // not an answer check_and_resolve gives; try next pass
        }
        try {
            switch (fate._record) {
                case txn_record_status::pending:
                    _resolved_pending.fetch_add(1, std::memory_order_relaxed);
                    resolve_outcome("pending");
                    break;
                case txn_record_status::committed:
                    std::ignore = send_txn_op(
                        t->_keys,
                        encode_txn_envelope<Key, codec_type>(txn_envelope<Key>{
                            txn_commit_secondary<Key>{t->_txn, t->_keys, fate._commit_ts}}),
                        false);
                    _resolved_committed.fetch_add(1, std::memory_order_relaxed);
                    resolve_outcome("committed");
                    break;
                case txn_record_status::aborted: {
                    std::ignore = send_txn_op(
                        t->_keys,
                        encode_txn_envelope<Key, codec_type>(
                            txn_envelope<Key>{txn_abort<Key>{t->_txn, t->_primary, t->_keys}}),
                        false);
                    _resolved_aborted.fetch_add(1, std::memory_order_relaxed);
                    resolve_outcome("aborted");
                    emit_txn_metric("kythira.multiraft.txn.outcome",
                                    {{"outcome", "aborted"}, {"reason", "expired"}}, 1);
                    // Requirement 12.2: another coordinator's transaction is
                    // gone, and its owner may still be waiting to hear why.
                    const auto age = std::chrono::duration_cast<std::chrono::milliseconds>(
                        now - memory._open_since[t->_txn]);
                    _cfg.logger.warning(
                        "Transaction resolver aborted an expired transaction's locks",
                        {{"txn", t->_txn.to_string()},
                         {"primary", detail::describe_value(t->_primary)},
                         {"group", group},
                         {"keys", std::to_string(t->_keys.size())},
                         {"lock_age_ms", std::to_string(age.count())},
                         {"past_deadline_ms", std::to_string(now_ms - t->_deadline_ms)}});
                    break;
                }
            }
        } catch (const std::exception& e) {
            // The fate is known and recorded on the primary; applying it here
            // is retried next pass.
            resolve_outcome("apply_failed");
            _cfg.logger.debug("multi_raft: resolver could not apply a fate",
                              {{"txn", t->_txn.to_string()}, {"error", e.what()}});
        }
    }

    // ── clean up finished transactions past their retention ──────────────────
    std::map<txn_id, steady::time_point> finished_since;
    std::vector<txn_cleanup_item<Key>> ripe;
    for (const auto& item : seen->_finished) {
        const auto it = memory._finished_since.find(item._txn);
        const auto since = it == memory._finished_since.end() ? now : it->second;
        finished_since.emplace(item._txn, since);
        if (now - since >= _cfg.txn_record_retention) {
            ripe.push_back(item);
        }
    }
    memory._finished_since = std::move(finished_since);
    const std::size_t batch = std::max<std::size_t>(_cfg.resolver_batch, 1);
    for (std::size_t i = 0; i < ripe.size() && !stopping(); i += batch) {
        std::vector<txn_cleanup_item<Key>> items(
            ripe.begin() + static_cast<std::ptrdiff_t>(i),
            ripe.begin() + static_cast<std::ptrdiff_t>(std::min(ripe.size(), i + batch)));
        std::vector<Key> keys;
        keys.reserve(items.size());
        for (const auto& item : items) {
            keys.push_back(item._primary);
        }
        try {
            std::ignore = send_txn_op(
                keys,
                encode_txn_envelope<Key, codec_type>(txn_envelope<Key>{txn_cleanup<Key>{items}}),
                false);
        } catch (const std::exception& e) {
            _cfg.logger.debug("multi_raft: resolver cleanup failed; retrying next pass",
                              {{"group", group}, {"error", e.what()}});
            break;
        }
        _txn_cleaned.fetch_add(items.size(), std::memory_order_relaxed);
        emit_txn_metric("kythira.multiraft.txn.cleanup", {{"group", group}},
                        static_cast<std::int64_t>(items.size()));
        for (const auto& item : items) {
            memory._finished_since.erase(item._txn);
        }
    }
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::send_txn_op(const std::vector<Key>& keys,
                                                  const std::vector<std::byte>& envelope,
                                                  bool may_forward) -> std::vector<std::byte> {
    const auto timeout = std::max(_cfg.resolver_interval, std::chrono::milliseconds{1000});
    // A primary in the other host (a cross-host transaction): its host
    // answers, through the caller's hook.
    {
        std::function<bool(const Key&)> is_foreign;
        txn_forwarder send;
        {
            std::lock_guard lock(_resolver_mutex);
            is_foreign = _is_foreign_key;
            send = _foreign_txn_send;
        }
        if (is_foreign && send && !keys.empty() &&
            std::all_of(keys.begin(), keys.end(), is_foreign)) {
            return send(keys, envelope, timeout);
        }
    }
    std::exception_ptr refused;
    try {
        auto f = submit_txn(keys, envelope, timeout);
        if (!f.wait(timeout + std::chrono::milliseconds{100})) {
            throw std::runtime_error("multi_raft: resolver entry did not commit in time");
        }
        return std::move(f).get();
    } catch (const shard_not_leader_exception<GroupId, node_id_type>&) {
        refused = std::current_exception();
    } catch (const unknown_shard_exception<GroupId>&) {
        refused = std::current_exception();
    } catch (const shard_epoch_mismatch_exception<GroupId, Key, node_id_type>&) {
        refused = std::current_exception();
    } catch (const unrouted_key_exception<Key>&) {
        refused = std::current_exception();
    }
    txn_forwarder forwarder;
    if (may_forward) {
        std::lock_guard lock(_resolver_mutex);
        forwarder = _txn_forwarder;
    }
    if (!forwarder) {
        std::rethrow_exception(refused);
    }
    return forwarder(keys, envelope, timeout);
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::note_txn_result(std::uint8_t op_code,
                                                      const std::vector<std::byte>& bytes,
                                                      std::chrono::nanoseconds elapsed) -> void {
    using sm_type = typename Types::state_machine_type;
    using codec_type = typename sm_type::key_codec_type;
    txn_result<Key> res;
    try {
        res = decode_txn_result<Key, codec_type>(bytes);
    } catch (const std::exception&) {
        return;  // not ours to diagnose here; the caller decodes it too
    }
    // The op codes are the envelope variant's index plus one.
    static constexpr std::array<std::string_view, 12> op_names{"unknown",
                                                               "plain",
                                                               "one_phase",
                                                               "prepare",
                                                               "commit_primary",
                                                               "commit_secondary",
                                                               "abort",
                                                               "heartbeat",
                                                               "check_and_resolve",
                                                               "cleanup",
                                                               "gc",
                                                               "oracle_reserve"};
    static constexpr std::array<std::string_view, 9> status_names{"ok",
                                                                  "write_conflict",
                                                                  "key_locked",
                                                                  "record",
                                                                  "read_conflict",
                                                                  "snapshot_too_old",
                                                                  "already_aborted",
                                                                  "validation_failed",
                                                                  "validated"};
    const auto op = op_code < op_names.size() ? op_names[op_code] : op_names[0];
    const auto status_index = static_cast<std::size_t>(res._status);
    const auto status = status_index < status_names.size() ? status_names[status_index]
                                                           : std::string_view{"unknown"};
    {
        std::lock_guard lock(_txn_metrics_mutex);
        _cfg.metrics.set_metric_name("kythira.multiraft.txn.op");
        _cfg.metrics.add_dimension("op", op);
        _cfg.metrics.add_dimension("result", status);
        _cfg.metrics.add_count(1);
        _cfg.metrics.emit();
        // Commit latency by phase: each op's propose-to-apply time.
        _cfg.metrics.set_metric_name("kythira.multiraft.txn.op.latency");
        _cfg.metrics.add_dimension("op", op);
        _cfg.metrics.add_duration(elapsed);
        _cfg.metrics.emit();
    }
    const bool one_phase = op == "one_phase";
    if (res._status == txn_result_status::write_conflict ||
        res._status == txn_result_status::already_aborted ||
        res._status == txn_result_status::read_conflict) {
        emit_txn_metric("kythira.multiraft.txn.conflict", {{"kind", std::string{status}}}, 1);
        if (one_phase) {
            emit_txn_metric("kythira.multiraft.txn.outcome",
                            {{"outcome", "aborted"}, {"path", "one_phase"}}, 1);
        }
        return;
    }
    if (res._status == txn_result_status::validation_failed) {
        // The application refused a write: not a conflict, but the
        // transaction ends here.
        if (one_phase) {
            emit_txn_metric("kythira.multiraft.txn.outcome",
                            {{"outcome", "aborted"}, {"path", "one_phase"}}, 1);
        }
        return;
    }
    if (one_phase &&
        (res._status == txn_result_status::ok || res._status == txn_result_status::validated)) {
        emit_txn_metric("kythira.multiraft.txn.outcome",
                        {{"outcome", "committed"}, {"path", "one_phase"}}, 1);
    } else if (op == "commit_primary") {
        const bool committed = res._status == txn_result_status::ok;
        emit_txn_metric("kythira.multiraft.txn.outcome",
                        {{"outcome", committed ? "committed" : "aborted"}, {"path", "two_phase"}},
                        1);
    }
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::emit_txn_metric(
    std::string_view name, std::initializer_list<std::pair<std::string_view, std::string>> dims,
    std::int64_t count) -> void {
    std::lock_guard lock(_txn_metrics_mutex);
    _cfg.metrics.set_metric_name(name);
    for (const auto& [k, v] : dims) {
        _cfg.metrics.add_dimension(k, v);
    }
    _cfg.metrics.add_count(count);
    _cfg.metrics.emit();
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::read_state(const Key& key, std::chrono::milliseconds timeout)
    -> future_type {
    return route_and_run(key, std::nullopt, std::nullopt, nullptr, true, timeout);
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::read_barrier(const Key& key,
                                                   std::chrono::milliseconds timeout)
    -> future_type {
    return route_and_run(key, std::nullopt, std::nullopt, nullptr, true, timeout, nullptr, false,
                         true);
}

// ─────────────────────────────────────────────────────────────────────────────
// Observability
// ─────────────────────────────────────────────────────────────────────────────

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::stale_group_message_count() const -> std::uint64_t {
    return _demux.stale_group_message_count();
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::batching_statistics() const -> batching_stats {
    if (!_batcher) {
        return {};
    }
    return {._batches_sent = _batcher->batches_sent(),
            ._members_sent = _batcher->members_sent(),
            ._fallbacks = _batcher->fallbacks(),
            ._marked_destinations = _batcher->marked_destinations()};
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::executor_stripe_count() const -> std::size_t {
    return _stripe_count;
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::stripe_of(const GroupId& group) const -> std::size_t {
    auto g = find_group(group);
    return g ? g->_stripe : striped_serial_executor::npos;
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::set_unknown_group_handler(
    std::function<unknown_group_action(const GroupId&)> handler) -> void {
    _demux.set_unknown_group_handler(std::move(handler));
}

// ─────────────────────────────────────────────────────────────────────────────
// Placement driver, channel (d) (Requirement 14, design §7)
// ─────────────────────────────────────────────────────────────────────────────

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::sync_leader_membership() -> void {
    // The descriptor a group was created with names its first replica set and
    // nothing ever updated it after a membership change, so a driver that
    // added a learner could never see it arrive. The leader's own Raft
    // configuration is the truth; copy it in before reporting.
    //
    // Membership only, never the epoch. `_conf_version` is compared at apply
    // time on every replica (a split entry carries its parent's epoch), so it
    // may only move where every replica moves it identically — in the log —
    // and a leader-local bump here would make followers refuse the next
    // split. A joint configuration is skipped: it is in transit, and the
    // next heartbeat sees where it landed.
    for (const auto& g : all_groups()) {
        if (!g->_node || g->_destroyed.load(std::memory_order_acquire) || !g->_node->is_leader()) {
            continue;
        }
        const auto m = g->_node->current_membership();
        if (m.joint || m.voters.empty()) {
            continue;
        }
        auto sorted = [](std::vector<node_id_type> v) {
            std::sort(v.begin(), v.end());
            return v;
        };
        if (sorted(m.voters) == sorted(g->_descriptor._voters) &&
            sorted(m.learners) == sorted(g->_descriptor._learners)) {
            continue;
        }
        auto updated = g->_descriptor;
        updated._voters = m.voters;
        updated._learners = m.learners;
        // The routing map is left alone: it is keyed by epoch, refuses an
        // equal one, and routes by range and leader hint, not membership.
        g->_descriptor = updated;
        publish_report(*g);
    }
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::build_shard_reports() const
    -> std::vector<shard_report_type> {
    std::vector<shard_report_type> out;
    for (const auto& g : all_groups()) {
        if (is_oracle_group(g->_group_id)) {
            continue;  // not a shard: the placement driver never sees it
        }
        if (!g->_node || g->_destroyed.load(std::memory_order_acquire) || !g->_node->is_leader()) {
            continue;
        }
        shard_report_type r;
        r._descriptor = g->_descriptor;
        r._leader = _cfg.node_id;
        r._term = static_cast<std::uint64_t>(g->_node->get_current_term());
        r._operation = g->_operation.load(std::memory_order_relaxed);
        r._capacity_refusals =
            static_cast<std::size_t>(g->_capacity_refusals.exchange(0, std::memory_order_relaxed));

        if constexpr (split_policy_state_machine<typename Types::state_machine_type, Key>) {
            g->_node->with_state_machine([&](typename Types::state_machine_type& sm) {
                r._approximate_size_bytes = sm.approximate_size_bytes();
                r._approximate_key_count = sm.approximate_key_count();
            });
            r._size_available = true;
        }

        r._read_qps = static_cast<double>(g->_reads.load(std::memory_order_relaxed));
        r._write_qps = static_cast<double>(g->_writes.load(std::memory_order_relaxed));
        if (g->_bucket_set && g->_buckets_led.load(std::memory_order_acquire)) {
            r._hot_buckets =
                top_buckets(g->_bucket_set->snapshot(), _cfg.buckets._report_top_buckets);
        }

        // "Down" is the leader's own belief, formed from match indices, and it
        // is the only belief anyone holds: no other replica tracks per-peer
        // progress. A driver that waited for certainty would never act.
        //
        // "Pending" is the same belief about catching up: a replica the leader
        // tracks whose log is more than `replica_catch_up_lag` entries behind
        // its own. A learner the leader does not track yet is pending rather
        // than down — it has only just been added. A driver promotes a learner
        // only once it is no longer pending (elastic-shard-capacity Req 10.3).
        const auto last = static_cast<std::uint64_t>(g->_node->last_log_index());
        const auto behind = [&](const node_id_type& peer) {
            const auto match = g->_node->match_index_of(peer);
            return match.has_value() &&
                   static_cast<std::uint64_t>(*match) + _cfg.replica_catch_up_lag < last;
        };
        for (const auto& voter : g->_descriptor._voters) {
            if (voter == _cfg.node_id) {
                continue;
            }
            if (!g->_node->match_index_of(voter).has_value()) {
                r._down_replicas.push_back(voter);
            } else if (behind(voter)) {
                r._pending_replicas.push_back(voter);
            }
        }
        for (const auto& learner : g->_descriptor._learners) {
            if (!g->_node->match_index_of(learner).has_value() || behind(learner)) {
                r._pending_replicas.push_back(learner);
            }
        }
        r._down_replica_count = r._down_replicas.size();
        out.push_back(std::move(r));
    }
    return out;
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::build_node_report() const -> node_report_type {
    node_report_type r;
    r._node_id = _cfg.node_id;
    r._labels = _cfg.node_labels;

    if (_cfg.capacity_probe) {
        const auto [capacity, available] = _cfg.capacity_probe();
        r._capacity_bytes = capacity;
        r._available_bytes = available;
        r._used_bytes = capacity >= available ? capacity - available : 0;
    }
    r._overloaded = _cfg.overload_probe ? _cfg.overload_probe() : false;
    // How long this host has been up: what lets a capacity controller with
    // no provider metadata tell a machine that booted after its intent from
    // one that was always there (elastic-shard-capacity design §7).
    if (const auto started = _started_at_ns.load(); started != 0) {
        r._uptime = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now().time_since_epoch() -
            std::chrono::steady_clock::duration{started});
    }

    std::uint64_t reads = 0;
    std::uint64_t writes = 0;
    for (const auto& g : all_groups()) {
        ++r._shard_count;
        if (g->_node && g->_node->is_leader()) {
            ++r._leader_count;
        }
        reads += g->_reads.load(std::memory_order_relaxed);
        writes += g->_writes.load(std::memory_order_relaxed);
    }
    r._read_qps = static_cast<double>(reads);
    r._write_qps = static_cast<double>(writes);
    return r;
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::note_skipped_operator(const shard_operation_type& op,
                                                            skipped_operator_reason reason)
    -> operator_outcome {
    _operators_skipped.fetch_add(1, std::memory_order_relaxed);
    {
        std::lock_guard lock(_skip_mutex);
        ++_operator_skips[static_cast<std::uint8_t>(reason)];
    }
    _cfg.logger.info("skipped_operator", {{"group", detail::describe_value(op.group_id())},
                                          {"operation_id", std::to_string(op.operation_id())},
                                          {"operator", op.name()},
                                          {"reason", to_string(reason)}});
    _cfg.metrics.set_metric_name("shard.operator.skipped");
    _cfg.metrics.add_dimension("group", detail::describe_value(op.group_id()));
    _cfg.metrics.add_dimension("operator", op.name());
    _cfg.metrics.add_dimension("reason", to_string(reason));
    _cfg.metrics.add_count(1);
    _cfg.metrics.emit();
    return operator_outcome{
        ._operation_id = op.operation_id(), ._accepted = false, ._reason = reason};
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::apply_operator(const shard_operation_type& op)
    -> operator_outcome {
    auto g = find_group(op.group_id());
    if (!g || !g->_node || is_oracle_group(op.group_id())) {
        return note_skipped_operator(op, skipped_operator_reason::unknown_shard);
    }

    // Requirement 14.6, and the check that makes an advisory operator safe
    // rather than merely tolerable: the driver reasoned about a range that may
    // no longer exist. Comparing epochs turns a wrong action into a discarded
    // message.
    if (op.epoch() != g->_descriptor._epoch) {
        return note_skipped_operator(op, skipped_operator_reason::stale_epoch);
    }
    if (!g->_node->is_leader()) {
        return note_skipped_operator(op, skipped_operator_reason::not_leader);
    }
    // A frozen shard, or the global kill switch, silences the *automatic*
    // channels, and the placement driver is one of them. An operator who froze
    // a shard did so to stop exactly this.
    if (!_automatic_enabled.load() || g->_frozen.load(std::memory_order_relaxed)) {
        return note_skipped_operator(op, skipped_operator_reason::driver_disabled);
    }

    const auto accept = [&] {
        _operators_accepted.fetch_add(1, std::memory_order_relaxed);
        _cfg.logger.info("accepted_operator", {{"group", detail::describe_value(op.group_id())},
                                               {"operation_id", std::to_string(op.operation_id())},
                                               {"operator", op.name()}});
        _cfg.metrics.set_metric_name("shard.operator.accepted");
        _cfg.metrics.add_dimension("group", detail::describe_value(op.group_id()));
        _cfg.metrics.add_dimension("operator", op.name());
        _cfg.metrics.add_count(1);
        _cfg.metrics.emit();
        return operator_outcome{._operation_id = op.operation_id(), ._accepted = true};
    };

    // Any of these may fail asynchronously. That is not a reason to report the
    // operator as skipped: skipped means "this host declined to try", and a
    // membership change that is refused three entries later is a different
    // event with its own reporting. Conflating them would tell an operator that
    // the driver's view was stale when in fact the cluster refused.
    const auto timeout = _cfg.config.rpc_timeout();

    return std::visit(
        [&]<typename Op>(const Op& concrete) -> operator_outcome {
            if constexpr (std::same_as<Op, add_replica_operator<node_id_type>>) {
                // A voter-add naming a current learner is a promotion: the
                // second half of the learner-first sequence a placement driver
                // uses to add a replica without enlarging the quorum before
                // the replica can answer (elastic-shard-capacity Req 10.3).
                const auto& learners = g->_descriptor._learners;
                if (!concrete._as_learner && !g->_descriptor.has_voter(concrete._node) &&
                    std::find(learners.begin(), learners.end(), concrete._node) != learners.end()) {
                    g->_node->promote_to_voter(concrete._node);
                    return accept();
                }
                if (g->_descriptor.has_replica(concrete._node)) {
                    return note_skipped_operator(op, skipped_operator_reason::precondition);
                }
                if (concrete._as_learner) {
                    g->_node->add_learner(concrete._node);
                } else {
                    g->_node->add_server(concrete._node);
                }
                return accept();
            } else if constexpr (std::same_as<Op, remove_replica_operator<node_id_type>>) {
                if (!g->_descriptor.has_replica(concrete._node)) {
                    return note_skipped_operator(op, skipped_operator_reason::precondition);
                }
                g->_node->remove_server(concrete._node);
                return accept();
            } else if constexpr (std::same_as<Op, transfer_leader_operator<node_id_type>>) {
                // Naming this host, or a node that is not a voter, is a
                // precondition failure the host can see for itself — unlike a
                // transfer that is accepted and then loses its election, which
                // is an ordinary asynchronous outcome and not a skip.
                if (!g->_descriptor.has_voter(concrete._to) || concrete._to == _cfg.node_id) {
                    return note_skipped_operator(op, skipped_operator_reason::precondition);
                }
                if constexpr (!network_client_with_timeout_now<
                                  typename group_types::network_client_type,
                                  typename group_types::node_id_type>) {
                    return note_skipped_operator(op, skipped_operator_reason::unsupported);
                } else {
                    g->_node->transfer_leadership(concrete._to, timeout);
                    return accept();
                }
            } else if constexpr (std::same_as<Op, split_operator<Key>>) {
                split_options options{};
                options._channel = signal_channel::placement_driver;
                options._reason = split_reason::placement_driver;
                auto would = would_admit(op.group_id(), signal_channel::placement_driver);
                if (!would) {
                    if (would._gate == arbiter_gate::preempted) {
                        note_rejection(op.group_id(), arbiter_gate::preempted,
                                       signal_channel::placement_driver, "split",
                                       would._preempted_by);
                    }
                    return note_skipped_operator(op, skipped_operator_reason::shard_busy);
                }
                split_shard(op.group_id(), concrete._at_keys, options, timeout);
                return accept();
            } else if constexpr (std::same_as<Op, merge_operator<GroupId>>) {
                auto would = would_admit(op.group_id(), signal_channel::placement_driver);
                if (!would) {
                    if (would._gate == arbiter_gate::preempted) {
                        note_rejection(op.group_id(), arbiter_gate::preempted,
                                       signal_channel::placement_driver, "merge",
                                       would._preempted_by);
                    }
                    return note_skipped_operator(op, skipped_operator_reason::shard_busy);
                }
                merge_options options{};
                options._channel = signal_channel::placement_driver;
                options._reason = merge_reason::placement_driver;
                merge_shards(op.group_id(), concrete._into, options, timeout);
                return accept();
            } else {
                if constexpr (!network_client_with_timeout_now<
                                  typename group_types::network_client_type,
                                  typename group_types::node_id_type>) {
                    return note_skipped_operator(op, skipped_operator_reason::unsupported);
                } else {
                    scatter(op.group_id(), timeout);
                    return accept();
                }
            }
        },
        op.kind());
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::heartbeat() -> std::size_t {
    _heartbeats.fetch_add(1, std::memory_order_relaxed);

    if (_cfg.report_node_heartbeat) {
        _cfg.report_node_heartbeat(build_node_report());
    }
    if (!_cfg.report_shard_heartbeat) {
        return 0;
    }

    sync_leader_membership();

    // Built once and sent once, however many shards this host leads. That is
    // the whole point of the batch: a control plane whose load grows with shard
    // count fails at exactly the scale sharding was adopted to reach.
    auto reports = build_shard_reports();
    auto operators = _cfg.report_shard_heartbeat(reports);
    _operators_received.fetch_add(operators.size(), std::memory_order_relaxed);

    std::vector<operator_outcome> outcomes;
    outcomes.reserve(operators.size());
    for (const auto& op : operators) {
        outcomes.push_back(apply_operator(op));
    }
    if (_cfg.report_operator_outcomes && !outcomes.empty()) {
        _cfg.report_operator_outcomes(outcomes);
    }
    return operators.size();
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::maybe_heartbeat() -> void {
    if (_cfg.heartbeat_interval <= std::chrono::milliseconds::zero()) {
        // Disabled from the tick. `heartbeat()` remains available to a caller
        // driving it on its own thread, which is what a driver with a slow
        // round trip should do rather than blocking the tick.
        return;
    }
    if (!_cfg.report_shard_heartbeat && !_cfg.report_node_heartbeat) {
        return;
    }
    const auto now = std::chrono::steady_clock::now();
    if (_last_heartbeat.time_since_epoch().count() != 0 &&
        now - _last_heartbeat < _cfg.heartbeat_interval) {
        return;
    }
    _last_heartbeat = now;
    heartbeat();
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::transfer_leadership(const GroupId& group,
                                                          const node_id_type& to,
                                                          std::chrono::milliseconds timeout)
    -> future_type {
    auto g = find_group(group);
    if (!g || !g->_node) {
        return failed_future(
            std::make_exception_ptr(unknown_shard_exception<GroupId>{group, "no local replica"}));
    }
    note_activity(*g);
    return g->_node->transfer_leadership(to, timeout);
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::scatter(const GroupId& group,
                                              std::chrono::milliseconds timeout) -> future_type {
    auto g = find_group(group);
    if (!g || !g->_node) {
        return failed_future(
            std::make_exception_ptr(unknown_shard_exception<GroupId>{group, "no local replica"}));
    }
    if (!g->_node->is_leader()) {
        // Nothing to scatter: leadership is already somewhere else, which is
        // the outcome scatter exists to produce.
        return failed_future(std::make_exception_ptr(
            shard_not_leader_exception<GroupId, node_id_type>{group, g->_node->known_leader()}));
    }

    std::vector<node_id_type> candidates;
    for (const auto& v : g->_descriptor._voters) {
        if (v != _cfg.node_id) {
            candidates.push_back(v);
        }
    }
    if (candidates.empty()) {
        return failed_future(std::make_exception_ptr(
            shard_busy_exception<GroupId>{group, "no other voter to scatter leadership to"}));
    }
    // Sorted so the choice does not depend on the order membership happened to
    // be recorded in, then round-robin so two consecutive scatters on this host
    // land on different machines. Both halves matter: without the sort the
    // "round robin" would follow an arbitrary order, and without the cursor
    // every child of one split would pick the same target.
    std::sort(candidates.begin(), candidates.end());
    const auto index = _scatter_cursor.fetch_add(1, std::memory_order_relaxed) % candidates.size();
    const auto target = candidates[index];

    _cfg.logger.info("scatter", {{"group", detail::describe_value(group)},
                                 {"target", detail::describe_value(target)},
                                 {"candidates", std::to_string(candidates.size())}});
    return g->_node->transfer_leadership(target, timeout);
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::note_allocation_suggestions(
    const descriptor_type& parent, const shard_id_allocation<GroupId, node_id_type>& allocation)
    -> void {
    // Empty means "inherit", which is what happens anyway. A suggestion that
    // names exactly the parent's set (in any order) is honoured trivially.
    const auto differs = [](std::vector<node_id_type> suggested, std::vector<node_id_type> actual) {
        if (suggested.empty()) {
            return false;
        }
        std::sort(suggested.begin(), suggested.end());
        std::sort(actual.begin(), actual.end());
        return suggested != actual;
    };
    if (!differs(allocation._suggested_voters, parent._voters) &&
        !differs(allocation._suggested_learners, parent._learners)) {
        return;
    }
    _suggestions_ignored.fetch_add(1, std::memory_order_relaxed);
    _cfg.logger.info("shard.allocation.suggestion_ignored",
                     {{"parent", detail::describe_value(parent._group_id)},
                      {"child", detail::describe_value(allocation._group_id)},
                      {"suggested_voters", std::to_string(allocation._suggested_voters.size())},
                      {"suggested_learners", std::to_string(allocation._suggested_learners.size())},
                      {"reason", "split children inherit the parent's replica set"}});
    _cfg.metrics.set_metric_name("kythira.multiraft.shard.allocation.suggestion_ignored");
    _cfg.metrics.add_dimension("group", detail::describe_value(allocation._group_id));
    _cfg.metrics.add_count(1);
    _cfg.metrics.emit();
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::suggestion_ignored_count() const -> std::uint64_t {
    return _suggestions_ignored.load(std::memory_order_relaxed);
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::heartbeat_count() const -> std::uint64_t {
    return _heartbeats.load(std::memory_order_relaxed);
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::received_operator_count() const -> std::uint64_t {
    return _operators_received.load(std::memory_order_relaxed);
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::accepted_operator_count() const -> std::uint64_t {
    return _operators_accepted.load(std::memory_order_relaxed);
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::skipped_operator_count() const -> std::uint64_t {
    return _operators_skipped.load(std::memory_order_relaxed);
}

template<raft_types Types, shard_key Key, raft_group_id GroupId>
auto multi_raft<Types, Key, GroupId>::skipped_operator_count(skipped_operator_reason reason) const
    -> std::uint64_t {
    std::lock_guard lock(_skip_mutex);
    auto it = _operator_skips.find(static_cast<std::uint8_t>(reason));
    return it == _operator_skips.end() ? 0 : it->second;
}

}  // namespace kythira
