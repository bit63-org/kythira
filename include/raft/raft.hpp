// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file raft.hpp
/// @brief Main Raft consensus node — `node_config<Types>` and `node<Types>`.

#include "types.hpp"
#include "network.hpp"
#include "persistence.hpp"
#include "logger.hpp"
#include "metrics.hpp"
#include "membership.hpp"
#include "json_serializer.hpp"
#include "simulator_network.hpp"
#include "console_logger.hpp"
#include <concepts/future.hpp>

#include <raft/apply_deferred.hpp>
#include <raft/future_default.hpp>
#include <raft/persistent_state_machine.hpp>
#include <raft/snapshot_stream.hpp>
#include <raft/checkpoint_registry.hpp>
#include <raft/future_collector.hpp>
#include <raft/commit_waiter.hpp>
#include <raft/configuration_synchronizer.hpp>
#include <raft/async_scope.hpp>
#include <raft/error_handler.hpp>
#include <raft/config_entry.hpp>
#include <raft/quorum_management.hpp>

#include <algorithm>
#include <iterator>
#include <vector>
#include <optional>
#include <type_traits>
#include <unordered_map>
#include <unordered_set>
#include <map>
#include <set>
#include <limits>
#include <chrono>
#include <deque>
#include <functional>
#include <random>
#include <mutex>
#include <atomic>
#include <format>
#include <span>
#include <condition_variable>
#include <stop_token>
#include <thread>
#include <variant>

namespace kythira {

// ============================================================================
// Quorum-manager type-detection helpers
// Mirrors the _bootstrap_type_traits pattern: types that don't define
// quorum_manager_type fall back to no_op_quorum_manager transparently.
// Cannot live in types.hpp because quorum_management.hpp includes types.hpp.
// ============================================================================

template<typename T>
concept _has_quorum_manager_type = requires { typename T::quorum_manager_type; };

// Primary: no quorum_manager_type declared → fall back to no_op
template<typename T, typename NodeId, typename Address, bool = _has_quorum_manager_type<T>>
struct _quorum_manager_type_traits {
    using quorum_manager_type = no_op_quorum_manager<NodeId, Address, std::string>;
};

// Specialisation: quorum_manager_type is present → use it
template<typename T, typename NodeId, typename Address>
struct _quorum_manager_type_traits<T, NodeId, Address, true> {
    using quorum_manager_type = typename T::quorum_manager_type;
};

/// @brief Named-parameter aggregate for constructing a `node<Types>`.
///
/// Required fields have no in-struct default; omitting them in a designated
/// initializer is a compile error.  Optional fields carry defaults and may be
/// omitted without modifying existing call sites.
///
/// @tparam Types A type bundle satisfying the `raft_types` concept.
template<raft_types Types> struct node_config {
    // Type resolution — mirrors node<Types> internal aliases.
    using _bth_ = _bootstrap_type_traits<Types, typename Types::node_id_type>;
    using address_type = typename _bth_::address_type;
    using peer_discovery_type = typename _bth_::peer_discovery_type;
    using _qmth_ = _quorum_manager_type_traits<Types, typename Types::node_id_type, address_type>;
    using quorum_manager_type = typename _qmth_::quorum_manager_type;
    using placement_group_id_type = typename quorum_manager_type::placement_group_id_type;
    using _p2prth_ =
        _peer2peer_replicator_type_traits<Types, typename Types::node_id_type, address_type,
                                          typename Types::log_index_type>;
    using peer2peer_replicator_type = typename _p2prth_::peer2peer_replicator_type;

    // ── Required fields (no in-struct default) ────────────────────────────────
    typename Types::node_id_type node_id;                 ///< Unique identifier for this node.
    typename Types::network_client_type network_client;   ///< Client used to send RPCs to peers.
    typename Types::network_server_type network_server;   ///< Server used to receive incoming RPCs.
    typename Types::persistence_engine_type persistence;  ///< Durable Raft-state store.
    typename Types::logger_type logger;                   ///< Structured diagnostic logger.
    typename Types::metrics_type metrics;                 ///< Metrics back-end.
    typename Types::membership_manager_type membership;   ///< Membership-change policy.

    // ── Optional fields (have defaults) ──────────────────────────────────────
    typename Types::state_machine_type state_machine{};  ///< Application state machine.
    typename Types::configuration_type config{};         ///< Raft timing and policy configuration.
    address_type self_address{};           ///< This node's advertised network address.
    peer_discovery_type peer_discovery{};  ///< Peer-discovery back-end.
    quorum_manager_type quorum_manager{};  ///< Infrastructure quorum manager.
    std::unordered_map<typename Types::node_id_type, placement_group_id_type>
        initial_placement{};                           ///< Initial node-to-placement-group mapping.
    peer2peer_replicator_type peer2peer_replicator{};  ///< Peer-to-peer catch-up replicator.
};

/// @brief Raft consensus node with fully pluggable component types.
///
/// Implements the Raft consensus algorithm (leader election, log replication,
/// snapshotting, and joint-consensus membership changes).  All component
/// dependencies — network transport, persistence, logger, state machine,
/// quorum manager, and peer discovery — are injected via `Types` and
/// `node_config<Types>`.
///
/// ### Lifecycle
/// 1. Construct with `node_config<Types>` (preferred) or the positional constructor.
/// 2. Call `start()` to begin the election-timeout and heartbeat timers.
/// 3. Call `submit_command()` / `read_state()` from client threads.
/// 4. Call `stop()` to terminate background activity before destruction.
///
/// ### Thread safety
/// All public methods except the constructor and destructor are thread-safe.
///
/// @tparam Types A type bundle satisfying the `raft_types` concept.
///              Defaults to `default_raft_types` for simulator-based use.
template<raft_types Types = default_raft_types> class node {
public:
    /// @name Type aliases
    /// @{
    using types = Types;
    using future_type = typename Types::future_type;
    using promise_type = typename Types::promise_type;
    using try_type = typename Types::try_type;
    using network_client_type = typename Types::network_client_type;
    using network_server_type = typename Types::network_server_type;
    using persistence_engine_type = typename Types::persistence_engine_type;
    using logger_type = typename Types::logger_type;
    using metrics_type = typename Types::metrics_type;
    using membership_manager_type = typename Types::membership_manager_type;
    using state_machine_type = typename Types::state_machine_type;
    using node_id_type = typename Types::node_id_type;
    using term_id_type = typename Types::term_id_type;
    using log_index_type = typename Types::log_index_type;
    using serializer_type = typename Types::serializer_type;
    using serialized_data_type = typename Types::serialized_data_type;
    using configuration_type = typename Types::configuration_type;

    // Compound type aliases
    using log_entry_type = typename Types::log_entry_type;
    using cluster_configuration_type = typename Types::cluster_configuration_type;
    using snapshot_type = typename Types::snapshot_type;
    using request_vote_request_type = typename Types::request_vote_request_type;
    using request_vote_response_type = typename Types::request_vote_response_type;
    // Optional (`.kiro/specs/raft-pre-vote/`): a direct concrete type, not
    // typename Types::request_pre_vote_request_type, so existing Types
    // bundles that don't implement PreVote aren't required to define it
    // (mirrors fetch_log_entries_request_type's own treatment above).
    using request_pre_vote_request_type =
        request_pre_vote_request<node_id_type, term_id_type, log_index_type>;
    using request_pre_vote_response_type = request_pre_vote_response<term_id_type>;
    // Optional (dissertation §3.10, `network_client_with_timeout_now`): a
    // direct concrete type for the same reason as PreVote's above — a Types
    // bundle that predates leadership transfer must not be required to define
    // it.
    using timeout_now_request_type =
        timeout_now_request<node_id_type, term_id_type, log_index_type>;
    using timeout_now_response_type = timeout_now_response<term_id_type>;
    using append_entries_request_type = typename Types::append_entries_request_type;
    using append_entries_response_type = typename Types::append_entries_response_type;
    using install_snapshot_request_type = typename Types::install_snapshot_request_type;
    using install_snapshot_response_type = typename Types::install_snapshot_response_type;
    using fetch_log_entries_request_type =
        fetch_log_entries_request<node_id_type, term_id_type, log_index_type>;
    using fetch_log_entries_response_type =
        fetch_log_entries_response<node_id_type, term_id_type, log_index_type, log_entry_type>;

    // A node on a textual or composite id must have a client that routes by
    // that id (.kiro/specs/cloud-composite-node-ids/, Requirement 9.1); the
    // failure otherwise is a wall of overload errors deep in the RPC paths.
    // Numeric bundles keep today's duck typing, because several test bundles
    // plug in partial mock clients that the full concept would reject.
    static_assert(std::same_as<node_id_type, std::uint64_t> ||
                      kythira::network_client<network_client_type, node_id_type>,
                  "Types::network_client_type must satisfy "
                  "kythira::network_client<C, node_id_type>");

    // persistent-state-machine Requirement 1.4: the node takes the persistent
    // path for a state machine whose state lives in a kv_engine, and today's
    // byte-buffer path otherwise. raft_types only checks the persistent
    // shape (types.hpp cannot see the full concept), so check it here.
    static constexpr bool k_persistent_state =
        kythira::storage_kind_of<state_machine_type, log_index_type> ==
        kythira::state_machine_storage::persistent;
    static_assert(kythira::state_machine<state_machine_type, log_index_type> || k_persistent_state,
                  "Types::state_machine_type must satisfy kythira::state_machine or "
                  "kythira::persistent_state_machine");
    // Requirement 10.1: a fresh node restored from an object-store engine's
    // objects gets its state from the saved snapshot, and a persistent group's
    // snapshot is metadata only. Refused until checkpoints can be exported.
    static_assert(
        !k_persistent_state ||
            !requires { persistence_engine_type::restores_state_from_snapshot_store; },
        "a persistent state machine cannot run on a persistence engine that restores "
        "state from its snapshot store (object-store engines); see "
        ".kiro/specs/persistent-state-machine/ Requirement 10.1");

    // Bootstrap type aliases (with fallbacks for Types that predate them)
    using _bth = kythira::_bootstrap_type_traits<Types, node_id_type>;
    using address_type = typename _bth::address_type;
    using peer_discovery_type = typename _bth::peer_discovery_type;
    using cluster_join_request_type = typename _bth::cluster_join_request_type;
    using cluster_join_response_type = typename _bth::cluster_join_response_type;
    using cluster_leave_request_type = typename _bth::cluster_leave_request_type;
    using cluster_leave_response_type = typename _bth::cluster_leave_response_type;

    // Quorum manager type alias (with fallback to no_op for Types that predate it)
    using _qmth = kythira::_quorum_manager_type_traits<Types, node_id_type, address_type>;
    using quorum_manager_type = typename _qmth::quorum_manager_type;
    using placement_group_id_type = typename quorum_manager_type::placement_group_id_type;

    // Peer-to-peer replicator type alias (with fallback to no_op for Types that predate it)
    using _p2prth = kythira::_peer2peer_replicator_type_traits<Types, node_id_type, address_type,
                                                               log_index_type>;
    using peer2peer_replicator_type = typename _p2prth::peer2peer_replicator_type;

    using client_id_t = std::uint64_t;  ///< Opaque client identifier for session tracking.
    using serial_number_t =
        std::uint64_t;  ///< Monotonically increasing client request serial number.
    /// @}

    /// @name Constructors
    /// @{

    /// @brief Preferred constructor: all components supplied via `node_config<Types>`.
    explicit node(node_config<Types> cfg);

    /// @brief Legacy positional constructor retained for migration compatibility.
    ///
    /// Deprecated (quorum-management Req 17.3): use `node(node_config<Types>)`.
    /// No in-tree code calls it; it is kept only for out-of-tree callers.
    [[deprecated("use node(node_config<Types>)")]]
    node(node_id_type node_id, network_client_type network_client,
         network_server_type network_server, persistence_engine_type persistence,
         logger_type logger, metrics_type metrics, membership_manager_type membership,
         configuration_type config = configuration_type{},
         address_type self_address = address_type{},
         peer_discovery_type peer_discovery = peer_discovery_type{},
         peer2peer_replicator_type peer2peer_replicator = peer2peer_replicator_type{});
    /// @}

    /// @name Client operations
    /// @{

    /// @brief Submit a serialised command to the cluster for replication.
    ///
    /// The returned Future resolves with the state-machine result bytes once the
    /// entry is committed and applied.  Rejects with `std::runtime_error` if this
    /// node is not the leader, the timeout elapses, or the cluster loses quorum.
    ///
    /// @param command Serialised application command.
    /// @param timeout Maximum time to wait for the command to commit.
    /// @return Future that resolves with the state-machine result.
    auto submit_command(const std::vector<std::byte>& command, std::chrono::milliseconds timeout)
        -> future_type;

    /// @brief Submit a command with client-session deduplication.
    ///
    /// If the leader has already applied a command from `(client_id, serial_number)`,
    /// it returns the cached result without re-applying the command.  Prevents
    /// double-execution on client retry after a leader failover.
    ///
    /// @param client_id      Stable identifier assigned to the client session.
    /// @param serial_number  Monotonically increasing sequence number within the session.
    /// @param command        Serialised application command.
    /// @param timeout        Maximum time to wait for the command to commit.
    /// @return Future that resolves with the state-machine result.
    auto submit_command_with_session(client_id_t client_id, serial_number_t serial_number,
                                     const std::vector<std::byte>& command,
                                     std::chrono::milliseconds timeout) -> future_type;

    /// @brief Execute a linearisable read without appending to the log.
    ///
    /// The leader confirms its leadership via a quorum of heartbeat acknowledgements
    /// before applying the read to the state machine, satisfying linearisability.
    ///
    /// @param timeout Maximum time to wait for the read to complete.
    /// @return Future that resolves with the current state-machine state bytes.
    ///         For a persistent state machine it resolves with an empty buffer
    ///         once the read index is applied: a read-index barrier, after
    ///         which the caller reads through `with_state_machine`.
    auto read_state(std::chrono::milliseconds timeout) -> future_type;

    /// @brief A linearisable read barrier: `read_state` without the state.
    ///
    /// Confirms leadership exactly as `read_state` does (a heartbeat round,
    /// a read lease, or a single-node group) and resolves once this replica
    /// has applied every entry committed before the call, but resolves with
    /// an empty buffer instead of a copy of the state machine. The caller
    /// then reads through `with_state_machine`. `read_state` on a volatile
    /// state machine copies the whole state (`get_state`) under the node's
    /// mutex for every read, which a caller that only wants the barrier
    /// pays for nothing: on a group of a few megabytes it holds the mutex
    /// long enough to delay heartbeats.
    ///
    /// @param timeout Maximum time to wait for the barrier.
    /// @return Future that resolves with an empty buffer.
    auto read_barrier(std::chrono::milliseconds timeout) -> future_type;
    /// @}

    /// @name Lifecycle
    /// @{

    /// @brief Start the election-timeout loop and register RPC handlers.
    ///
    /// Restores persistent state, runs the bootstrap protocol if a peer-discovery
    /// back-end is configured, and then sets `_running = true`.
    auto start() -> void;

    /// @brief Gracefully stop the node and join all background threads.
    auto stop() -> void;

    /// @brief Returns `true` while the node is between `start()` and `stop()`.
    [[nodiscard]] auto is_running() const noexcept -> bool;
    /// @}

    /// @name State queries
    /// @{

    /// @brief Returns this node's unique identifier.
    [[nodiscard]] auto get_node_id() const -> node_id_type;

    /// @brief Returns the current Raft term number.
    [[nodiscard]] auto get_current_term() const -> term_id_type;

    /// @brief Returns the current consensus role (follower / candidate / leader).
    [[nodiscard]] auto get_state() const -> kythira::server_state;

    /// @brief Returns `true` if this node currently believes it is the leader.
    [[nodiscard]] auto is_leader() const -> bool;

    /// @brief Returns the node id of the most recently observed leader, if any.
    ///
    /// Populated from the `leader_id` of the last accepted AppendEntries RPC;
    /// `std::nullopt` before this node has heard from any leader (e.g. during
    /// the very first election). Used by client-facing layers built on top of
    /// `node<Types>` (e.g. `ca_cluster_node`) to redirect non-leader requests.
    [[nodiscard]] auto known_leader() const -> std::optional<node_id_type>;

    /// @brief Read-only snapshot of internal Raft state for test assertions.
    ///
    /// Valid only while the node is running and not being concurrently mutated.
    struct debug_snapshot {
        term_id_type current_term;            ///< Current term number.
        log_index_type commit_index;          ///< Highest committed log index.
        log_index_type last_applied;          ///< Highest applied log index.
        bool is_leader;                       ///< Whether this node is the leader.
        std::span<const log_entry_type> log;  ///< View of the in-memory log.
    };

    /// @brief Returns an immutable snapshot of internal state.
    [[nodiscard]] auto debug_state() const noexcept -> debug_snapshot;
    /// @}

    /// @name Cluster membership
    /// @{

    /// @brief Add a new server to the cluster via a joint-consensus configuration change.
    ///
    /// The server first joins as a learner and is promoted only once it has
    /// caught up with the log (raft-consensus Requirement 9.4, dissertation
    /// §4.2.1): catch-up runs in rounds, each replicating up to the leader's
    /// last index at the round's start, and a round that finishes within
    /// `election_timeout_min` starts the promotion. Unlike `add_learner()` and
    /// `promote_to_voter()`, no placement-capacity check is applied.
    ///
    /// The future fails if leadership is lost, if the server makes no
    /// replication progress for `append_entries_timeout() * 10`, or if it has
    /// not caught up after ten rounds. The server is then left as a learner:
    /// calling `add_server()` again resumes from there, and `remove_learner()`
    /// drops it. While one is pending, `add_server()`, `remove_server()` and
    /// `promote_to_voter()` are refused as a configuration change in progress.
    ///
    /// @param new_node Identifier of the server to add.
    /// @return Future that resolves once the configuration change is committed.
    auto add_server(node_id_type new_node) -> future_type;

    /// @brief Remove an existing server from the cluster.
    /// @param old_node Identifier of the server to remove.
    /// @return Future that resolves once the configuration change is committed.
    auto remove_server(node_id_type old_node) -> future_type;

    /// @brief Add a node to the cluster as a learner (non-voting member).
    ///
    /// A learner replicates the log and applies committed entries exactly like a
    /// follower, but never votes, never becomes a candidate, and is never counted
    /// toward quorum or election majority. Unlike `add_server()`, this is a plain
    /// (non-joint) configuration change — it never affects the voting set, so it
    /// commits under the current voting quorum with no joint-consensus phase.
    ///
    /// Rejected if the candidate's placement group has no remaining capacity
    /// relative to `_quorum_manager.topology()` (see
    /// `.kiro/specs/non-voting-nodes/`), with `learner_capacity_exceeded_exception`.
    ///
    /// @param new_node Identifier of the node to admit as a learner.
    /// @return Future that resolves once the configuration change is committed.
    auto add_learner(node_id_type new_node) -> future_type;

    /// @brief Remove a learner from the cluster.
    ///
    /// Symmetric to `add_learner()`: a plain (non-joint) configuration change,
    /// since removing a learner never affects the voting set or quorum.
    ///
    /// @param learner Identifier of the learner to remove.
    /// @return Future that resolves once the configuration change is committed.
    auto remove_learner(node_id_type learner) -> future_type;

    /// @brief Promote an existing learner to full voting membership.
    ///
    /// Reuses the joint-consensus protocol (C_old -> C_old+new -> C_new), exactly
    /// as `add_server()` does, since promotion changes the voting set. The
    /// learner's existing `_next_index`/`_match_index` entries (already populated
    /// from its time as a learner) are left untouched rather than reinitialized.
    ///
    /// Rejected if the learner's placement group has no remaining voting capacity
    /// relative to `_quorum_manager.topology()`, with
    /// `voting_capacity_exceeded_exception`. A learner blocked this way is left
    /// unaffected — it remains an ordinary learner and becomes a promotion
    /// candidate again the moment its group has room, with no bookkeeping
    /// required (see `.kiro/specs/non-voting-nodes/`).
    ///
    /// @param learner Identifier of the learner to promote.
    /// @return Future that resolves once the configuration change is committed.
    auto promote_to_voter(node_id_type learner) -> future_type;

    /// @brief Promote a learner to a witness voter through joint consensus
    ///        (`.kiro/specs/khold-block-service/` task 4).
    ///
    /// Exactly `promote_to_voter()`, except that the new configuration also
    /// lists the learner in `witnesses()`. A witness votes and counts toward
    /// quorum, never campaigns, refuses TimeoutNow, is never a leadership
    /// transfer target, serves no FetchLogEntries, and, when this node's
    /// persistence engine can describe entries (`witness_entry()`, which
    /// `append_sink_persistence` provides), receives descriptors rather than
    /// payloads. Removing a witness is `remove_server()`.
    ///
    /// @param learner Identifier of the learner to promote.
    /// @return Future that resolves once the configuration change is committed.
    auto promote_to_witness(node_id_type learner) -> future_type;

    /// @brief Whether @p id is a witness in this node's current configuration.
    [[nodiscard]] auto is_witness_member(const node_id_type& id) const -> bool;

    /// @brief Data voters the current configuration records as lagging
    /// (`.kiro/specs/khold-block-service/` task 5).
    ///
    /// Under `commit_rule::all_in_sync` the leader records a data follower
    /// that misses `member_deadline` as lagging, through a committed
    /// configuration entry, before it commits any entry without it, and
    /// records it in sync again once it has caught up. Includes markers not
    /// yet committed, like every configuration read.
    [[nodiscard]] auto lagging_members() const -> std::vector<node_id_type>;

    /// @brief Keep data follower @p id recorded as lagging while @p held,
    ///        though it keeps up (khold fail-slow, Requirement 9.5).
    ///
    /// Under `commit_rule::all_in_sync` a follower whose disk is slow but
    /// not failing keeps acknowledging, so the member deadline never marks
    /// it and every write waits for it. While held, a leader records it as
    /// lagging at its next heartbeat and never records it in sync again;
    /// releasing it lets the usual catch-up rule mark it in sync. Leader
    /// local and not persisted: the owner re-asserts it on the new leader.
    auto hold_lagging(node_id_type id, bool held) -> void;

    /// @brief Called on the leader with each data-carrying AppendEntries a
    ///        follower acknowledged and the time from send to answer,
    ///        retries included (khold fail-slow tracking, design "Failure
    ///        detection inputs").
    ///
    /// Runs with the node's lock held, on whichever thread completed the
    /// RPC: it must be quick and must not call back into the node.
    using append_ack_observer = std::function<void(node_id_type, std::chrono::nanoseconds)>;
    auto set_append_ack_observer(append_ack_observer observer) -> void;

    /// @brief Send a ClusterLeave RPC to the current leader asking it to remove this node.
    ///
    /// No-op when the network client does not satisfy the `network_client_with_cluster_leave`
    /// concept (i.e., peer-discovery-less deployments).
    ///
    /// @param timeout Maximum time to wait for the leader to acknowledge the leave.
    auto leave_cluster(std::chrono::milliseconds timeout) -> void;
    /// @}

    /// @name Periodic callbacks
    /// @{

    /// @brief Drive the election-timeout state machine; call from an external timer loop.
    auto check_election_timeout() -> void;

    /// @brief Run only the peer-to-peer gossip and catch-up step of
    /// `check_election_timeout()`, never the election check.
    ///
    /// For a node that must keep advertising its progress and pulling missing
    /// entries from peers while never campaigning. Stretching such a node's
    /// election timeout instead also stretches its pre-vote leader-stickiness
    /// window, which is keyed off the same value, so the node would refuse
    /// every legitimate pre-vote for as long as the timeout.
    auto check_peer_catch_up() -> void;

    /// @brief Drive the heartbeat loop; call from an external timer loop (leaders only).
    auto check_heartbeat_timeout() -> void;

    /// @brief Immediately replicate pending log entries to all followers.
    ///
    /// Useful in tests and immediately after `submit_command` to bypass the
    /// normal heartbeat interval.
    auto replicate_to_followers() -> void;

    /// @brief Replicate to the followers that have something new to learn.
    ///
    /// The form of `replicate_to_followers()` for a host that calls it on
    /// every tick (`multi_raft`). A follower is skipped while the last
    /// AppendEntries sent to it already carried every entry in the log and
    /// the current commit index, and is younger than one heartbeat
    /// interval. Without that, a 2 ms tick re-sent the same in-flight
    /// entries to every follower of every group on every tick whether or
    /// not anything had changed, and the transport, not the protocol, was
    /// what kept the rate down.
    auto replicate_to_followers_if_due() -> void;
    /// @}

    /// @name Administration entries (multi-Raft, `.kiro/specs/multi-raft/` §5.1)
    /// @{

    /// @brief Handler for committed administration entries.
    ///
    /// `entry_type::split` and the four merge types are **never** passed to
    /// `state_machine.apply()` — exactly as `no_op` and `configuration` are
    /// not. They are routed here instead, which is what keeps every line of
    /// split and merge logic out of the consensus core.
    ///
    /// Three properties of this callback are load-bearing:
    ///
    /// 1. **It runs on every replica, not just the leader.** It fires inside
    ///    the apply loop at the same log index on each one, which is precisely
    ///    what makes split and merge deterministic across replicas: the
    ///    decision was frozen into the entry by the leader, and every replica
    ///    then applies the same frozen decision.
    /// 2. **It runs with this node's internal mutex held.** It must not call
    ///    back into this `node` — the mutex is not recursive — and it must not
    ///    block. Anything slow belongs on the host's own queue.
    /// 3. **It is handed the state machine by reference.** That is a
    ///    deliberate departure from a bare `(entry, index)` signature: split
    ///    apply has to call `split_state()` on this replica's state machine and
    ///    `restore_from_snapshot()` on the derived child, and with the mutex
    ///    held it cannot reach either through a public `node` method without
    ///    deadlocking. Passing the reference is what lets the whole apply step
    ///    happen inside the apply loop, where its durability ordering belongs,
    ///    rather than being deferred to a later tick where a crash could lose
    ///    it.
    using admin_entry_handler_type =
        std::function<void(const log_entry_type&, log_index_type, state_machine_type&)>;

    /// @brief Install the administration-entry handler. Pass `{}` to remove it.
    ///
    /// An admin entry that commits with no handler installed is applied as a
    /// no-op and logged at warning level: silently discarding a split would
    /// leave the shard map and the replicas permanently disagreeing.
    auto set_admin_entry_handler(admin_entry_handler_type handler) -> void;

    /// @brief Append an administration entry to the log and replicate it.
    ///
    /// Leader-only, like `submit_command`. The returned future resolves once
    /// the entry is committed **and applied**, which for these entries means
    /// once the handler has run on this replica.
    ///
    /// @throws (via the future) `std::invalid_argument` if `type` is not one of
    ///         the five administration types — proposing a `normal` entry
    ///         through this path would bypass the state machine entirely.
    auto propose_admin_entry(entry_type type, std::vector<std::byte> payload,
                             std::chrono::milliseconds timeout) -> future_type;

    /// @brief Run `f` against this node's state machine under the node's lock.
    ///
    /// The sharding host needs the state machine's *leader-only* hooks —
    /// `can_split_at` and `suggest_split_keys` — before it proposes a split
    /// (design §5.3 step 2), and `node` owns the state machine. Without this
    /// there is no way to reach them at all: the host cannot hold its own copy
    /// (there would be two divergent state machines) and the admin-entry
    /// handler runs far too late, after the decision is already frozen in a
    /// committed entry.
    ///
    /// This is a deliberate fourth addition to the consensus core beyond the
    /// three the design anticipated. The design's §5.3 assumes the caller can
    /// reach `state_machine.can_split_at(...)` and does not say how; this is
    /// the smallest honest answer.
    ///
    /// `f` runs with `_mutex` held, so it must not call back into this node and
    /// must not block. It is for the cheap, read-only hooks; anything else
    /// belongs in the admin-entry handler, which is handed the same reference.
    template<typename F> auto with_state_machine(F&& f) -> decltype(auto) {
        std::lock_guard<std::mutex> lock(_mutex);
        return std::forward<F>(f)(_state_machine);
    }

    /// @brief `with_state_machine`, but only on a leader whose applied state
    /// already holds every write a previous leader acknowledged.
    ///
    /// A newly elected leader knows which entries are committed only once an
    /// entry of its own term commits (Raft §5.4.2, thesis §6.4); until it has
    /// applied that entry (the election no-op), its state machine can lack a
    /// write the old leader acknowledged. Reading it then answers as if the
    /// write never happened. Returns `std::nullopt` instead, without calling
    /// `f`, when this node is not the leader or has not yet applied an entry
    /// of its current term; the caller should treat that as "retry". The
    /// check and `f` run under one hold of `_mutex`, so they agree. Same
    /// rules for `f` as `with_state_machine`, and `f` must return a value.
    template<typename F>
    auto with_leader_state_machine(F&& f)
        -> std::optional<std::invoke_result_t<F, state_machine_type&>> {
        std::lock_guard<std::mutex> lock(_mutex);
        if (_state != kythira::server_state::leader ||
            term_at(_last_applied) != std::optional<term_id_type>{_current_term}) {
            return std::nullopt;
        }
        return std::forward<F>(f)(_state_machine);
    }

    /// @brief `with_state_machine`, but only on a replica whose state machine
    /// has caught up with its group: a leader that has applied an entry of
    /// its current term (as `with_leader_state_machine` requires), or a
    /// follower or learner that an accepted AppendEntries has left holding
    /// and having applied everything its leader had committed
    /// (`last_caught_up()`), within `max_staleness` when one is given.
    ///
    /// A replica that has never caught up since it started (a learner still
    /// being sent its snapshot, a restarted follower no leader has reached
    /// yet) holds an empty or old state machine. Read as if it were current,
    /// it answers that things do not exist which the group created long ago.
    /// Returns `std::nullopt` instead, without calling `f`; the caller should
    /// read another replica. The check and `f` run under one hold of
    /// `_mutex`, so they agree. Same rules for `f` as `with_state_machine`,
    /// and `f` must return a value.
    template<typename F>
    auto with_current_state_machine(
        F&& f, std::optional<std::chrono::steady_clock::duration> max_staleness = std::nullopt)
        -> std::optional<std::invoke_result_t<F, state_machine_type&>> {
        std::lock_guard<std::mutex> lock(_mutex);
        if (_state == kythira::server_state::leader) {
            if (term_at(_last_applied) != std::optional<term_id_type>{_current_term}) {
                return std::nullopt;
            }
        } else if (!_last_caught_up ||
                   (max_staleness &&
                    std::chrono::steady_clock::now() - *_last_caught_up > *max_staleness)) {
            return std::nullopt;
        }
        return std::forward<F>(f)(_state_machine);
    }

    /// @brief Whether this node's log holds an administration entry from an
    /// earlier term that it has not yet applied.
    ///
    /// A leader elected with another leader's split (or merge step) in its
    /// log, uncommitted, does not know the entry is there until it applies
    /// it, and nothing the sharding host keeps says a split is in flight:
    /// the host that admitted the split was the old leader. A command this
    /// node appends meanwhile goes in AFTER the inherited entry, so it
    /// applies after the cut, to a range that may no longer own its key.
    /// `multi_raft` asks this before it lets a write through; with an
    /// admin-entry handler installed, `submit_command` refuses such a
    /// command itself as well (`inherited_admin_entry_pending_exception`).
    ///
    /// Cheap in the steady state: log terms never decrease along the log, so
    /// earlier-term entries are a prefix of the unapplied suffix, and the
    /// scan stops at the first entry of the current term.
    [[nodiscard]] auto has_inherited_admin_entry_pending() const -> bool;

    /// @brief The highest log index this replica has applied to its state machine.
    ///
    /// Read under the node's lock, unlike `debug_state()`, whose span is only
    /// valid while nothing is mutating. The merge path needs it to force-apply
    /// exactly the entries a local source replica has NOT already applied —
    /// re-applying one is safe only for a state machine whose commands happen
    /// to be idempotent, which the `state_machine` concept does not require.
    /// `shard_stats` reports it too.
    [[nodiscard]] auto last_applied_index() const -> log_index_type;

    /// @brief When this node last made a snapshot (or compacted, for a
    /// persistent state machine), in ms since the Unix epoch; its
    /// construction time before any. Redis's `LASTSAVE` reports it.
    [[nodiscard]] auto last_snapshot_unix_ms() const noexcept -> std::int64_t {
        return _last_snapshot_unix_ms.load(std::memory_order_relaxed);
    }

    /// @brief Where this replica's log, commit and apply stand, read under
    ///        one lock so the figures agree with each other.
    ///
    /// For an operator reading a live node: `_last_log - _commit` is what
    /// the leader has appended but a quorum has not yet persisted,
    /// `_commit - _applied` is the apply backlog, `_pending_commands` the
    /// client proposals still waiting for their result, and on a leader
    /// `_last_log - _slowest_match` how far its slowest follower trails.
    /// A shard whose write path is stuck shows here as a queue that grows
    /// (GitHub issue 942).
    struct log_progress {
        log_index_type _last_log{0};
        log_index_type _commit{0};
        log_index_type _applied{0};
        /// Leader only: the lowest match index over its followers and
        /// learners, or
        /// `_last_log` when it has none.
        log_index_type _slowest_match{0};
        std::size_t _pending_commands{0};
        bool _leader{false};
    };
    [[nodiscard]] auto progress() const -> log_progress;

    /// @brief When an accepted AppendEntries last left this node caught up.
    ///
    /// Set when, after the request is handled, this node's commit index has
    /// reached the leader's commit index the request carried and every
    /// committed entry is applied. A heartbeat carries the leader's commit
    /// index, so on a healthy follower or learner this moves once per
    /// heartbeat interval; on one cut off from its leader, or falling
    /// behind, it stops. `now - last_caught_up()` is then a bound on how
    /// stale the local state machine can be, which read replicas export
    /// as their lag and fail closed on. A leader never sets it, and
    /// std::nullopt means the node has never been caught up.
    [[nodiscard]] auto last_caught_up() const
        -> std::optional<std::chrono::steady_clock::time_point>;

    /// @brief Snapshot the state machine at `last_applied_index()` and compact the log.
    ///
    /// Captures `state_machine.get_state()` together with the term of the last
    /// applied entry and the current configuration, saves that snapshot to the
    /// persistence engine, then discards the log entries it covers. A node
    /// restarted on the same persistence engine restores from it.
    ///
    /// The node also does this on its own: once the commands it has applied
    /// since its last snapshot add up to `snapshot_threshold_bytes()`, the
    /// apply path snapshots and compacts. Calling it directly is still useful
    /// to compact at a point the application chooses, such as before a
    /// planned restart. The overload that accepts caller-supplied state stays private: state
    /// that did not come from this node's own state machine at
    /// `last_applied_index()` would make the snapshot lie about what it covers.
    auto create_snapshot() -> void;

    /// @brief Copy the log entries in `[from, to]` out under the node's lock.
    ///
    /// The merge coordinator carries the source's log tail inside
    /// `merge_commit` so that every target replica can bring its own local
    /// source replica to the same point before reading its state.
    /// `debug_state()` exposes a span into the live log and is documented as
    /// valid only while nothing mutates; this copies, under the lock, which is
    /// what a coordinator running concurrently with replication needs.
    ///
    /// Indices with no entry — compacted away, or beyond the end — are simply
    /// absent from the result rather than reported as an error.
    [[nodiscard]] auto log_entries_between(log_index_type from, log_index_type to) const
        -> std::vector<log_entry_type>;

    /// @brief The highest log index known to be replicated on `node`.
    ///
    /// `std::nullopt` when this node is not the leader (it tracks no match
    /// indices) or when `node` is not a tracked peer.
    ///
    /// Exists so the merge coordinator can compute `min_index` over the
    /// source's voters (design §5.5) without reaching into private state. That
    /// bound is what keeps `merge_commit` carrying only the tail
    /// `(min_index, prepare_index]` rather than the source's whole log.
    [[nodiscard]] auto match_index_of(const node_id_type& node) const
        -> std::optional<log_index_type>;

    /// @brief The index of the last entry in this replica's log.
    ///
    /// Public counterpart of the internal `get_last_log_index()`, taken under
    /// the node's lock. Leadership transfer needs it on both sides: the leader
    /// to decide whether a target has caught up, the target to check that it
    /// really has before spending a term on an election it would lose.
    [[nodiscard]] auto last_log_index() const -> log_index_type;

    /// @brief Keep this node from campaigning while its log is empty.
    ///
    /// For clusters where exactly one founding member must lead first, such
    /// as ca_cluster_node, whose --bootstrap-ca node is the only one that can
    /// create the CA root and does so only as leader. Every other member is
    /// started with this set: at cluster genesis every log is empty, so only
    /// the founder can win the first election, however the election timers
    /// happen to line up. Voting is unaffected. The node campaigns normally
    /// once any entry has reached its log (replicated, restored from
    /// persistence, or covered by a snapshot), so a restarted cluster still
    /// elects without the founder.
    auto set_campaign_requires_log_entries(bool required) -> void;

    /// @brief Keep this node from ever leading while set: it votes, but never
    ///        starts an election and refuses TimeoutNow. A leader steps down
    ///        at once, in its current term (its followers elect after their
    ///        election timeout), when another voter that can campaign holds
    ///        every entry it has, or when there is no such voter at all.
    ///        Otherwise it refuses new commands and leads on only to hand
    ///        over: it catches the most up-to-date such voter up and sends it
    ///        TimeoutNow, retrying from the tick until it is deposed.
    ///
    /// For a replica whose state machine can no longer serve: a khold
    /// member whose block store failed (.kiro/specs/khold-block-service/
    /// Requirement 9.3) still has a log the others may need, so it keeps
    /// voting and replicating, but must not lead. The hand-over is why: an
    /// entry committed by this leader and the witness alone is on no other
    /// data member, the witness refuses to vote for one that lacks it
    /// (§5.4.1), and a leader that simply stepped down would leave the
    /// group without anyone able to win. Not persisted: the owner sets it
    /// again after a restart if the reason still holds.
    auto set_campaign_suppressed(bool suppressed) -> void;
    [[nodiscard]] auto campaign_suppressed() const -> bool;

    /// @brief The voting members and learners of this replica's latest
    ///        configuration, and whether it is a joint one.
    struct membership_view {
        std::vector<node_id_type> voters;
        std::vector<node_id_type> learners;
        bool joint{false};
        /// A joint configuration's outgoing voters (C_old); empty when not
        /// joint. `voters` is C_new, so a voter being removed is listed
        /// only here until C_new commits.
        std::vector<node_id_type> old_voters{};
    };

    /// @brief A copy of the configuration this replica currently runs under,
    ///        taken under the node's lock.
    ///
    /// Read-only. Exists so that a multi-Raft host can report a group's real
    /// membership to its placement driver after a learner is added or promoted
    /// (`.kiro/specs/elastic-shard-capacity/` Requirement 10.2), rather than
    /// the membership it was created with.
    [[nodiscard]] auto current_membership() const -> membership_view;

    /// @brief Where this replica's log starts and ends.
    struct log_bounds_view {
        log_index_type last_log_index{0};
        term_id_type last_log_term{0};
        /// The last index covered by the latest snapshot; 0 before the first.
        log_index_type snapshot_index{0};
    };

    /// @brief The log's bounds, taken together under the node's lock.
    ///
    /// Taken together so that a reader comparing them (an index below
    /// `snapshot_index` is compacted, one above `last_log_index` is not yet
    /// written) never mixes values from either side of a compaction.
    [[nodiscard]] auto log_bounds() const -> log_bounds_view;

    /// @brief One term this node won, and when (steady clock).
    struct leadership_record {
        term_id_type term{0};
        std::chrono::steady_clock::time_point at{};
    };

    /// The most `leadership_history()` keeps; older terms are dropped first.
    static constexpr std::size_t leadership_history_capacity = 1024;

    /// @brief The terms this node became leader in since it was constructed,
    ///        oldest first, bounded to `leadership_history_capacity`.
    ///
    /// Recorded in `become_leader()` itself rather than sampled from
    /// `get_state()`: two leaders in one term that never overlap a sample are
    /// invisible to a sampler, while a per-node record of every term won makes
    /// "at most one leader per term" an exact check over a whole run
    /// (`.kiro/specs/cairn-chaos-testing/` design §1.1). Held in memory only,
    /// so it is lost on restart.
    [[nodiscard]] auto leadership_history() const -> std::vector<leadership_record>;
    /// @}

    /// @name Leadership transfer (Ongaro's dissertation §3.10)
    /// @{

    /// @brief Hand leadership to `target` without waiting for an election
    ///        timeout.
    ///
    /// The cheapest rebalance the system has: no data moves, and the target
    /// already holds the log. The multi-Raft placement driver's
    /// `transfer_leader` operator and the load-split `scatter` are both built
    /// on it.
    ///
    /// The sequence is the dissertation's. This leader stops accepting new
    /// client commands — otherwise the target can never finish catching up,
    /// because the thing it is catching up to keeps moving — brings the target
    /// to its own last log index, then sends TimeoutNow, which is permission to
    /// campaign immediately. The target's election is ordinary from there: it
    /// wins on the strength of an up-to-date log, and this node learns it lost
    /// through the usual term bump.
    ///
    /// The future resolves when the target has **accepted** TimeoutNow, not
    /// when it has won. The election is asynchronous and its outcome is not
    /// reportable here; what matters is that a rejected or failed transfer
    /// leaves the cluster exactly where it started, so the operation is safe to
    /// retry and safe to abandon.
    ///
    /// @throws (via the future)
    ///   `leader_transfer_unsupported_exception` the transport has no TimeoutNow
    ///   `leader_transfer_exception`             not the leader, target is not a
    ///                                           voter, target is this node,
    ///                                           another transfer is in flight,
    ///                                           or the deadline elapsed before
    ///                                           the target caught up
    auto transfer_leadership(node_id_type target, std::chrono::milliseconds timeout) -> future_type;

    /// @brief Whether a leadership transfer is in flight, and to whom.
    [[nodiscard]] auto leadership_transfer_target() const -> std::optional<node_id_type>;

    /// @brief Whether this node leads and holds a read lease now, so that
    ///        read_state() serves without a heartbeat round
    ///        (`raft_configuration::read_lease()`).
    [[nodiscard]] auto holds_read_lease() const -> bool;

    /// @brief Handle an inbound TimeoutNow. Registered by transports that
    ///        implement the extension.
    auto handle_timeout_now(const timeout_now_request_type& request) -> timeout_now_response_type;
    /// @}

    /// @name Configuration helpers
    /// @{

    /// @brief Overwrite the current cluster configuration (for bootstrap and testing).
    /// @param node_ids Complete list of node IDs in the new configuration.
    auto set_cluster_configuration(const std::vector<node_id_type>& node_ids) -> void;

    /// @brief As above, also naming the configuration's learners.
    ///
    /// For a replica created on a machine that joins as a learner: without it
    /// the replica believes it is an ordinary follower outside the voting set
    /// until the configuration entry reaches it, and a follower that believes
    /// that may campaign (`check_election_timeout` exempts only learners).
    auto set_cluster_configuration(const std::vector<node_id_type>& voters,
                                   const std::vector<node_id_type>& learners) -> void;

    /// @brief Returns the number of nodes in the current cluster configuration.
    [[nodiscard]] auto get_cluster_size() const -> std::size_t;

    /// @brief A copy of the configuration in force on this node: the newest
    ///        configuration entry in its log, committed or not, as every
    ///        configuration read here (khold's membership driver compares it
    ///        with the controller's layout, task 10).
    [[nodiscard]] auto current_configuration() const -> cluster_configuration_type;

    /// @brief Register or update the placement group for a node.
    ///
    /// May be called at any time before or after `start()`.  Entries are
    /// maintained automatically as nodes join and leave via the provisioning path.
    ///
    /// @param id    Node identifier.
    /// @param group Placement-group identifier (e.g., an availability-zone name).
    auto set_placement(node_id_type id, placement_group_id_type group) -> void;
    /// @}

private:
    // ========================================================================
    // Implementation methods
    // ========================================================================

    // Helper function to convert node_id to string for logging
    // Handles numeric, string and composite node IDs
    static auto node_id_to_string(const node_id_type& id) -> std::string {
        return node_id_traits<node_id_type>::to_text(id);
    }

    // Initialize the node from persistent storage
    auto initialize_from_storage() -> void;

    // Register RPC handlers with the network server
    auto register_rpc_handlers() -> void;

    // ========================================================================
    // Bootstrap helpers
    // ========================================================================

    // Returns true iff this is a fresh node (no persisted state at all)
    [[nodiscard]] auto is_fresh_node() -> bool;

    // Handle an incoming ClusterJoin RPC (leader accepts, follower redirects)
    [[nodiscard]] auto handle_cluster_join(const cluster_join_request_type& req)
        -> cluster_join_response_type;

    // Handle an incoming ClusterLeave RPC (leader accepts, follower redirects)
    [[nodiscard]] auto handle_cluster_leave(const cluster_leave_request_type& req)
        -> cluster_leave_response_type;

    // Bootstrap entry point: runs synchronously inside start() before _running=true.
    // With no_op_peer_discovery (empty peers list) this is a no-op that immediately
    // returns, preserving existing single-node-founding behaviour.
    auto run_bootstrap() -> void;
    auto mark_awaiting_admission() -> void;

    // Reconnection loop for restarting nodes: runs as a background thread.
    // Exits immediately when the first AppendEntries/RequestVote arrives, or on stop().
    auto run_reconnect() -> void;

    // Update the network-client routing table from a list of newly discovered peers.
    auto update_peer_addresses(const std::vector<peer_info<node_id_type, address_type>>& peers)
        -> void;

    // Bootstrap configuration accessors (fall back to hard-coded defaults when
    // raft_configuration doesn't expose these fields, preserving backwards compat)
    [[nodiscard]] auto bootstrap_retry_interval() const -> std::chrono::milliseconds;
    [[nodiscard]] auto bootstrap_peer_find_timeout() const -> std::chrono::milliseconds;

    // ========================================================================
    // Persistent state (stored before responding to RPCs)
    // ========================================================================

    // Latest term server has seen (initialized to 0 on first boot, increases monotonically)
    term_id_type _current_term;

    // CandidateId that received vote in current term (or null if none)
    std::optional<node_id_type> _voted_for;

    // Log entries; each entry contains command for state machine, and term when entry was received
    // by leader First index is 1
    std::vector<log_entry_type> _log;

    // The last entry the newest snapshot covers: its index and term. Once a
    // prefix is compacted away (or a split child starts from a synthetic
    // snapshot with an empty log), this is the only record of the term at
    // the boundary, and the boundary is exactly the prevLogIndex an
    // AppendEntries carries when the follower is caught up to the snapshot
    // (Raft §7). Without it neither side can match there: the leader resends
    // the snapshot, the follower drops it as already committed, and the
    // leader resets nextIndex to the same boundary, forever.
    log_index_type _snapshot_index{0};
    term_id_type _snapshot_term{0};

    // ========================================================================
    // Volatile state (all servers)
    // ========================================================================

    // Index of highest log entry known to be committed (initialized to 0, increases monotonically)
    log_index_type _commit_index;

    // Index of the highest log entry a durability barrier has covered
    // (`.kiro/specs/durable-append-barrier/` Requirement 1.1).
    //
    // This is what the leader counts as its own acknowledgement in
    // advance_commit_index(), instead of the unconditional self-ack it used
    // to give itself. An entry the leader has written but not yet barriered is
    // an entry the leader does not yet hold, and Raft's safety argument is
    // about what a node holds rather than about what it has buffered.
    //
    // For an engine with no barrier (or a memory engine, whose barrier is a
    // no-op) this tracks the last append exactly, so the self-ack is
    // unconditional again and nothing about those configurations changes.
    log_index_type _durable_log_index{0};

    // The sequence a barriered engine gave each entry this node appended that
    // is not yet known durable (index above `_durable_log_index`). A follower
    // that answers success for entries it already held, appended by an
    // earlier AppendEntries whose barrier has not finished, takes a barrier
    // through the highest of their sequences instead of answering at once:
    // the leader counts that answer, so it must not run ahead of the bytes
    // (`cover_held_entries_locked`). Per index, not one high-water mark,
    // because a truncation discards the sequences above it and a barrier on
    // a discarded sequence can never succeed.
    std::map<log_index_type, kythira::write_sequence> _undurable_seqs;

    // How many times this node has thrown away the top of its log (a conflict
    // truncation, a snapshot install, a reload from storage). A barrier taken
    // with `_mutex` released records the count it started under, so that on
    // waking it can tell whether the entries it covered are still the ones in
    // the log: if not, it proves nothing about them and must not raise
    // `_durable_log_index` or be answered as success.
    std::uint64_t _log_truncations{0};

    // Index of highest log entry applied to state machine (initialized to 0, increases
    // monotonically)
    log_index_type _last_applied;

    // Command bytes applied since the last snapshot this node created or
    // installed. apply_committed_entries() snapshots automatically once this
    // reaches the configuration's snapshot_threshold_bytes(). It counts
    // applied entries rather than the in-memory log because only applied
    // entries can be compacted: entries still waiting to commit would push
    // the count over the threshold with nothing a snapshot could remove.
    std::size_t _bytes_applied_since_snapshot{0};

    // Wall-clock time (ms since the Unix epoch) of the last snapshot or
    // compaction this node made, or of its construction before any: what
    // Redis's LASTSAVE reports, as Redis reports its start before a save.
    std::atomic<std::int64_t> _last_snapshot_unix_ms{
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::system_clock::now().time_since_epoch())
            .count()};
    auto note_snapshot_time() noexcept -> void {
        _last_snapshot_unix_ms.store(std::chrono::duration_cast<std::chrono::milliseconds>(
                                         std::chrono::system_clock::now().time_since_epoch())
                                         .count(),
                                     std::memory_order_relaxed);
    }

    // An automatic snapshot captured but not yet saved, for a state machine
    // that defers writes (kythira::deferred_snapshot_state_machine): saved
    // once the state machine's writes up to `sync_mark` are on disk, so the
    // log it compacts is never the only copy of a write.
    struct deferred_snapshot {
        log_index_type index{};
        term_id_type term{};
        cluster_configuration_type configuration;
        std::vector<std::byte> state;
        std::uint64_t sync_mark{0};
        std::chrono::steady_clock::time_point captured_at;
    };
    std::optional<deferred_snapshot> _deferred_snapshot;

    // Current server state (follower, candidate, or leader)
    kythira::server_state _state;

    // ========================================================================
    // Volatile state (leaders only)
    // Reinitialized after election
    // ========================================================================

    // For each server, index of the next log entry to send to that server
    // (initialized to leader last log index + 1)
    std::unordered_map<node_id_type, log_index_type> _next_index;

    // For each server, index of highest log entry known to be replicated on server
    // (initialized to 0, increases monotonically)
    std::unordered_map<node_id_type, log_index_type> _match_index;

    // What the last AppendEntries sent to each follower covered, and when:
    // replicate_to_followers_if_due() skips a follower this already covers.
    // Cleared on election; a follower's entry is dropped when its RPC fails,
    // so the next tick sends again.
    struct append_sent {
        log_index_type _last_index;
        log_index_type _commit_index;
        std::chrono::steady_clock::time_point _at;
    };
    std::unordered_map<node_id_type, append_sent> _last_append_sent;

    // The AppendEntries carrying entries that are in flight to each follower,
    // oldest first: the index each was built from, how many entries it
    // carries, and when it went. The window holds at most
    // raft_configuration::max_appends_in_flight() batches (1 by default) and
    // always starts at the follower's acknowledged `_next_index`; each later
    // batch starts where the one before it ends (pipelined replication).
    // While the window is full and its oldest batch is younger than an
    // election timeout, a further send to that follower goes as a heartbeat
    // (no entries) instead of a second copy of the same range. Every client
    // command triggers a replication round, so without this a follower that
    // falls behind during a burst of large entries (125 x 4 MiB chunks for a
    // 500 MB upload) is sent the same megabytes once per command, each copy
    // retried, until it runs out of connections and can only catch up by
    // retries. Cleared on election; a batch leaves it when its reply comes
    // back, and a failed or rejected batch takes every later one with it
    // (they cannot apply past its gap); the window is held for one election
    // timeout at most. A batch is only sent behind one that was full (hit
    // the entry or byte cap, `_full`): a backlog smaller than one batch
    // waits for the reply and goes as one batch, as with a window of one.
    struct append_in_flight {
        log_index_type _next_index;
        std::size_t _count;
        std::chrono::steady_clock::time_point _at;
        bool _full{false};
    };
    std::unordered_map<node_id_type, std::deque<append_in_flight>> _append_in_flight;

    /// @brief Drop the batch to `target` that starts at `from`, and every
    /// batch after it, from the follower's in-flight window. Caller holds
    /// `_mutex`.
    auto drop_appends_from_locked(node_id_type target, log_index_type from) -> void {
        const auto it = _append_in_flight.find(target);
        if (it == _append_in_flight.end()) {
            return;
        }
        auto& window = it->second;
        while (!window.empty() && window.back()._next_index >= from) {
            window.pop_back();
        }
    }

    // Followers with a stand-in heartbeat (see _append_in_flight) in flight;
    // at most one each, so a follower that does not answer is held to the
    // batch and one stand-in per group instead of one connection per tick.
    // Cleared on election and by the stand-in's own completion.
    std::unordered_set<node_id_type> _standin_in_flight;

    // Track unresponsive followers for monitoring
    std::unordered_set<node_id_type> _unresponsive_followers;

    // Followers with an InstallSnapshot transfer under way; at most one each.
    std::unordered_set<node_id_type> _snapshot_transfers_in_flight;

    // ========================================================================
    // Component members using unified types
    // ========================================================================

    // Network client for sending RPCs to other nodes
    network_client_type _network_client;

    // Network server for receiving RPCs from other nodes
    network_server_type _network_server;

    // Persistence engine for durable storage
    persistence_engine_type _persistence;

    // Diagnostic logger for structured logging
    logger_type _logger;

    // Metrics recorder for performance monitoring. Emitted from handlers,
    // timers and continuations on many threads, some without _mutex, so it
    // is held serialized (metrics.hpp, serialized_metrics).
    kythira::node_metrics_t<metrics_type> _metrics;

    // Membership manager for cluster configuration changes
    membership_manager_type _membership;

    // State machine for executing committed log entries
    state_machine_type _state_machine;
    // A persistent group with compaction turned off logs once that its log
    // is kept.
    bool _persistent_compaction_off_logged{false};

    // ========================================================================
    // Future collection components using unified types
    // ========================================================================

    // Future collectors for async operation coordination using generic future types
    using heartbeat_collector_t = raft_future_collector<append_entries_response_type>;
    using election_collector_t = raft_future_collector<request_vote_response_type>;
    using replication_collector_t = raft_future_collector<append_entries_response_type>;

    // Commit waiter for client operations using generic future types
    using commit_waiter_t = kythira::commit_waiter<log_index_type>;
    commit_waiter_t _commit_waiter;

    // Administration-entry handler (multi-Raft). Empty on every node that is
    // not hosted by `multi_raft`, which is why the apply loop checks it.
    admin_entry_handler_type _admin_entry_handler;

    // Reassembly buffer for an InstallSnapshot transfer in progress. Guarded by
    // `_mutex` like every other piece of node state; see the note in
    // handle_install_snapshot for what it replaced and why.
    std::vector<std::byte> _snapshot_buffer;
    bool _snapshot_buffer_open{false};

    // Format 1 (file-install-snapshot Requirement 5): one transfer's
    // checkpoint lease, reader and encoded manifest, shared by its chunks.
    struct format1_send {
        checkpoint_registry::lease lease;
        snapshot_stream_reader reader;
        std::vector<std::byte> manifest;
        term_id_type leader_term{};
    };

    // The format-1 transfer a persistent follower is staging, guarded by
    // `_mutex` (file-install-snapshot Requirement 3). `leader_term` is the
    // term of the leader sending it, so a new leader's transfer replaces it
    // (Requirement 3.4). A byte-buffer node has no slot: naming the writer
    // there would pull its SHA-256 code into every node.
    struct format1_transfer {
        std::unique_ptr<snapshot_stream_writer> writer;
        log_index_type index{};
        term_id_type term{};
        term_id_type leader_term{};
    };
    std::conditional_t<k_persistent_state, std::optional<format1_transfer>, std::monostate>
        _format1_transfer{};
    // The leader's checkpoints for format-1 transfers (Requirement 5),
    // guarded by `_mutex`. Set up at start from the configuration.
    std::conditional_t<k_persistent_state, checkpoint_registry, std::monostate> _checkpoints{};
    // Each follower's latest format-1 transfer, kept after a failed chunk so
    // the next attempt sends the same checkpoint and the follower can resume
    // it (Requirement 6.1). Dropped when the transfer completes or is
    // refused, and on stepping down. Guarded by `_mutex`.
    std::conditional_t<k_persistent_state,
                       std::unordered_map<node_id_type, std::shared_ptr<const format1_send>>,
                       std::monostate>
        _format1_sends{};

    // Configuration synchronizer for safe configuration changes. Its internal
    // "did this phase commit" signal is bool-valued, distinct from
    // future_type/promise_type above (which are std::vector<std::byte>-valued,
    // matching RPC-serialized responses) - kythira::future_default<bool>/
    // promise_default<bool> track whichever backend KYTHIRA_DEFAULT_FUTURE_BACKEND
    // selects (the same global, compile-time choice future_type/promise_type
    // above are expected to track too), keeping config_future.thenTry(...)'s
    // result (raft.hpp's remove_server/add_server/add_learner) bridgeable to
    // future_type without a Folly-vs-other-backend mismatch.
    using config_synchronizer_t =
        kythira::configuration_synchronizer<node_id_type, log_index_type,
                                            kythira::future_default<bool>,
                                            kythira::promise_default<bool>>;
    config_synchronizer_t _config_synchronizer;

    // ========================================================================
    // Error handling components using unified types
    // ========================================================================

    // Error handlers for different RPC operations using generic future types
    using append_entries_error_handler_t = error_handler<append_entries_response_type>;
    using request_vote_error_handler_t = error_handler<request_vote_response_type>;
    using request_pre_vote_error_handler_t = error_handler<request_pre_vote_response_type>;
    using install_snapshot_error_handler_t = error_handler<install_snapshot_response_type>;

    append_entries_error_handler_t _append_entries_error_handler;
    request_vote_error_handler_t _request_vote_error_handler;
    request_pre_vote_error_handler_t _request_pre_vote_error_handler;
    install_snapshot_error_handler_t _install_snapshot_error_handler;

    // Peers that have answered a pre-vote with "not implemented" (an older
    // build mid rolling upgrade), so the warning is logged once per peer per
    // process rather than every round; the counter carries the rate.
    // Guarded by _mutex. Never cleared: a peer that later upgrades simply
    // stops appearing in the counter.
    std::unordered_set<node_id_type> _pre_vote_not_implemented_warned;

    // Records one pre-vote answered "not implemented" by `peer`: the counter
    // every time, the warning the first time. Called without _mutex held.
    auto note_pre_vote_not_implemented(const node_id_type& peer) -> void;

    // ========================================================================
    // Configuration and timing using unified types
    // ========================================================================

    // Raft configuration parameters
    configuration_type _config;

    // This node's identifier
    node_id_type _node_id;

    // Current cluster configuration
    cluster_configuration_type _configuration;

    // The configuration in force below the in-memory log: the one set at construction, or the
    // latest snapshot's once there is one. It is the fallback when the log holds no
    // configuration entry (append_entries_with_consistency_check's rescan). Value-initialised:
    // `_is_joint_consensus` has no default, and a node that started from a snapshot used to
    // read it uninitialised and throw bad_optional_access from cluster_members().
    cluster_configuration_type _boot_configuration;

    // Election timeout (randomized between min and max)
    std::chrono::milliseconds _election_timeout;

    // Heartbeat interval for leaders
    std::chrono::milliseconds _heartbeat_interval;

    // Last time a heartbeat was received (for followers) or sent (for leaders)
    std::chrono::steady_clock::time_point _last_heartbeat;

    // Last time this node received a valid AppendEntries from a genuine
    // leader — deliberately distinct from _last_heartbeat, which is also
    // reset by this node's OWN candidacy/leadership transitions
    // (become_candidate(), become_leader(), granting a vote) and would
    // otherwise make handle_request_pre_vote()'s "have I heard from a
    // leader recently" check misfire against an ordinary split vote
    // between two mutually-reachable candidates. std::nullopt means
    // "never contacted by a leader" — deliberately NOT approximated by a
    // backdated time_point: the stickiness comparison is against
    // whatever _election_timeout is randomized to at check time (up to
    // election_timeout_max), so any fixed backdate amount fixed at
    // construction can still fall short and false-deny a cluster's very
    // first election. Only handle_append_entries() sets a value; nothing
    // ever resets it back to nullopt.
    std::optional<std::chrono::steady_clock::time_point> _last_leader_contact;

    // Last time an accepted AppendEntries left this follower holding and
    // having applied everything its leader had committed: the staleness
    // clock of a read replica (`.kiro/specs/iam-compatible-auth/`
    // Requirement 7.4). std::nullopt until that first happens.
    std::optional<std::chrono::steady_clock::time_point> _last_caught_up;

    // ========================================================================
    // Leadership transfer (dissertation §3.10)
    // ========================================================================
    //
    // Guarded by _mutex, like every other piece of leader state. All three move
    // together and are cleared together: a transfer that has a target but no
    // promise would strand its caller forever, and one with a promise but no
    // target would never be driven.
    // Set by handle_timeout_now(), consumed by the next check_election_timeout().
    // The campaign deliberately does NOT run inside the RPC handler; see
    // handle_timeout_now() for why.
    bool _timeout_now_pending{false};
    std::optional<node_id_type> _transfer_target;
    std::chrono::steady_clock::time_point _transfer_deadline{};
    std::shared_ptr<promise_type> _transfer_promise;
    // Set once TimeoutNow has actually gone out, so a slow response does not
    // produce a second one on the next tick. A duplicate is harmless to
    // correctness — the target simply campaigns again — but it costs the
    // cluster a term each time, which is exactly what transfer exists to avoid.
    bool _timeout_now_sent{false};
    // The term this node led when the transfer was requested. A leader that
    // reaches this node in a LATER term, and is the target, proves the
    // transfer's goal was met even if TimeoutNow never went out.
    term_id_type _transfer_term{};
    // Once the target accepts TimeoutNow the transfer is settled, but the
    // target campaigns only on its next tick. Commands accepted in that gap
    // put entries in this log that the target lacks, so every voter that has
    // them refuses the target as "not up to date" (§5.4.1) and the handover
    // quietly fails while the caller was told it worked. The command block
    // therefore outlives the transfer, in the term this node led, until the
    // caller's transfer deadline (at least election_timeout_max from the
    // acceptance): the budget the caller gave the whole handover, election
    // included. If the target never wins (it died), this leader resumes
    // taking commands then, as it would after a refused transfer.
    term_id_type _handed_over_term{};
    std::chrono::steady_clock::time_point _handed_over_until{};

    // ========================================================================
    // Server addition with learner catch-up (dissertation §4.2.1, Req 9.4)
    // ========================================================================
    //
    // add_server() admits the new server as a learner first and only starts
    // the joint-consensus promotion once it has caught up. Until then a node
    // with an empty log would count toward the new configuration's majority,
    // and adding it to a three-node cluster with one node down stalls every
    // commit until it has replicated the entire log.
    //
    // Catch-up is measured in rounds, as in the dissertation: each round
    // replicates up to the leader's last log index at the round's start. A
    // round that finishes within election_timeout_min means the learner is
    // close enough that promoting it costs no more than one ordinary
    // heartbeat delay. Guarded by _mutex and driven from the tick.
    struct pending_server_addition {
        node_id_type _node{};
        std::shared_ptr<promise_type> _promise;
        // Index of the learner configuration entry; 0 when the node was
        // already a learner and no entry was appended.
        log_index_type _learner_entry_index{0};
        log_index_type _round_target{0};
        std::chrono::steady_clock::time_point _round_start{};
        std::size_t _rounds{0};
        // Last observed match index and when it last moved: a learner that
        // makes no progress for a whole config-change timeout is unreachable
        // or broken, and the addition is abandoned rather than left pending.
        log_index_type _last_match{0};
        std::chrono::steady_clock::time_point _last_progress{};
    };
    std::optional<pending_server_addition> _server_addition;
    // Rounds a learner gets before add_server() gives up on it (the
    // dissertation suggests ten).
    static constexpr std::size_t max_catch_up_rounds = 10;

    // Random number generator for election timeout randomization
    std::mt19937 _rng;

    // ========================================================================
    // Client session tracking for duplicate detection
    // ========================================================================

    // Structure to track client session state
    struct client_session {
        serial_number_t last_serial_number{0};
        std::vector<std::byte> last_response;
    };

    // Map from client_id to session state
    std::unordered_map<client_id_t, client_session> _client_sessions;

    // ========================================================================
    // Bootstrap / peer-discovery members
    // ========================================================================

    // This node's contact address (advertised in ClusterJoinRequest and registered
    // with the peer_discovery back-end)
    address_type _self_address{};

    // Peer discovery implementation (default: no_op — founds a single-node cluster)
    peer_discovery_type _peer_discovery{};

    // Last known leader (populated from incoming AppendEntries). Written
    // under both _mutex and _reconnect_cv_mutex, so either one suffices to
    // read it.
    std::optional<node_id_type> _known_leader;
    // The term in which _known_leader last sent a valid AppendEntries. Lets a
    // reader tell a current leader from a stale entry, since _known_leader is
    // never cleared. Written and read under _mutex.
    term_id_type _known_leader_term{};

    // Terms this node won, appended by become_leader(); see leadership_history().
    std::deque<leadership_record> _leadership_history;

    // Set when a leader accepted this node's ClusterJoin; cleared once the
    // node applies a configuration replicated from the cluster.  Until then
    // it never campaigns: its configuration is still the {self} it was
    // constructed with, so an election would make it the leader of a
    // one-node cluster of its own.
    bool _awaiting_admission{false};

    // See set_campaign_requires_log_entries().
    bool _campaign_requires_log_entries{false};
    // See set_campaign_suppressed().
    bool _campaign_suppressed{false};
    // See hold_lagging() and set_append_ack_observer().
    std::vector<node_id_type> _held_lagging{};
    append_ack_observer _append_ack_observer{};

    // Whether stop() was requested before start() completed (cancels bootstrap loop)
    std::atomic<bool> _stop_requested{false};

    // Shared stop token captured by all async Folly callbacks.  Using shared_ptr means
    // the flag outlives the node object: when a stopped node goes out of scope and a new
    // node is created at the same stack address, any still-inflight callbacks from the
    // old node will lock the OLD shared_ptr (value=true) and exit immediately without
    // touching `this` — preventing both stack corruption and spurious mutex contention.
    std::shared_ptr<std::atomic<bool>> _stop_flag{std::make_shared<std::atomic<bool>>(false)};

    /// Drain barrier for async continuations that capture `this`. `_stop_flag`
    /// asks them to stop; this waits until the ones already running have. See
    /// `async_scope.hpp` — and note that only the error handlers participate so
    /// far, so `stop()`'s drain currently covers retry continuations and not
    /// the seventeen other guarded sites in this file.
    std::shared_ptr<kythira::async_scope> _async_scope{std::make_shared<kythira::async_scope>()};

    /// See the definition for the locking contract; called from every `stop()`
    /// exit path.
    auto drain_async_continuations() -> void;

    // Background thread for reconnection logic (restarting nodes only)
    std::thread _reconnect_thread;

    // Condition variable to wake the reconnect thread early (on peer contact or stop)
    std::condition_variable _reconnect_cv;
    std::mutex _reconnect_cv_mutex;

    // ========================================================================
    // Quorum management members (Req 12-15)
    // ========================================================================

    // Quorum manager implementation (default: no_op)
    quorum_manager_type _quorum_manager{};

    // Per-node placement group assignment.  Keys are node IDs in the current
    // cluster configuration.  Absent entries fall back to placement_group_id_type{}.
    // std::map is used because placement_group_id_type is only totally_ordered,
    // not necessarily hashable.
    std::map<node_id_type, placement_group_id_type> _placement_map{};

    // Per-peer consecutive heartbeat failure counter.  Reset to 0 on any
    // successful heartbeat ACK.  Triggers an immediate assess_quorum call when
    // it reaches _config.quorum_heartbeat_failure_threshold().
    std::unordered_map<node_id_type, std::size_t> _heartbeat_failure_counts{};

    // When each peer last answered an RPC in this leadership term (any
    // response, success or not, proves the kythira process is running).
    // Seeded to "now" for every voter when leadership starts and for a voter
    // first seen later, so no peer is judged before a full
    // quorum_peer_dead_after window has passed under this leader.  Read by
    // apply_peer_liveness(); leader-local, cleared on step-down.
    std::unordered_map<node_id_type, std::chrono::steady_clock::time_point> _peer_last_contact{};

    // Read leases (`raft_configuration::read_lease()`,
    // .kiro/specs/khold-block-service/ Requirement 8). For each voter, the
    // time the newest AppendEntries of this term that it answered at this
    // term was SENT (taken before the send, so never late). Leader-local;
    // cleared when leadership starts.
    std::unordered_map<node_id_type, std::chrono::steady_clock::time_point> _lease_ack_sent{};
    // Set once this leader has started a leadership transfer: a TimeoutNow
    // can arrive late, after the transfer gave up, and its campaign is
    // granted past every voter's lease promise, so the leader serves no
    // lease reads for the rest of its term (ReadIndex rounds still work).
    bool _lease_forfeited{false};
    // When start() ran. With read leases on, a voter refuses RequestVote for
    // election_timeout_min after it: it may have promised a leader its
    // vote just before it restarted, and that promise was not persisted.
    std::chrono::steady_clock::time_point _started_at{};

    // Commit predicates (.kiro/specs/khold-block-service/ task 5): for each
    // in-sync data follower behind the leader's log, when it fell behind and
    // the last index it then owed. It is lagging once it has not acknowledged
    // that index within member_deadline. Leader-local; cleared when the term
    // changes or this node stops leading.
    struct behind_record {
        std::chrono::steady_clock::time_point _since;
        log_index_type _owed;
    };
    std::unordered_map<node_id_type, behind_record> _behind_since{};
    term_id_type _behind_term{};

    // Number of provision_node slots per placement group that are either in
    // flight or have returned a node that has not yet joined the configuration
    // (Req 14.3).  Incremented before provision_node is called; decremented
    // when that call fails (Req 14.6) or when the provisioned node first shows
    // up in _configuration as a learner or voter (Req 14.5).
    std::map<placement_group_id_type, std::size_t> _pending_provisions{};

    // One record per node returned by provision_node, keyed by the new node's
    // ID, tracking it from provisioning through join, promotion and — when it
    // replaces a failed node — removal and decommissioning of that node
    // (Req 14.5, 15.1-15.4).  Leader-local: cleared on step-down (Req 14.7).
    struct pending_replacement {
        // The group the new node is placed in.
        placement_group_id_type group{};
        // The group whose deficit it makes up, and where `replacing` lives.
        // Equal to `group` except when a whole group was lost and its
        // replacement went to a surviving group instead (Req 9.2).
        placement_group_id_type covers{};
        // The failed node this one replaces, if provision_node was called with
        // a non-nullopt `replacing`.  Only these records drive remove_server +
        // decommission_node; an operator-initiated remove_server never does
        // (Req 15.5).
        std::optional<node_id_type> replacing{};
        // Set once the node has been seen in _configuration (learner or voter).
        bool joined{false};
        // Set once remove_server(replacing) has been issued; the flag is set
        // by that future's continuation if the removal fails so the next tick
        // can retry it.  A shared atomic rather than _mutex because the
        // continuation may run on the thread that is applying the entry.
        bool removal_requested{false};
        std::shared_ptr<std::atomic<bool>> removal_failed{
            std::make_shared<std::atomic<bool>>(false)};
    };
    std::map<node_id_type, pending_replacement> _pending_replacements{};

    // Bumped by start_quorum_loop()/stop_quorum_loop() so a provision_node
    // result that arrives after a step-down (or a step-down and re-election)
    // is recognised as stale and discarded (Req 14.7).
    std::uint64_t _quorum_epoch{0};

    // When the quorum assessment loop was last run.
    // Reset to epoch by become_leader() to schedule an immediate first assessment.
    // The assessment loop fires from check_heartbeat_timeout() (Req 13).
    std::chrono::steady_clock::time_point _last_quorum_check{};

    // Set to true by become_leader(), false by become_follower/candidate.
    // Guards the quorum assessment branch inside check_heartbeat_timeout().
    bool _quorum_check_active{false};

    // Set to true when a peer has crossed the heartbeat failure threshold, asking
    // for an immediate out-of-cycle assess_quorum in the next heartbeat tick.
    bool _quorum_immediate_check{false};

    // ========================================================================
    // Peer-to-peer catch-up members (.kiro/specs/peer2peer-log-replication/)
    // ========================================================================

    // Peer-to-peer replicator implementation (default: no_op — preserves today's
    // leader-only replication behavior byte-for-byte).
    peer2peer_replicator_type _peer2peer_replicator{};

    // When this node last called advertise_progress(); gates maybe_gossip_progress()
    // to _config.progress_gossip_interval() cadence (Requirement 3.1).
    std::chrono::steady_clock::time_point _last_progress_gossip{};

    // At most one outstanding peer-to-peer fetch at a time (Requirement 4.5).
    bool _catch_up_in_flight{false};

    // ========================================================================
    // Synchronization
    // ========================================================================

    // Mutex for protecting shared state
    mutable std::mutex _mutex;

    // Atomic flag for running state
    std::atomic<bool> _running{false};

    // ========================================================================
    // Private helper methods using unified types
    // ========================================================================

    // RPC handlers
    [[nodiscard]] auto handle_request_vote(const request_vote_request_type& request)
        -> request_vote_response_type;
    // Optional (`.kiro/specs/raft-pre-vote/`) — only instantiated (and so
    // only needs network_client_type/network_server_type to support it) for
    // Types bundles that actually call it; see start_pre_vote() and
    // register_rpc_handlers()'s if constexpr guards.
    [[nodiscard]] auto handle_request_pre_vote(const request_pre_vote_request_type& request)
        -> request_pre_vote_response_type;
    [[nodiscard]] auto handle_append_entries(const append_entries_request_type& request)
        -> append_entries_response_type;
    [[nodiscard]] auto handle_install_snapshot(const install_snapshot_request_type& request)
        -> install_snapshot_response_type;

    // Election and timing
    auto randomize_election_timeout() -> void;
    auto reset_election_timer() -> void;
    [[nodiscard]] auto election_timeout_elapsed() const -> bool;

    // Heartbeat timing
    [[nodiscard]] auto heartbeat_timeout_elapsed() const -> bool;
    auto send_heartbeats() -> void;

    // State transitions
    /// Whether become_follower() stores a newer term itself or leaves that to
    /// its caller, which then owes the write before it answers.
    enum class step_down_write {
        now,
        deferred
    };
    /// @return whether the step-down moved to a newer term. With
    ///         `step_down_write::deferred` that term is in memory only and the
    ///         caller must persist it before replying.
    auto become_follower(term_id_type new_term, step_down_write write = step_down_write::now)
        -> bool;
    auto become_candidate() -> void;
    /// @param leadership_transfer this campaign answers a TimeoutNow, so its
    ///        RequestVotes say so (`request_vote_request::leadership_transfer`).
    auto start_election(bool leadership_transfer = false) -> void;
    // Optional (`.kiro/specs/raft-pre-vote/`): called from
    // check_election_timeout() instead of become_candidate()+start_election()
    // when network_client_type supports PreVote. Broadcasts a trial round at
    // term()+1 without mutating any of this node's own state; only escalates
    // to a real become_candidate()+start_election() if a majority would
    // actually grant the vote. Falls straight through to the existing
    // become_candidate()+start_election() behavior, unchanged, for any
    // Types bundle whose transport doesn't implement PreVote.
    auto start_pre_vote() -> void;
    // Drives an in-flight leadership transfer one step: abort on deadline or on
    // losing leadership, send TimeoutNow once the target has caught up,
    // otherwise nudge replication toward it. Called from transfer_leadership()
    // itself and from every check_heartbeat_timeout(), because the tick is the
    // only clock this library has.
    auto drive_leader_transfer() -> void;
    // A leader with campaigning suppressed (set_campaign_suppressed()):
    // the voter that can campaign and is furthest along, when none holds
    // every entry this leader has, so it must be caught up and handed
    // leadership; nothing when the leader can simply step down. Under
    // _mutex.
    [[nodiscard]] auto suppressed_handover_target_locked() const -> std::optional<node_id_type>;
    // From every check_heartbeat_timeout(): a suppressed leader steps down
    // once it may, and otherwise starts a transfer to the target above
    // whenever none is in flight (the last one timed out or was refused).
    auto drive_suppressed_handover() -> void;
    // Clears the transfer state and settles the caller's future. Must be called
    // with _mutex held; the promise is settled after the lock is released by
    // the returned closure, because a continuation attached to that future may
    // re-enter the node.
    auto finish_leader_transfer(std::exception_ptr error) -> std::function<void()>;
    // Drives a pending add_server() one step: abort on losing leadership, on a
    // stalled learner or after max_catch_up_rounds, start the promotion once
    // the learner has caught up, otherwise wait for the next tick. Called from
    // every check_heartbeat_timeout().
    auto drive_server_addition() -> void;
    // Clears _server_addition and returns a closure that fails its caller's
    // future. Must be called with _mutex held; run the closure after the lock
    // is released, for the same reason as finish_leader_transfer().
    auto abandon_server_addition(std::exception_ptr error) -> std::function<void()>;
    // True while a joint-consensus change or a pending add_server() catch-up
    // is in flight, or while the configuration is joint. Must be called with
    // _mutex held.
    [[nodiscard]] auto membership_change_in_progress() -> bool;
    // Requirement 9.6: whether `candidate` may be granted a vote by
    // membership — a voter of the current configuration (either half while
    // joint). True when this node knows no configuration yet, so a node that
    // has not been told its cluster can still take part in the first
    // election. Must be called with _mutex held.
    [[nodiscard]] auto candidate_in_configuration(const node_id_type& candidate) -> bool;
    // Appends the C_old+new joint entry that makes `learner` a voter and
    // returns the future of the whole change. Callers have already validated
    // leadership, membership and capacity. Must be called with _mutex held.
    auto begin_voter_promotion(node_id_type learner, bool as_witness = false) -> future_type;
    auto promote_learner(node_id_type learner, bool as_witness) -> future_type;
    auto become_leader() -> void;

    // ── The durability barrier (`.kiro/specs/durable-append-barrier/`) ───────
    //
    // Raft's requirement is not "every append is fsynced immediately". It is
    // that an append is durable **before the node acts on it as though it
    // were** — before a leader counts it toward `match_index`, before a
    // follower returns success. Those are response boundaries, not append
    // sites, and the distinction is what makes group commit possible: several
    // appends can pile up between the write and the response and one barrier
    // serves all of them.
    //
    // Every one of these is a no-op for an engine that does not implement
    // `barriered_persistence_engine`, which keeps the pre-change behaviour
    // exactly, and free for `memory_persistence_engine`, whose barrier is an
    // empty function (Requirement 5.1).

    /// @brief What an append owes a barrier before it may be advertised.
    struct pending_barrier {
        kythira::write_sequence _seq{0};
        log_index_type _index{0};
        bool _any{false};
        /// `_log_truncations` when the entries were appended or covered.
        std::uint64_t _truncations{0};
    };

    /// @brief Write `entry` to the store and record what it owes a barrier.
    ///
    /// Does NOT take the barrier: the caller decides where the response
    /// boundary is, and — for the paths that can — releases `_mutex` first.
    auto persist_append(const log_entry_type& entry, pending_barrier& pending) -> void;

    /// @brief Whether a barrier on this engine can block.
    ///
    /// The question a call site has to answer before deciding to break its own
    /// critical section open. It is `false` for `memory_persistence_engine`
    /// (whose barrier is an empty function) and for a file engine configured
    /// without barriers, and for an engine with no barrier at all — so **every
    /// configuration that was not paying for durability keeps exactly the
    /// locking it had**, which is what Requirements 5.1 and 5.2 are asking
    /// for. Dropping and re-acquiring `_mutex` around a no-op would open a new
    /// interleaving window in every existing test to buy nothing.
    [[nodiscard]] auto barrier_can_block() const -> bool;

    /// @brief Whether `append_log_entries` alone makes a run durable, so a
    ///        bulk-append engine can take it as one call: the engine is not
    ///        barriered, or it answers `durability_class::synchronous`.
    ///
    /// Without the second case an engine that gains the barrier extension but
    /// never blocks — the object store without write-behind — would lose its
    /// batched run and pay one durable write per entry
    /// (`.kiro/specs/object-store-group-commit/` Requirement 1.2).
    [[nodiscard]] auto run_is_one_durable_write() const -> bool;

    /// @brief Take the barrier `pending` owes. Takes no lock and needs none.
    ///
    /// @return `false` if the barrier failed. The caller must not advertise
    ///         the append (Requirement 1.5).
    [[nodiscard]] auto take_barrier(const pending_barrier& pending) -> bool;

    /// @brief Record that everything through `pending` is durable.
    ///        `_mutex` must be held.
    ///
    /// @return `false`, recording nothing, if the log was truncated since
    ///         `pending` was filled: the barrier covered entries that are no
    ///         longer the ones at those indices, so it says nothing about what
    ///         the log now holds there.
    auto mark_durable_locked(const pending_barrier& pending) -> bool;

    /// @brief Make `pending` cover every entry through `last_new_index`.
    ///        `_mutex` must be held.
    ///
    /// A successful AppendEntries response tells the leader this node holds
    /// everything through `prev_log_index + entries.size()`. When some of
    /// those entries were already in the log, this RPC appended nothing for
    /// them and `pending` is empty, but they may still be waiting for the
    /// barrier an earlier RPC is taking with `_mutex` released (a duplicate,
    /// or a heartbeat, overtaking it). Without this the duplicate answered
    /// first and the leader counted entries this node did not yet hold.
    auto cover_held_entries_locked(pending_barrier& pending, log_index_type last_new_index) -> void;

    /// @brief `take_barrier` then `mark_durable_locked`, acquiring `_mutex`
    ///        for the second half. `false` if either says no.
    ///
    /// **Call with `_mutex` released.** Requirement 3.2: a barrier waited for
    /// under a lock that other appends need is a barrier nothing else can
    /// join, which is group commit in name only.
    [[nodiscard]] auto settle_barrier(const pending_barrier& pending) -> bool;

    /// @brief `persist_append` + `settle_barrier`, for the call sites that
    ///        cannot release `_mutex`.
    ///
    /// The configuration-change and no-op-entry sites, which run inside larger
    /// critical sections that are not safe to break open. They are correct
    /// (Requirement 1.3 — a lost configuration entry is worse than a lost
    /// command, not better) and they do not coalesce, which costs nothing
    /// measurable because none of them is on a hot path: at most one per
    /// election and one per membership change.
    ///
    /// @throws whatever the barrier throws, which the surrounding try/catch at
    ///         each site already handles.
    auto persist_and_barrier_locked(const log_entry_type& entry) -> void;

    /// @brief Persist `_current_term` and `_voted_for`, where the vote may
    ///        have changed. `_mutex` must be held.
    ///
    /// With `hard_state_persistence_engine` this is one `save_hard_state`, so
    /// "no vote" reaches storage too. Without it, `save_current_term` and then
    /// `save_voted_for` when there is a vote — **term first**. The vote-granting
    /// path used to write the vote first, and a crash between the two writes
    /// then left the new vote on storage beside the previous term: after a
    /// restart the node believed it had voted for the candidate in a term in
    /// which it had already voted for someone else, and would grant that
    /// candidate a second vote in that term. Term first can only leave the new
    /// term beside the old vote, which makes the node refuse votes, never
    /// grant an extra one.
    auto persist_term_and_vote_locked() -> void;

    /// @brief Persist `_current_term` at a site that did not change the vote.
    ///        `_mutex` must be held.
    ///
    /// The same `save_hard_state` call on an engine that has it, which is what
    /// clears a vote `become_follower()` dropped in memory: before this, a node
    /// that moved to a newer term without voting kept its previous term's vote
    /// on storage beside the new term. Without the extension it is
    /// `save_current_term` alone, exactly as before.
    auto persist_term_locked() -> void;

    /// @brief Write `entries`, which all lie past the last log index, as one
    ///        run, and record what they owe a barrier in `pending`.
    ///
    /// One `append_log_entries` call on a `bulk_append_persistence_engine`
    /// whose appends are durable when they return — one that is not
    /// barriered, or one that answers `durability_class::synchronous`
    /// (`run_is_one_durable_write`) — and `persist_append` per entry
    /// otherwise, so that a barriered engine's barrier covers the run. The bulk
    /// call is made **before** the entries join `_log`, and it leaves none of
    /// them in the engine if it throws, so a failure leaves this node's log
    /// and its engine agreeing and the leader's retry sends the same run
    /// again. The per-entry path keeps its existing order.
    auto persist_and_append_run(std::span<const log_entry_type> entries, pending_barrier& pending)
        -> void;

    // Log operations
    auto append_log_entry(const log_entry_type& entry) -> void;
    [[nodiscard]] auto get_last_log_index() const -> log_index_type;
    [[nodiscard]] auto get_last_log_term() const -> term_id_type;
    [[nodiscard]] auto get_log_entry(log_index_type index) const -> std::optional<log_entry_type>;
    /// The term of the entry at @p index: from the log, or from the snapshot
    /// when @p index is the last entry it covers. Empty for any other index
    /// this node no longer (or does not yet) hold.
    [[nodiscard]] auto term_at(log_index_type index) const -> std::optional<term_id_type>;
    /// Whether the log holds a configuration entry after @p index. A server
    /// uses the latest configuration in its log, committed or not (Raft
    /// §6), so a committed entry with a later one behind it is stale.
    [[nodiscard]] auto has_later_configuration_entry(log_index_type index) const -> bool;
    [[nodiscard]] auto has_inherited_admin_entry_pending_locked() const -> bool;
    /// Fails `submit_command` / `submit_command_with_session` when a command
    /// appended now would follow an unapplied inherited admin entry. Empty
    /// when the command may proceed.
    [[nodiscard]] auto refuse_behind_inherited_admin_entry_locked() -> std::optional<future_type>;

    // Replication helpers
    auto send_append_entries_to(node_id_type target) -> void;

    /// @brief Log a send_append_entries_to() call that took a heartbeat
    /// interval or more, split into lock wait, preparation and dispatch.
    auto warn_if_slow_append_send(node_id_type target,
                                  std::chrono::steady_clock::time_point entered,
                                  std::chrono::steady_clock::time_point locked,
                                  std::chrono::steady_clock::time_point dispatched) -> void;
    auto replicate_to_followers_impl(bool only_due) -> void;
    auto send_heartbeat_with_retry(node_id_type target) -> void;
    auto send_install_snapshot_to(node_id_type target) -> void;
    auto send_install_snapshot_chunk(node_id_type target, std::shared_ptr<const snapshot_type> snap,
                                     std::size_t offset, std::size_t chunk_num) -> void;
    auto send_format1_snapshot_to(node_id_type target) -> void;
    // `stalls` counts consecutive offset_mismatch replies that moved the
    // transfer nowhere, so a confused follower cannot loop it forever.
    auto send_format1_chunk(node_id_type target, std::shared_ptr<const format1_send> transfer,
                            std::uint64_t offset, int stalls) -> void;
    auto emit_checkpoint_metrics() -> void;
    auto advance_commit_index() -> void;
    auto apply_committed_entries() -> void;
    // read_state() and read_barrier(): `with_state` false skips the copy of
    // the state machine and resolves with an empty buffer.
    auto linearizable_read(std::chrono::milliseconds timeout, bool with_state) -> future_type;
    // linearizable_read()'s last step, called under _mutex once leadership is
    // confirmed: serves the state machine once it holds this term's committed
    // prefix, waiting on _commit_waiter (bounded by the read's timeout) if not.
    // `confirmed_by` names how leadership was confirmed, for metrics:
    // "single_node", "multi_node" (a heartbeat round) or "lease". With
    // `with_state` false it serves an empty buffer (a barrier).
    auto serve_read_after_apply(node_id_type node_id,
                                std::chrono::steady_clock::time_point start_time,
                                std::size_t heartbeat_responses, std::chrono::milliseconds timeout,
                                const char* confirmed_by = nullptr, bool with_state = true)
        -> future_type;

    // Snapshot operations (the no-argument create_snapshot() is public)
    auto create_snapshot(const std::vector<std::byte>& state_machine_state) -> void;
    // create_snapshot() with _mutex already held, for the apply path.
    auto create_snapshot_locked() -> void;
    // Snapshot if _bytes_applied_since_snapshot has reached the threshold.
    auto maybe_create_snapshot_automatically() -> void;
    // Save `snap` and compact the log to it (create_snapshot_locked()'s
    // second half, shared with the deferred path).
    auto save_snapshot_and_compact(const snapshot_type& snap,
                                   std::chrono::steady_clock::time_point start_time) -> void;
    // The deferred-snapshot path of maybe_create_snapshot_automatically():
    // save a captured snapshot whose writes are synced, or capture one.
    auto advance_deferred_snapshot(bool threshold_reached) -> void;
    // The tick's half of the deferred path, with _mutex held: save a captured
    // snapshot once its writes are synced, without waiting for another apply.
    auto drive_deferred_snapshot_on_tick() -> void;
    auto compact_log() -> void;
    auto install_snapshot(const snapshot_type& snap) -> void;

    // ── Persistent state machines (.kiro/specs/persistent-state-machine/) ──
    //
    // The bytes a persistent group saves as its snapshot's state: a marker,
    // not the state, which stays in the engine (Requirement 3.2). Restart
    // checks for it so a byte-buffer snapshot is never taken for metadata.
    static auto persistent_snapshot_marker() -> const std::vector<std::byte>&;
    // Names of the staging directories a node owns under
    // snapshot_staging_directory (file-install-snapshot Requirement 3.5).
    static constexpr std::string_view k_snapshot_staging_prefix = "kythira-staging-";
    // Whether this group compacts its log (the config's
    // persistent_log_compaction, on by default since file-install-snapshot
    // Requirement 7.1).
    [[nodiscard]] auto persistent_compaction_enabled() const -> bool;
    // The configuration in force at `index`: the last configuration entry at
    // or below it in the log, or the one the log started from.
    [[nodiscard]] auto configuration_at(log_index_type index) const -> cluster_configuration_type;
    // create_snapshot_locked() for a persistent group: metadata at the
    // durable applied index, then compaction through it (Requirement 3).
    auto create_persistent_snapshot_locked() -> void;
    // raft_persistent_apply_lag: last_applied minus the durable applied index
    // (Requirement 3.4).
    auto emit_persistent_apply_lag() -> void;

    // ── Format-1 InstallSnapshot, follower side (.kiro/specs/file-install-snapshot/) ──
    //
    // A response carrying `reason` and `bytes_received` when the response
    // type has those fields (format 0's rejections gain codes too, design
    // "Reject reasons").
    [[nodiscard]] auto install_snapshot_response_locked(
        std::optional<install_snapshot_reject_reason> reason = std::nullopt,
        std::optional<std::uint64_t> bytes_received = std::nullopt) const
        -> install_snapshot_response_type;
    auto emit_install_snapshot_rejected(install_snapshot_reject_reason reason) -> void;
    // handle_install_snapshot() for a persistent group, after the term rules:
    // stages each chunk with snapshot_stream_writer and ingests on `done`
    // (Requirements 3 and 4).
    auto handle_format1_install_snapshot_locked(const install_snapshot_request_type& request)
        -> install_snapshot_response_type;
    // Drops the staging transfer in progress and deletes its directory.
    auto abandon_format1_transfer_locked(std::string_view why) -> void;
    // Deletes staging directories a crash left behind (Requirement 3.5).
    auto remove_stale_staging_directories() -> void;
    // Rules 6-9 of InstallSnapshot once the state is in place: the log
    // retention rule, the indices, the saved snapshot and the durability
    // watermark. Shared by both formats.
    auto complete_snapshot_install_locked(const snapshot_type& snap, std::size_t installed_bytes)
        -> void;

    // ── Peer-to-peer catch-up helpers (.kiro/specs/peer2peer-log-replication/) ──

    // Rules 3-5 of handle_append_entries(): prevLogIndex/prevLogTerm consistency
    // check, conflict-truncation, and append — extracted so the peer-to-peer
    // fetch path (maybe_catch_up_from_peer()) gets the exact same Log Matching
    // Property guarantees as leader-driven replication, with no separate safety
    // argument needed. Does NOT touch _commit_index, _known_leader, or the
    // election timer — those remain exclusively handle_append_entries()'s own
    // concern. Must be called with _mutex held.
    //
    // `pending` collects what the appends owe a durability barrier. The caller
    // takes that barrier with `_mutex` released and **before** it advertises
    // the result — for `handle_append_entries` that means before it returns
    // success (`.kiro/specs/durable-append-barrier/` Requirement 1.2). This
    // function does not take it itself precisely because it does not own the
    // response boundary; two callers have two different ones.
    [[nodiscard]] auto append_entries_with_consistency_check(
        log_index_type prev_log_index, term_id_type prev_log_term,
        const std::vector<log_entry_type>& entries, pending_barrier& pending)
        -> append_entries_response_type;

    // Core cluster membership: _configuration.nodes(), unioned with old_nodes()
    // during joint consensus. Excludes learners() (Requirement 11.2).
    [[nodiscard]] auto cluster_members() const -> std::vector<node_id_type>;

    // Fire-and-forget push of cluster_members() into _peer2peer_replicator.
    // Called immediately after every _configuration assignment (Requirement 11.1).
    // Must be called with _mutex held (or before start(), single-threaded).
    auto sync_peer2peer_membership() -> void;

    // Serialises a configuration entry's payload.  When placement groups are
    // strings (every in-tree quorum manager's), the payload also carries the
    // placement of each member this node knows, so the map survives a change
    // of leader instead of living only on the leader that provisioned a node.
    // Must be called with _mutex held.
    [[nodiscard]] auto encode_configuration(const cluster_configuration_type& cfg) const
        -> std::vector<std::byte>;

    // Merges the placement a configuration entry carries into _placement_map.
    // Entries written without placement change nothing.  Must be called with
    // _mutex held.
    auto adopt_replicated_placement(const std::vector<std::byte>& command) -> void;

    // Responder side of fetch_log_entries (Requirement 5.4/5.5). Only reachable
    // if network_server_with_log_fetch<network_server_type>.
    [[nodiscard]] auto handle_fetch_log_entries(const fetch_log_entries_request_type& request)
        -> fetch_log_entries_response_type;

    // Advertises this node's own progress digest, gated by
    // _config.progress_gossip_interval() (Requirement 3).
    auto maybe_gossip_progress() -> void;

    // Computes the catch-up gap (the highest last_log_index the replicator
    // knows of minus this node's own) and, only if it exceeds
    // _config.catch_up_gap_threshold(), fetches missing entries from a peer
    // (Requirement 4-7).
    auto maybe_catch_up_from_peer() -> void;

    // ── Quorum management helpers (Req 12-15) ────────────────────────────────

    // Build the cluster vector passed to assess_quorum from the current
    // configuration, annotating each node with its known placement group.
    // Must be called with _mutex held.
    [[nodiscard]] auto build_quorum_cluster_vector() const
        -> std::vector<node_placement<node_id_type, placement_group_id_type>>;

    // Run a single assess_quorum cycle and act on the result.
    // Called from check_heartbeat_timeout() when the quorum check is due
    // or when an immediate check was requested.
    // Must NOT be called with _mutex held (calls .get() on futures).
    auto run_quorum_assessment() -> void;

    // Req 9.2 — replaces each voter of a wholly unreachable placement group
    // in a surviving group, never in the lost one.  Returns the groups it
    // handled, which the ordinary per-group deficit pass then skips, or
    // nullopt if leadership changed underneath it.  Must NOT be called with
    // _mutex held.
    auto heal_lost_groups(const quorum_health<node_id_type, placement_group_id_type>& health,
                          std::uint64_t epoch) -> std::optional<std::set<placement_group_id_type>>;

    // Calls provision_node(group, replacing) and records the result as a
    // pending replacement that makes up `covers`'s deficit.  Returns false if
    // leadership changed while it ran, or if provision_node failed; either
    // way the caller must end this pass, and a failure is retried by the
    // next assessment (Req 14.6).  Ending at the first failure bounds a
    // pass whose deficit is huge, as with multi_raft's unbounded target, to
    // one call instead of a loop that never returns to stop().
    // Must NOT be called with _mutex held.
    auto provision_replacement(const placement_group_id_type& group,
                               const placement_group_id_type& covers,
                               std::optional<node_id_type> replacing, std::uint64_t epoch) -> bool;

    // Called by become_leader() — initialises quorum loop state.
    auto start_quorum_loop() -> void;

    // Called by become_follower/candidate — disables the quorum check.
    auto stop_quorum_loop() -> void;

    // Advances every _pending_replacements record one step: notes a
    // provisioned node joining (Req 14.5), issues remove_server(replacing)
    // once the replacement is a committed voter (Req 15.1), and calls
    // decommission_node(replacing) once that removal has committed (Req
    // 15.2-15.4).  Runs on every leader heartbeat tick.
    // Must NOT be called with _mutex held (calls remove_server and .get()).
    auto reconcile_pending_replacements() -> void;

    // Req 13.3 — consecutive AppendEntries/heartbeat failures per peer.  A
    // failure that brings a peer to quorum_heartbeat_failure_threshold asks
    // for an immediate assessment; any response from the peer resets it.
    // Must be called with _mutex held.
    auto note_peer_rpc_failure(const node_id_type& peer) -> void;
    auto note_peer_rpc_success(const node_id_type& peer) -> void;

    // ── Read leases (.kiro/specs/khold-block-service/ task 7) ───────────────
    // All with `_mutex` held.
    [[nodiscard]] auto read_lease_enabled() const -> bool;
    // The lease's length: election_timeout_min - clock_drift_bound.
    [[nodiscard]] auto read_lease_duration() const -> std::chrono::milliseconds;
    // Record that `peer` answered, at this term, an AppendEntries of term
    // `sent_term` sent no earlier than `sent_at`.
    auto note_lease_ack(const node_id_type& peer, term_id_type sent_term,
                        std::chrono::steady_clock::time_point sent_at) -> void;
    // When this leader's lease ends, or nullopt when it holds none (not a
    // leader, leases off, a transfer started, or no quorum of acks). Every
    // voting set in force (C_new and, while joint, C_old) must contribute a
    // majority.
    [[nodiscard]] auto lease_expiry_locked() const
        -> std::optional<std::chrono::steady_clock::time_point>;
    // True when a lease is on and this voter must refuse `request`'s vote:
    // it heard from a leader, or started, within election_timeout_min.
    [[nodiscard]] auto vote_held_by_lease_promise(const request_vote_request_type& request) const
        -> bool;
    // Records that `peer` answered an RPC, whatever the answer.
    // Must be called with _mutex held.
    auto note_peer_contact(const node_id_type& peer) -> void;
    // Whether a majority of voters, counting this node, answered it within the
    // current election timeout. Leader-only; caller holds _mutex.
    auto leader_has_recent_quorum_contact() const -> bool;

    // Process-level liveness (quorum-management Req 13.7): moves every voter
    // the quorum manager reports live but that has not answered an RPC for
    // quorum_peer_dead_after into the unreachable lists, and worsens the
    // status to match.  The quorum manager sees only VM or container state,
    // so without this a crashed or hung kythira process on a running
    // instance is never replaced.  Must be called with _mutex held.
    auto apply_peer_liveness(quorum_health<node_id_type, placement_group_id_type>& health) -> void;

    // The voter `id` was provisioned to replace, if `id` has a pending
    // replacement record whose `replacing` node is still a voter in the same
    // placement group.  Such a replacement may be admitted and promoted even
    // though its group is at target, because the node it replaces is about to
    // leave.  Must be called with _mutex held.
    [[nodiscard]] auto voter_replaced_by(const node_id_type& id) const
        -> std::optional<node_id_type>;

    // True if `id` votes in the current configuration: a voter, or a voter
    // of the outgoing half of a joint configuration.  Must be called with
    // _mutex held.
    [[nodiscard]] auto is_voting_member(const node_id_type& id) const -> bool;

    // True if `id` is in the current configuration in any role: a voting
    // member as above, or a learner.  Must be called with _mutex held.
    [[nodiscard]] auto is_configuration_member(const node_id_type& id) const -> bool;

    // ── Learner helpers (.kiro/specs/non-voting-nodes/) ──────────────────────

    // Returns true iff _node_id is currently a learner (non-voting member).
    // A live read of _configuration — never cached — so a node's election
    // eligibility updates immediately when it is promoted, added, or removed.
    [[nodiscard]] auto is_learner() const -> bool;

    // ── Witness helpers (.kiro/specs/khold-block-service/ task 4) ───────────
    // `_mutex` must be held. Live reads of `_configuration`, like is_learner().
    [[nodiscard]] auto is_witness() const -> bool;
    [[nodiscard]] auto is_witness_locked(const node_id_type& id) const -> bool;
    // The entry as a witness receives it: `_persistence.witness_entry(e)`
    // when the engine provides one (descriptors, no payload), else `e`.
    [[nodiscard]] auto for_witness(log_entry_type entry) -> log_entry_type;
    // Copy into `dst` the witnesses of `src` that are voters of `dst`
    // (new or, while joint, old), so a membership change keeps them.
    static auto carry_witnesses(cluster_configuration_type& dst,
                                const cluster_configuration_type& src) -> void;

    // ── Commit predicates (.kiro/specs/khold-block-service/ task 5) ──────────
    [[nodiscard]] auto commit_rule_locked() const -> kythira::commit_rule;
    [[nodiscard]] static auto has_witness_in(const cluster_configuration_type& cfg,
                                             const node_id_type& id) -> bool;
    [[nodiscard]] static auto is_lagging_in(const cluster_configuration_type& cfg,
                                            const node_id_type& id) -> bool;
    // Whether the configuration names any witness or lagging member, so the
    // data clauses can change an outcome. False for every group that uses
    // neither, which then runs exactly the majority check it ran before.
    [[nodiscard]] static auto has_data_roles(const cluster_configuration_type& cfg) -> bool;
    // Every voter of `cfg`: new, and old while joint, each once.
    [[nodiscard]] static auto voters_of(const cluster_configuration_type& cfg)
        -> std::vector<node_id_type>;
    // Whether `id` holds index `n`: the leader's durable index for itself,
    // match_index for a follower.
    [[nodiscard]] auto holds_index(const node_id_type& id, log_index_type n) const -> bool;
    // The data clauses at index `n`, judged by `cfg`, the configuration in
    // force at `n`: at least one data voter holds it and, under all_in_sync,
    // so does every data voter `cfg` does not record as lagging.
    [[nodiscard]] auto data_clauses_hold(log_index_type n,
                                         const cluster_configuration_type& cfg) const -> bool;
    // Whether this node, a witness under all_in_sync, may grant a vote or
    // pre-vote to data voter `candidate` whose log fails the up-to-date
    // check against its own. See handle_request_vote().
    [[nodiscard]] auto witness_vouches_for(const node_id_type& candidate,
                                           log_index_type candidate_last_index) const -> bool;
    // The leader's member deadline check, from the heartbeat tick: records
    // a data follower that missed it as lagging, and a lagging member that
    // caught up as in sync. Returns whether it appended an entry.
    auto drive_lagging_members() -> bool;
    // Append a plain configuration entry that marks (or clears) `id` as
    // lagging, as add_learner() appends one for a learner.
    auto append_lagging_marker(const node_id_type& id, bool lagging) -> void;

    // Returns this node's own placement group, defaulting to placement_group_id_type{}
    // when absent from _placement_map (same fallback used by build_quorum_cluster_vector()).
    [[nodiscard]] auto placement_of(const node_id_type& id) const -> placement_group_id_type;

    // Number of voting nodes (_configuration.nodes()) whose placement is `group`.
    [[nodiscard]] auto voting_count_in_group(placement_group_id_type group) const -> std::size_t;

    // Number of learners (_configuration.learners()) whose placement is `group`.
    [[nodiscard]] auto learner_count_in_group(placement_group_id_type group) const -> std::size_t;

    // voting_count_in_group(group) plus learner_count_in_group(group).
    [[nodiscard]] auto voting_and_learner_count_in_group(placement_group_id_type group) const
        -> std::size_t;

    // Looks up `group`'s declared target in _quorum_manager.topology(); nullopt
    // if the group has no declared target at all.
    [[nodiscard]] auto find_group_target(placement_group_id_type group) const
        -> std::optional<kythira::placement_group_target<placement_group_id_type>>;

    // Admission capacity check: does `group` have room for one more learner?
    // Fails closed (false) when the group has no declared target. When the
    // group's target declares an independent learner_capacity, compares the
    // learner-only count against it; otherwise falls back to comparing the
    // combined voting+learner count against target_count (original,
    // backward-compatible behavior — see .kiro/specs/non-voting-nodes/).
    [[nodiscard]] auto group_has_admission_capacity(placement_group_id_type group) const -> bool;

    // Promotion capacity check: does `group` have room for one more voter?
    // Always compares the voting-only count against target_count, regardless
    // of any learner_capacity the group declares — promotion never affects,
    // and is never affected by, the separate learner-capacity ceiling.
    [[nodiscard]] auto group_has_promotion_capacity(placement_group_id_type group) const -> bool;

    // ── Quorum worker ────────────────────────────────────────────────────────
    // Assessment, provisioning and decommissioning call the quorum manager
    // and wait for it, and a real manager does blocking I/O (a container
    // create and start takes hundreds of milliseconds).  On the heartbeat
    // tick that stopped heartbeats for longer than an election timeout, so a
    // leader lost its term in the middle of the replacement it had started.
    // The tick only posts a request; this thread does the work.  Requests
    // made while it is busy coalesce into one more pass.
    auto request_quorum_work(bool assess) -> void;
    auto quorum_worker_loop(std::stop_token stop) -> void;
    auto stop_quorum_worker() -> void;

    std::mutex _quorum_worker_mutex;
    std::condition_variable_any _quorum_worker_cv;
    bool _quorum_work_requested{false};
    bool _quorum_assess_requested{false};
    // Declared last so it is destroyed, and so joined, before every member
    // its loop uses.
    std::jthread _quorum_worker;
};

// Raft node concept - defines the interface for a Raft node using unified types
template<typename N>
concept raft_node = requires(N node, const std::vector<std::byte>& command,
                             std::chrono::milliseconds timeout, typename N::node_id_type node_id) {
    // Type requirements
    typename N::types;
    typename N::future_type;
    typename N::node_id_type;

    // Client operations - return template future types
    { node.submit_command(command, timeout) } -> std::same_as<typename N::future_type>;
    { node.read_state(timeout) } -> std::same_as<typename N::future_type>;

    // Node lifecycle
    { node.start() } -> std::same_as<void>;
    { node.stop() } -> std::same_as<void>;
    { node.is_running() } -> std::convertible_to<bool>;

    // Node state queries
    { node.get_node_id() } -> std::same_as<typename N::node_id_type>;
    { node.get_current_term() } -> std::same_as<typename N::term_id_type>;
    { node.get_state() } -> std::same_as<kythira::server_state>;
    { node.is_leader() } -> std::convertible_to<bool>;

    // Cluster operations - return template future types
    { node.add_server(node_id) } -> std::same_as<typename N::future_type>;
    { node.remove_server(node_id) } -> std::same_as<typename N::future_type>;

    // Ensure the types parameter satisfies raft_types concept
    requires raft_types<typename N::types>;
};

// ============================================================================
// Implementation using unified types
// ============================================================================

// node_config constructor — the primary constructor (Req 17 AC 2)
template<raft_types Types>
node<Types>::node(node_config<Types> cfg)
    : _current_term{0},
      _voted_for{std::nullopt},
      _log{},
      _commit_index{0},
      _last_applied{0},
      _state{kythira::server_state::follower},
      _next_index{},
      _match_index{},
      _network_client{std::move(cfg.network_client)},
      _network_server{std::move(cfg.network_server)},
      _persistence{std::move(cfg.persistence)},
      _logger{std::move(cfg.logger)},
      _metrics{std::move(cfg.metrics)},
      _membership{std::move(cfg.membership)},
      _state_machine{std::move(cfg.state_machine)},
      _config{cfg.config},
      _node_id{cfg.node_id},
      _configuration{},
      _boot_configuration{},
      _election_timeout{cfg.config.election_timeout_min()},
      _heartbeat_interval{cfg.config.heartbeat_interval()},
      _last_heartbeat{std::chrono::steady_clock::now()},
      _last_leader_contact{std::nullopt},
      _last_caught_up{std::nullopt},
      _rng{std::random_device{}()},
      _self_address{std::move(cfg.self_address)},
      _peer_discovery{std::move(cfg.peer_discovery)},
      _quorum_manager{std::move(cfg.quorum_manager)},
      _peer2peer_replicator{std::move(cfg.peer2peer_replicator)} {
    _placement_map.insert(cfg.initial_placement.begin(), cfg.initial_placement.end());
    _configuration._nodes = {_node_id};
    _configuration._is_joint_consensus = false;
    _configuration._old_nodes = std::nullopt;

    randomize_election_timeout();

    _logger.info("Raft node created",
                 {{"node_id", node_id_to_string(_node_id)}, {"state", "follower"}});
}

// Legacy positional constructor — delegates to node_config constructor (Req 17 AC 3)
template<raft_types Types>
node<Types>::node(node_id_type node_id, network_client_type network_client,
                  network_server_type network_server, persistence_engine_type persistence,
                  logger_type logger, metrics_type metrics, membership_manager_type membership,
                  configuration_type config, address_type self_address,
                  peer_discovery_type peer_discovery,
                  peer2peer_replicator_type peer2peer_replicator)
    : node(node_config<Types>{
          .node_id = std::move(node_id),
          .network_client = std::move(network_client),
          .network_server = std::move(network_server),
          .persistence = std::move(persistence),
          .logger = std::move(logger),
          .metrics = std::move(metrics),
          .membership = std::move(membership),
          .config = std::move(config),
          .self_address = std::move(self_address),
          .peer_discovery = std::move(peer_discovery),
          .peer2peer_replicator = std::move(peer2peer_replicator),
      }) {}

template<raft_types Types>
auto node<Types>::set_cluster_configuration(const std::vector<node_id_type>& voters,
                                            const std::vector<node_id_type>& learners) -> void {
    {
        std::lock_guard<std::mutex> lock(_mutex);
        _configuration._learners = learners;
    }
    set_cluster_configuration(voters);
}

template<raft_types Types>

auto node<Types>::set_cluster_configuration(const std::vector<node_id_type>& node_ids) -> void {
    std::lock_guard<std::mutex> lock(_mutex);

    _configuration._nodes = node_ids;
    _configuration._is_joint_consensus = false;
    _configuration._old_nodes = std::nullopt;
    _boot_configuration = _configuration;
    sync_peer2peer_membership();

    _logger.info("Cluster configuration updated", {{"node_id", node_id_to_string(_node_id)},
                                                   {"num_nodes", std::to_string(node_ids.size())}});
}

template<raft_types Types> auto node<Types>::get_cluster_size() const -> std::size_t {
    std::lock_guard<std::mutex> lock(_mutex);
    return _configuration._nodes.size();
}

template<raft_types Types>
auto node<Types>::current_configuration() const -> cluster_configuration_type {
    std::lock_guard<std::mutex> lock(_mutex);
    return _configuration;
}

template<raft_types Types>
auto node<Types>::set_placement(node_id_type id, placement_group_id_type group) -> void {
    std::lock_guard<std::mutex> lock(_mutex);
    _placement_map[std::move(id)] = std::move(group);
}

template<raft_types Types>
auto node<Types>::encode_configuration(const cluster_configuration_type& cfg) const
    -> std::vector<std::byte> {
    if constexpr (std::same_as<placement_group_id_type, std::string>) {
        std::map<node_id_type, std::string> placement;
        auto record = [&](const node_id_type& id) {
            if (auto it = _placement_map.find(id); it != _placement_map.end()) {
                placement.emplace(id, it->second);
            }
        };
        std::for_each(cfg.nodes().begin(), cfg.nodes().end(), record);
        std::for_each(cfg.learners().begin(), cfg.learners().end(), record);
        if (cfg.old_nodes()) {
            std::for_each(cfg.old_nodes()->begin(), cfg.old_nodes()->end(), record);
        }
        return serialize_configuration<node_id_type>(cfg, &placement);
    } else {
        return serialize_configuration<node_id_type>(cfg);
    }
}

template<raft_types Types>
auto node<Types>::adopt_replicated_placement(const std::vector<std::byte>& command) -> void {
    if constexpr (std::same_as<placement_group_id_type, std::string>) {
        for (auto& [id, group] : deserialize_placement<node_id_type>(command)) {
            _placement_map[id] = std::move(group);
        }
    }
}

// ── Quorum management (Req 12-15) ────────────────────────────────────────────

template<raft_types Types>
auto node<Types>::build_quorum_cluster_vector() const
    -> std::vector<node_placement<node_id_type, placement_group_id_type>> {
    std::vector<node_placement<node_id_type, placement_group_id_type>> cluster;
    for (const auto& nid : _configuration.nodes()) {
        placement_group_id_type grp{};
        auto it = _placement_map.find(nid);
        if (it != _placement_map.end()) {
            grp = it->second;
        }
        cluster.push_back({.node_id = nid, .group_id = grp});
    }
    return cluster;
}

// ── Learner placement-capacity helpers (.kiro/specs/non-voting-nodes/) ──────

template<raft_types Types> auto node<Types>::is_learner() const -> bool {
    const auto& learners = _configuration.learners();
    return std::find(learners.begin(), learners.end(), _node_id) != learners.end();
}

// ── Witness helpers (.kiro/specs/khold-block-service/ task 4) ──────────────

template<raft_types Types>
auto node<Types>::is_witness_locked(const node_id_type& id) const -> bool {
    if constexpr (requires { _configuration.witnesses(); }) {
        const auto& witnesses = _configuration.witnesses();
        return std::find(witnesses.begin(), witnesses.end(), id) != witnesses.end();
    } else {
        return false;
    }
}

template<raft_types Types> auto node<Types>::is_witness() const -> bool {
    return is_witness_locked(_node_id);
}

template<raft_types Types>
auto node<Types>::is_witness_member(const node_id_type& id) const -> bool {
    std::lock_guard<std::mutex> lock(_mutex);
    return is_witness_locked(id);
}

template<raft_types Types> auto node<Types>::for_witness(log_entry_type entry) -> log_entry_type {
    if constexpr (requires(persistence_engine_type& p, const log_entry_type& e) {
                      { p.witness_entry(e) } -> std::same_as<log_entry_type>;
                  }) {
        return _persistence.witness_entry(entry);
    } else {
        return entry;
    }
}

template<raft_types Types>
auto node<Types>::carry_witnesses(cluster_configuration_type& dst,
                                  const cluster_configuration_type& src) -> void {
    if constexpr (requires { dst._witnesses; }) {
        dst._witnesses.clear();
        for (const auto& w : src.witnesses()) {
            bool voter = std::find(dst.nodes().begin(), dst.nodes().end(), w) != dst.nodes().end();
            if (!voter && dst.is_joint_consensus() && dst.old_nodes()) {
                const auto& old = *dst.old_nodes();
                voter = std::find(old.begin(), old.end(), w) != old.end();
            }
            if (voter) {
                dst._witnesses.push_back(w);
            }
        }
    }
    // Lagging marks (task 5) are kept the same way: a member stays lagging
    // across a membership change while it is still a data voter.
    if constexpr (requires { dst._lagging; }) {
        dst._lagging.clear();
        const auto voters = voters_of(dst);
        for (const auto& m : src.lagging()) {
            if (std::find(voters.begin(), voters.end(), m) != voters.end() &&
                !has_witness_in(dst, m)) {
                dst._lagging.push_back(m);
            }
        }
    }
}

// ── Commit predicates (.kiro/specs/khold-block-service/ task 5) ────────────

template<raft_types Types> auto node<Types>::commit_rule_locked() const -> kythira::commit_rule {
    if constexpr (requires { _config.commit_rule(); }) {
        return _config.commit_rule();
    } else {
        return kythira::commit_rule::majority;
    }
}

template<raft_types Types>
auto node<Types>::has_witness_in(const cluster_configuration_type& cfg, const node_id_type& id)
    -> bool {
    if constexpr (requires { cfg.witnesses(); }) {
        return std::find(cfg.witnesses().begin(), cfg.witnesses().end(), id) !=
               cfg.witnesses().end();
    } else {
        return false;
    }
}

template<raft_types Types>
auto node<Types>::is_lagging_in(const cluster_configuration_type& cfg, const node_id_type& id)
    -> bool {
    if constexpr (requires { cfg.lagging(); }) {
        return std::find(cfg.lagging().begin(), cfg.lagging().end(), id) != cfg.lagging().end();
    } else {
        return false;
    }
}

template<raft_types Types>
auto node<Types>::has_data_roles(const cluster_configuration_type& cfg) -> bool {
    bool any = false;
    if constexpr (requires { cfg.witnesses(); }) {
        any = any || !cfg.witnesses().empty();
    }
    if constexpr (requires { cfg.lagging(); }) {
        any = any || !cfg.lagging().empty();
    }
    return any;
}

template<raft_types Types>
auto node<Types>::voters_of(const cluster_configuration_type& cfg) -> std::vector<node_id_type> {
    std::vector<node_id_type> voters(cfg.nodes().begin(), cfg.nodes().end());
    if (cfg.is_joint_consensus() && cfg.old_nodes()) {
        for (const auto& id : *cfg.old_nodes()) {
            if (std::find(voters.begin(), voters.end(), id) == voters.end()) {
                voters.push_back(id);
            }
        }
    }
    return voters;
}

template<raft_types Types>
auto node<Types>::holds_index(const node_id_type& id, log_index_type n) const -> bool {
    if (id == _node_id) {
        return _durable_log_index >= n;
    }
    auto it = _match_index.find(id);
    return it != _match_index.end() && it->second >= n;
}

template<raft_types Types>
auto node<Types>::data_clauses_hold(log_index_type n, const cluster_configuration_type& cfg) const
    -> bool {
    const bool all_in_sync = commit_rule_locked() == kythira::commit_rule::all_in_sync;
    bool any_data = false;
    for (const auto& id : voters_of(cfg)) {
        if (has_witness_in(cfg, id)) {
            continue;
        }
        if (holds_index(id, n)) {
            any_data = true;
        } else if (all_in_sync && !is_lagging_in(cfg, id)) {
            return false;
        }
    }
    return any_data;
}

template<raft_types Types>
auto node<Types>::witness_vouches_for(const node_id_type& candidate,
                                      log_index_type candidate_last_index) const -> bool {
    // Under all_in_sync an entry commits only once every data voter that
    // the configuration in force at its index does not record as lagging
    // holds it (data_clauses_hold). So when no configuration in force from
    // this node's commit index on records `candidate` lagging, every entry
    // that can have committed is on the candidate, and whatever this
    // witness holds past the candidate's log was never acknowledged: the
    // candidate is as safe a leader as Raft's check would allow. Without
    // this a witness one uncommitted descriptor ahead of the only surviving
    // data voter refuses it forever, and as a witness never campaigns
    // itself, the group never elects again (khold's "controller, one
    // server lost" container scenario).
    //
    // Entries before a lagging marker can commit without the member when
    // the marker does, and an `in_sync` marker is appended only once the
    // member holds the leader's commit index; hence "from the commit index
    // on": a marker this witness has not seen commit leaves the answer to
    // Raft's own check. A joint configuration does too.
    if constexpr (!requires { _configuration.witnesses(); }) {
        return false;
    } else {
        if (commit_rule_locked() != kythira::commit_rule::all_in_sync ||
            _configuration.is_joint_consensus() || !is_witness_locked(_node_id) ||
            candidate == _node_id || has_witness_in(_configuration, candidate) ||
            std::ranges::find(_configuration.nodes(), candidate) == _configuration.nodes().end() ||
            candidate_last_index < _commit_index) {
            return false;
        }
        if (is_lagging_in(_configuration, candidate) ||
            is_lagging_in(configuration_at(_commit_index), candidate)) {
            return false;
        }
        for (auto it = _log.rbegin(); it != _log.rend() && it->index() > _commit_index; ++it) {
            if (it->type() == entry_type::configuration &&
                is_lagging_in(deserialize_configuration<node_id_type>(it->command()), candidate)) {
                return false;
            }
        }
        return true;
    }
}

template<raft_types Types> auto node<Types>::lagging_members() const -> std::vector<node_id_type> {
    std::lock_guard<std::mutex> lock(_mutex);
    if constexpr (requires { _configuration.lagging(); }) {
        return _configuration.lagging();
    } else {
        return {};
    }
}

template<raft_types Types>
auto node<Types>::append_lagging_marker(const node_id_type& id, bool lagging) -> void {
    if constexpr (requires { _configuration._lagging; }) {
        cluster_configuration_type new_config = _configuration;
        auto& marks = new_config._lagging;
        marks.erase(std::remove(marks.begin(), marks.end(), id), marks.end());
        if (lagging) {
            marks.push_back(id);
        }
        log_entry_type entry{._term = _current_term,
                             ._index = get_last_log_index() + 1,
                             ._command = encode_configuration(new_config),
                             ._type = entry_type::configuration};
        append_log_entry(entry);
        // Requirement 1.3 of durable-append-barrier, as at every
        // configuration site.
        persist_and_barrier_locked(entry);
        _configuration = new_config;
        sync_peer2peer_membership();

        _logger.warning(
            lagging ? "Recorded data member as lagging" : "Recorded lagging data member as in sync",
            {{"node_id", node_id_to_string(_node_id)},
             {"member", node_id_to_string(id)},
             {"entry_index", std::to_string(entry.index())}});
        _metrics.set_metric_name(lagging ? "raft_member_lagging" : "raft_member_in_sync");
        _metrics.add_dimension("node_id", node_id_to_string(_node_id));
        _metrics.add_dimension("member", node_id_to_string(id));
        _metrics.add_one();
        _metrics.emit();
    }
}

template<raft_types Types> auto node<Types>::drive_lagging_members() -> bool {
    if (_state != kythira::server_state::leader ||
        commit_rule_locked() != kythira::commit_rule::all_in_sync) {
        _behind_since.clear();
        return false;
    }
    if constexpr (!requires { _configuration._lagging; }) {
        return false;
    } else {
        if (_behind_term != _current_term) {
            _behind_since.clear();
            _behind_term = _current_term;
        }
        // A lagging marker is a plain configuration entry; while a joint
        // change is in flight writes wait for it instead (the C_new append
        // after the joint commit expects the joint entry to be the last).
        if (_configuration.is_joint_consensus()) {
            return false;
        }
        const auto now = std::chrono::steady_clock::now();
        const auto deadline = [&] {
            if constexpr (requires { _config.member_deadline(); }) {
                return _config.member_deadline();
            } else {
                return std::chrono::milliseconds{1000};
            }
        }();
        const auto last = get_last_log_index();
        bool appended = false;

        // In sync again: a lagging member, this leader included (it may have
        // been elected while still marked), that holds everything committed,
        // once every earlier marker has committed so the two never race.
        const bool markers_committed = !has_later_configuration_entry(_commit_index);
        if (markers_committed) {
            for (const auto& id : std::vector<node_id_type>(_configuration.lagging())) {
                if (std::ranges::find(_held_lagging, id) != _held_lagging.end()) {
                    continue;  // held by the owner (fail-slow)
                }
                if (holds_index(id, _commit_index)) {
                    append_lagging_marker(id, false);
                    appended = true;
                    break;  // one at a time: the next waits for this one to commit
                }
            }
        }

        // Lagging: an in-sync data follower that has not acknowledged, within
        // the member deadline, the last index the leader had when it fell
        // behind.
        for (const auto& id : voters_of(_configuration)) {
            if (id == _node_id || has_witness_in(_configuration, id) ||
                is_lagging_in(_configuration, id)) {
                _behind_since.erase(id);
                continue;
            }
            if (std::ranges::find(_held_lagging, id) != _held_lagging.end()) {
                _behind_since.erase(id);
                append_lagging_marker(id, true);
                appended = true;
                continue;
            }
            if (holds_index(id, last)) {
                _behind_since.erase(id);
                continue;
            }
            auto it = _behind_since.find(id);
            if (it == _behind_since.end() || holds_index(id, it->second._owed)) {
                _behind_since[id] = behind_record{._since = now, ._owed = last};
                continue;
            }
            if (now - it->second._since >= deadline) {
                _behind_since.erase(it);
                append_lagging_marker(id, true);
                appended = true;
            }
        }
        if (appended) {
            advance_commit_index();
        }
        return appended;
    }
}

template<raft_types Types>
auto node<Types>::placement_of(const node_id_type& id) const -> placement_group_id_type {
    auto it = _placement_map.find(id);
    return it != _placement_map.end() ? it->second : placement_group_id_type{};
}

template<raft_types Types>
auto node<Types>::voting_count_in_group(placement_group_id_type group) const -> std::size_t {
    return static_cast<std::size_t>(
        std::count_if(_configuration.nodes().begin(), _configuration.nodes().end(),
                      [&](const node_id_type& id) { return placement_of(id) == group; }));
}

template<raft_types Types>
auto node<Types>::learner_count_in_group(placement_group_id_type group) const -> std::size_t {
    return static_cast<std::size_t>(
        std::count_if(_configuration.learners().begin(), _configuration.learners().end(),
                      [&](const node_id_type& id) { return placement_of(id) == group; }));
}

template<raft_types Types>
auto node<Types>::voting_and_learner_count_in_group(placement_group_id_type group) const
    -> std::size_t {
    return voting_count_in_group(group) + learner_count_in_group(group);
}

template<raft_types Types>
auto node<Types>::find_group_target(placement_group_id_type group) const
    -> std::optional<kythira::placement_group_target<placement_group_id_type>> {
    auto desired = _quorum_manager.topology();
    auto it = std::find_if(desired.groups.begin(), desired.groups.end(),
                           [&](const auto& g) { return g.group_id == group; });
    if (it == desired.groups.end()) {
        return std::nullopt;
    }
    return *it;
}

template<raft_types Types>
auto node<Types>::group_has_admission_capacity(placement_group_id_type group) const -> bool {
    auto target = find_group_target(group);
    if (!target) {
        // Fail closed: no declared target for this group means no capacity.
        return false;
    }
    if (target->learner_capacity) {
        return learner_count_in_group(group) < *target->learner_capacity;
    }
    // No independent learner_capacity declared: learners and voters share
    // target_count (original, backward-compatible behavior).
    return voting_and_learner_count_in_group(group) < target->target_count;
}

template<raft_types Types>
auto node<Types>::group_has_promotion_capacity(placement_group_id_type group) const -> bool {
    auto target = find_group_target(group);
    if (!target) {
        return false;
    }
    // Always target_count, regardless of learner_capacity — promotion never
    // affects, and is never affected by, the learner-capacity ceiling.
    return voting_count_in_group(group) < target->target_count;
}

template<raft_types Types>
auto node<Types>::voter_replaced_by(const node_id_type& id) const -> std::optional<node_id_type> {
    auto it = _pending_replacements.find(id);
    if (it == _pending_replacements.end() || !it->second.replacing) {
        return std::nullopt;
    }
    const auto& replaced = *it->second.replacing;
    const auto& voters = _configuration.nodes();
    bool replaced_is_voter = std::find(voters.begin(), voters.end(), replaced) != voters.end();
    if (!replaced_is_voter || placement_of(replaced) != it->second.covers ||
        placement_of(id) != it->second.group) {
        return std::nullopt;
    }
    return replaced;
}

template<raft_types Types>
auto node<Types>::is_voting_member(const node_id_type& id) const -> bool {
    auto contains = [&](const std::vector<node_id_type>& ids) {
        return std::find(ids.begin(), ids.end(), id) != ids.end();
    };
    if (contains(_configuration.nodes())) {
        return true;
    }
    const auto& old_nodes = _configuration.old_nodes();
    return _configuration.is_joint_consensus() && old_nodes.has_value() && contains(*old_nodes);
}

template<raft_types Types>
auto node<Types>::is_configuration_member(const node_id_type& id) const -> bool {
    const auto& learners = _configuration.learners();
    return is_voting_member(id) ||
           std::find(learners.begin(), learners.end(), id) != learners.end();
}

template<raft_types Types> auto node<Types>::run_quorum_assessment() -> void {
    // Build cluster vector under lock, then release for async call
    std::vector<node_placement<node_id_type, placement_group_id_type>> cluster;
    std::uint64_t epoch = 0;
    {
        std::lock_guard<std::mutex> lock(_mutex);
        if (_state != kythira::server_state::leader) {
            return;
        }
        cluster = build_quorum_cluster_vector();
        epoch = _quorum_epoch;
    }

    quorum_health<node_id_type, placement_group_id_type> health;
    try {
        health = _quorum_manager.assess_quorum(cluster).get();
    } catch (const std::exception& ex) {
        _logger.error("assess_quorum failed", {{"error", ex.what()}});
        // Req 13.5 — retry after quorum_check_interval, not on the next
        // heartbeat tick.  Without this a manager whose backend is down is
        // re-polled every heartbeat_interval.
        std::lock_guard<std::mutex> lock(_mutex);
        _last_quorum_check = std::chrono::steady_clock::now();
        return;
    }

    // Update last-check timestamp
    {
        std::lock_guard<std::mutex> lock(_mutex);
        _last_quorum_check = std::chrono::steady_clock::now();
        if (_state != kythira::server_state::leader || _quorum_epoch != epoch) {
            return;
        }
        apply_peer_liveness(health);
    }

    // Req 14.2 — never provision on quorum loss
    if (health.status == quorum_status::lost) {
        _logger.warning("Quorum lost — no autonomous provisioning attempted", {});
        return;
    }

    // Req 14.1 — provision replacements for groups below target
    if (health.status == quorum_status::degraded || health.status == quorum_status::critical) {
        auto desired = _quorum_manager.topology();
        auto target_of = [&](const placement_group_id_type& group) -> std::size_t {
            for (const auto& gt : desired.groups) {
                if (gt.group_id == group) {
                    return gt.target_count;
                }
            }
            return 0;
        };

        auto lost_groups = heal_lost_groups(health, epoch);
        if (!lost_groups) {
            return;
        }

        // Voters that live groups hold above their targets.  After a lost
        // group's voters have been replaced elsewhere and removed, the group
        // is empty and still short of its target; this surplus is what
        // already stands in for it, so it is not provisioned again into the
        // zone that failed (Req 9.2).
        std::size_t surplus = 0;
        for (const auto& grp_health : health.groups) {
            auto target = target_of(grp_health.group_id);
            if (grp_health.live_count > target) {
                surplus += grp_health.live_count - target;
            }
        }

        for (const auto& grp_health : health.groups) {
            if (lost_groups->contains(grp_health.group_id)) {
                continue;
            }
            // How many slots are missing in this group?
            std::size_t target = target_of(grp_health.group_id);
            std::size_t live = grp_health.live_count;
            if (live >= target) {
                continue;
            }

            std::size_t deficit = target - live;
            if (live == 0 && grp_health.unreachable_nodes.empty() && surplus > 0) {
                auto covered = std::min(deficit, surplus);
                surplus -= covered;
                deficit -= covered;
                if (deficit == 0) {
                    continue;
                }
            }

            // Subtract already-in-flight provisions (Req 14.3)
            std::size_t pending = 0;
            {
                std::lock_guard<std::mutex> lock(_mutex);
                auto pit = _pending_provisions.find(grp_health.group_id);
                if (pit != _pending_provisions.end()) {
                    pending = pit->second;
                }
            }
            if (pending >= deficit) {
                continue;
            }
            std::size_t to_provision = deficit - pending;

            // Learner placement-capacity policy (.kiro/specs/non-voting-nodes/,
            // Requirement 4): prefer promoting an existing, eligible learner in this
            // group over provisioning brand-new infrastructure, for as many deficit
            // slots as have both an eligible learner and remaining voting capacity.
            // Promotion is fire-and-forget, exactly like add_learner() triggered from
            // handle_cluster_join() — its log entry commits via the ordinary
            // heartbeat-driven replication path, not synchronously here. A learner
            // the capacity criterion currently blocks is left completely untouched
            // and is reconsidered fresh on the next assessment cycle; no bookkeeping
            // is needed (Requirement 5).
            //
            // A learner that was provisioned to replace a voter of this group is
            // eligible even when the group is at its voting target: the voter it
            // replaces is still counted but is about to be removed (Req 15.1).
            std::size_t remaining_to_provision = to_provision;
            std::vector<node_id_type> promoted;
            while (remaining_to_provision > 0) {
                std::optional<node_id_type> candidate;
                {
                    std::lock_guard<std::mutex> lock(_mutex);
                    bool group_has_room = group_has_promotion_capacity(grp_health.group_id);
                    for (const auto& learner_id : _configuration.learners()) {
                        if (placement_of(learner_id) != grp_health.group_id ||
                            std::find(promoted.begin(), promoted.end(), learner_id) !=
                                promoted.end()) {
                            continue;
                        }
                        if (group_has_room || voter_replaced_by(learner_id)) {
                            candidate = learner_id;
                            break;
                        }
                    }
                }
                if (!candidate) {
                    break;  // no eligible learner (or no voting capacity) in this group
                }

                _logger.info("Promoting eligible learner instead of provisioning",
                             {{"node_id", node_id_to_string(_node_id)},
                              {"learner", node_id_to_string(*candidate)},
                              {"group", grp_health.group_id}});
                // Fire-and-forget: detach() runs the future to completion in
                // the background rather than just discarding it - under
                // stdexec_backend, an actually-discarded (never .get()'d,
                // never detach()'d) Future's composed continuation chain
                // never starts at all (lazy senders), silently no-opping
                // this promotion. Folly/boost are eager and don't need
                // this, but detach() is a portable no-op there too.
                promote_to_voter(*candidate).detach();
                promoted.push_back(*candidate);

                --remaining_to_provision;
            }
            to_provision = remaining_to_provision;
            if (to_provision == 0) {
                continue;  // deficit fully covered by promotion(s) this cycle
            }

            // Candidates to replace: the group's unreachable nodes that no
            // earlier provision is already replacing.
            std::vector<node_id_type> replaceable;
            {
                std::lock_guard<std::mutex> lock(_mutex);
                for (const auto& nid : grp_health.unreachable_nodes) {
                    bool already =
                        std::any_of(_pending_replacements.begin(), _pending_replacements.end(),
                                    [&](const auto& kv) { return kv.second.replacing == nid; });
                    if (!already) {
                        replaceable.push_back(nid);
                    }
                }
            }

            std::size_t replacing_idx = 0;
            for (std::size_t slot = 0; slot < to_provision; ++slot) {
                std::optional<node_id_type> replacing = std::nullopt;
                if (replacing_idx < replaceable.size()) {
                    replacing = replaceable[replacing_idx++];
                }

                if (!provision_replacement(grp_health.group_id, grp_health.group_id, replacing,
                                           epoch)) {
                    return;
                }
            }
        }
    }
}

template<raft_types Types>
auto node<Types>::heal_lost_groups(
    const quorum_health<node_id_type, placement_group_id_type>& health, std::uint64_t epoch)
    -> std::optional<std::set<placement_group_id_type>> {
    std::set<placement_group_id_type> lost;
    std::vector<placement_group_id_type> surviving;
    for (const auto& grp_health : health.groups) {
        if (grp_health.live_count == 0 && !grp_health.unreachable_nodes.empty()) {
            lost.insert(grp_health.group_id);
        } else if (grp_health.live_count > 0 && find_group_target(grp_health.group_id)) {
            surviving.push_back(grp_health.group_id);
        }
    }
    if (lost.empty() || surviving.empty()) {
        // Nothing lost, or nothing left to move to: with every group down
        // the status is `lost` and this is never reached.
        return std::set<placement_group_id_type>{};
    }

    for (const auto& grp_health : health.groups) {
        if (!lost.contains(grp_health.group_id)) {
            continue;
        }
        const auto& failed_group = grp_health.group_id;
        for (const auto& dead : grp_health.unreachable_nodes) {
            std::optional<node_id_type> to_promote;
            std::optional<placement_group_id_type> provision_into;
            std::optional<node_id_type> abandoned;
            {
                std::lock_guard<std::mutex> lock(_mutex);
                if (_quorum_epoch != epoch) {
                    return std::nullopt;
                }
                const auto& learners = _configuration.learners();
                auto is_learner_id = [&](const node_id_type& id) {
                    return std::find(learners.begin(), learners.end(), id) != learners.end();
                };

                auto existing =
                    std::find_if(_pending_replacements.begin(), _pending_replacements.end(),
                                 [&](const auto& kv) { return kv.second.replacing == dead; });
                if (existing != _pending_replacements.end() && !existing->second.joined &&
                    lost.contains(existing->second.group)) {
                    // Provisioned into this group before the rest of it
                    // failed: it will not join from a lost zone.  Release its
                    // slot and replace the node elsewhere instead.
                    _logger.warning("Abandoning a replacement provisioned into a lost group",
                                    {{"node_id", node_id_to_string(_node_id)},
                                     {"new_node_id", node_id_to_string(existing->first)},
                                     {"lost_group", failed_group}});
                    auto& cnt = _pending_provisions[existing->second.covers];
                    if (cnt > 0) {
                        --cnt;
                    }
                    abandoned = existing->first;
                    _pending_replacements.erase(existing);
                    existing = _pending_replacements.end();
                }
                if (existing != _pending_replacements.end()) {
                    // Already being replaced.  Its replacement sits in a group
                    // with no deficit of its own, so the per-group pass never
                    // promotes it: do that here once it has joined.  Once it
                    // is a voter, reconcile_pending_replacements() removes
                    // and decommissions the dead node.
                    if (existing->second.joined && is_learner_id(existing->first)) {
                        to_promote = existing->first;
                    }
                } else {
                    // A learner in a surviving group that nothing is tracking:
                    // typically one provisioned for this same loss by a leader
                    // that has since stepped down (Req 14.7 drops its
                    // records).  Adopt it rather than provision another.
                    for (const auto& learner : learners) {
                        auto group = placement_of(learner);
                        if (_pending_replacements.contains(learner) ||
                            std::find(surviving.begin(), surviving.end(), group) ==
                                surviving.end()) {
                            continue;
                        }
                        _pending_replacements[learner] = pending_replacement{
                            .group = group,
                            .covers = failed_group,
                            .replacing = dead,
                            .joined = true,
                        };
                        to_promote = learner;
                        break;
                    }
                    if (!to_promote) {
                        // Spread replacements over the surviving groups: the
                        // one with the fewest members, counting replacements
                        // provisioned into it that have not joined yet.
                        std::size_t best = std::numeric_limits<std::size_t>::max();
                        for (const auto& group : surviving) {
                            auto members = voting_and_learner_count_in_group(group);
                            for (const auto& [id, rec] : _pending_replacements) {
                                if (rec.group == group && !rec.joined) {
                                    ++members;
                                }
                            }
                            if (members < best) {
                                best = members;
                                provision_into = group;
                            }
                        }
                    }
                }
            }

            if (abandoned) {
                // Best effort: its zone is down, so this may well fail, and
                // the node is in no configuration that needs it.
                try {
                    _quorum_manager.decommission_node(*abandoned).get();
                } catch (const std::exception& ex) {
                    _logger.error(
                        "decommission_node failed for an abandoned replacement; its "
                        "infrastructure may need manual cleanup",
                        {{"node_id", node_id_to_string(_node_id)},
                         {"abandoned", node_id_to_string(*abandoned)},
                         {"error", ex.what()}});
                }
            }

            if (to_promote) {
                _logger.info("Promoting replacement for a node of a lost placement group",
                             {{"node_id", node_id_to_string(_node_id)},
                              {"learner", node_id_to_string(*to_promote)},
                              {"lost_group", failed_group},
                              {"replacing", node_id_to_string(dead)}});
                // Fire-and-forget, as in the per-group pass (see there).
                promote_to_voter(*to_promote).detach();
            } else if (provision_into) {
                _logger.warning("Placement group lost; provisioning its replacement elsewhere",
                                {{"node_id", node_id_to_string(_node_id)},
                                 {"lost_group", failed_group},
                                 {"group", *provision_into},
                                 {"replacing", node_id_to_string(dead)}});
                if (!provision_replacement(*provision_into, failed_group, dead, epoch)) {
                    return std::nullopt;
                }
            }
        }
    }
    return lost;
}

template<raft_types Types>
auto node<Types>::provision_replacement(const placement_group_id_type& group,
                                        const placement_group_id_type& covers,
                                        std::optional<node_id_type> replacing, std::uint64_t epoch)
    -> bool {
    // Mark slot as in-flight
    {
        std::lock_guard<std::mutex> lock(_mutex);
        if (_quorum_epoch != epoch) {
            return false;
        }
        _pending_provisions[covers]++;
    }

    auto provision_fut = _quorum_manager.provision_node(group, replacing);
    std::optional<node_id_type> duplicate;
    try {
        auto info = std::move(provision_fut).get();
        std::lock_guard<std::mutex> lock(_mutex);
        if (_quorum_epoch != epoch) {
            // Req 14.7 — stepped down while provisioning.  The
            // counters were already cleared by stop_quorum_loop();
            // the node will still try to join, and whichever node
            // leads by then admits it as an ordinary ClusterJoin.
            _logger.info("Discarding provisioned node after step-down",
                         {{"new_node_id", node_id_to_string(info.node_id)}, {"group", group}});
            return false;
        }
        if (is_configuration_member(info.node_id) || _pending_replacements.contains(info.node_id)) {
            // The quorum manager handed out an id that already names a
            // member, or a replacement still in flight: typically a manager
            // that derives ids from the resources it can still list, after
            // that member's resource vanished outside Kythira, or a new
            // leader whose manager never saw the id.  Recording it would let
            // reconcile_pending_replacements() treat the existing member as
            // the replacement (removing, and decommissioning, the wrong
            // node) and would overwrite that member's placement.  Refuse it:
            // release the slot exactly as a failed provision does (Req
            // 14.6), so the next assessment provisions again, and tear the
            // new resource down below, outside the lock.
            _logger.error(
                "provision_node returned a node id that is already in use; "
                "decommissioning the new resource",
                {
                    {"node_id", node_id_to_string(_node_id)},
                    {"new_node_id", node_id_to_string(info.node_id)},
                    {"group", group},
                    {"replacing", replacing ? node_id_to_string(*replacing) : std::string{"none"}},
                });
            auto& cnt = _pending_provisions[covers];
            if (cnt > 0) {
                --cnt;
            }
            // A clash with an in-flight replacement that has not joined yet
            // (one that has joined is a member, caught above): both now name
            // the same node id, and the decommission below may well take the
            // earlier one's resource too, so drop its record and slot as
            // well and let the next assessment provision afresh.
            if (auto earlier = _pending_replacements.find(info.node_id);
                earlier != _pending_replacements.end() && !earlier->second.joined) {
                auto& earlier_cnt = _pending_provisions[earlier->second.covers];
                if (earlier_cnt > 0) {
                    --earlier_cnt;
                }
                _pending_replacements.erase(earlier);
            }
            duplicate = info.node_id;
        } else {
            _logger.info(
                "Provisioned replacement node",
                {
                    {"new_node_id", node_id_to_string(info.node_id)},
                    {"group", group},
                    {"covers", covers},
                    {"replacing", replacing ? node_id_to_string(*replacing) : std::string{"none"}},
                });
            // Req 9.4 / 12.3 — record the placement now rather than
            // when the node joins: ClusterJoin admits it through
            // add_learner(), whose capacity check needs its group.
            // Entries for nodes not yet in the configuration are
            // ignored by build_quorum_cluster_vector() (Req 12.5).
            _placement_map[info.node_id] = group;
            _pending_replacements[info.node_id] = pending_replacement{
                .group = group,
                .covers = covers,
                .replacing = replacing,
            };
            // Req 14.4 — nothing further to do here: the node joins via
            // ClusterJoin → add_learner(), reconcile_pending_replacements()
            // notices, and a later cycle promotes it.
        }
    } catch (const std::exception& ex) {
        _logger.error("provision_node failed", {
                                                   {"group", group},
                                                   {"error", ex.what()},
                                               });
        // Req 14.6 — clear the pending slot on failure, and end the pass:
        // the next assessment retries.
        std::lock_guard<std::mutex> lock(_mutex);
        if (_quorum_epoch != epoch) {
            return false;
        }
        auto& cnt = _pending_provisions[covers];
        if (cnt > 0) {
            --cnt;
        }
        return false;
    }

    if (duplicate) {
        // Best effort, as for an abandoned replacement.  decommission_node()
        // is keyed by node id, so this relies on the clashing member's own
        // resource being gone, which is how a manager that allocates
        // max(listed id) + 1 comes to reuse the id in the first place.  If
        // the new node manages to send a ClusterJoin before it goes,
        // handle_cluster_join() refuses to rebind a voter's address to it.
        try {
            _quorum_manager.decommission_node(*duplicate).get();
        } catch (const std::exception& ex) {
            _logger.error(
                "decommission_node failed for a replacement with a duplicate node id; "
                "its infrastructure may need manual cleanup",
                {{"node_id", node_id_to_string(_node_id)},
                 {"new_node_id", node_id_to_string(*duplicate)},
                 {"error", ex.what()}});
        }
    }
    return true;
}

template<raft_types Types> auto node<Types>::reconcile_pending_replacements() -> void {
    std::vector<node_id_type> to_remove;
    std::vector<node_id_type> to_decommission;
    std::uint64_t epoch = 0;
    {
        std::lock_guard<std::mutex> lock(_mutex);
        if (!_quorum_check_active || _pending_replacements.empty()) {
            return;
        }
        epoch = _quorum_epoch;

        const auto& voters = _configuration.nodes();
        const auto& learners = _configuration.learners();
        auto is_voter = [&](const node_id_type& id) {
            return std::find(voters.begin(), voters.end(), id) != voters.end();
        };
        auto is_learner_id = [&](const node_id_type& id) {
            return std::find(learners.begin(), learners.end(), id) != learners.end();
        };
        // A membership change is settled when no joint configuration is
        // pending and the synchronizer has nothing in flight.
        bool settled = !_configuration.is_joint_consensus() && !membership_change_in_progress();

        for (auto it = _pending_replacements.begin(); it != _pending_replacements.end();) {
            const auto& new_id = it->first;
            auto& rec = it->second;

            // Req 14.5 — the provisioned node joined: its slot is no longer
            // pending, so the next assessment can promote it.
            if (!rec.joined && (is_voter(new_id) || is_learner_id(new_id))) {
                rec.joined = true;
                auto& cnt = _pending_provisions[rec.covers];
                if (cnt > 0) {
                    --cnt;
                }
                _logger.info("Provisioned node joined the configuration",
                             {{"node_id", node_id_to_string(_node_id)},
                              {"new_node_id", node_id_to_string(new_id)},
                              {"group", rec.group}});
            }
            if (!rec.joined) {
                ++it;
                continue;
            }

            if (!rec.replacing) {
                // Nothing to remove: done once the node is a settled voter.
                if (is_voter(new_id) && settled) {
                    it = _pending_replacements.erase(it);
                } else {
                    ++it;
                }
                continue;
            }

            const auto replaced = *rec.replacing;
            if (rec.removal_requested) {
                if (rec.removal_failed->exchange(false)) {
                    // Req 15.1 — retry below on this or a later tick.
                    rec.removal_requested = false;
                } else {
                    if (settled && !is_voter(replaced)) {
                        // Req 15.2 — remove_server(replaced) has committed.
                        to_decommission.push_back(replaced);
                        it = _pending_replacements.erase(it);
                    } else {
                        ++it;
                    }
                    continue;
                }
            }

            if (!is_voter(replaced)) {
                // Removed by someone else (an operator, or a ClusterLeave)
                // before this flow got to it.  Not ours to decommission
                // (Req 15.5).
                _logger.info("Replaced node already left the configuration",
                             {{"node_id", node_id_to_string(_node_id)},
                              {"replaced", node_id_to_string(replaced)}});
                it = _pending_replacements.erase(it);
                continue;
            }

            // Req 15.1 / 15.3 — remove the failed node once its replacement
            // is a committed voter, and before it is decommissioned.
            if (is_voter(new_id) && settled) {
                rec.removal_requested = true;
                to_remove.push_back(replaced);
            }
            ++it;
        }
    }

    for (const auto& replaced : to_remove) {
        std::shared_ptr<std::atomic<bool>> failed;
        {
            std::lock_guard<std::mutex> lock(_mutex);
            if (_quorum_epoch != epoch) {
                return;
            }
            for (auto& [id, rec] : _pending_replacements) {
                if (rec.replacing == replaced) {
                    failed = rec.removal_failed;
                    break;
                }
            }
        }
        _logger.info(
            "Removing replaced node from the configuration",
            {{"node_id", node_id_to_string(_node_id)}, {"replaced", node_id_to_string(replaced)}});
        // remove_server() commits through the heartbeats this very thread
        // sends, so it cannot be waited on here; its continuation only flags
        // a failure for the next tick to retry.
        remove_server(replaced)
            .thenTry([failed](auto try_result) {
                if (try_result.hasException() && failed) {
                    failed->store(true);
                }
                return std::vector<std::byte>{};
            })
            .detach();
    }

    for (const auto& replaced : to_decommission) {
        // Req 15.4 — a failed decommission is logged only; the configuration
        // change has committed and is never reversed.
        try {
            _quorum_manager.decommission_node(replaced).get();
            _logger.info("Decommissioned replaced node",
                         {{"node_id", node_id_to_string(_node_id)},
                          {"replaced", node_id_to_string(replaced)}});
        } catch (const std::exception& ex) {
            _logger.error(
                "decommission_node failed; the node is out of the configuration but "
                "its infrastructure may need manual cleanup",
                {{"node_id", node_id_to_string(_node_id)},
                 {"replaced", node_id_to_string(replaced)},
                 {"error", ex.what()}});
        }
    }
}

template<raft_types Types>
auto node<Types>::note_peer_rpc_failure(const node_id_type& peer) -> void {
    if (!_quorum_check_active) {
        return;
    }
    // Fire once per outage, when the count reaches the threshold: a peer that
    // stays down is then covered by the interval timer instead of forcing an
    // assessment on every failed RPC.
    auto& count = _heartbeat_failure_counts[peer];
    ++count;
    if (count == _config.quorum_heartbeat_failure_threshold()) {
        _quorum_immediate_check = true;
    }
}

template<raft_types Types>
auto node<Types>::note_peer_rpc_success(const node_id_type& peer) -> void {
    _heartbeat_failure_counts.erase(peer);
    note_peer_contact(peer);
}

template<raft_types Types> auto node<Types>::note_peer_contact(const node_id_type& peer) -> void {
    if (_quorum_check_active) {
        _peer_last_contact[peer] = std::chrono::steady_clock::now();
    }
}

template<raft_types Types> auto node<Types>::leader_has_recent_quorum_contact() const -> bool {
    const auto now = std::chrono::steady_clock::now();
    std::size_t voters = 0;
    std::size_t in_touch = 0;
    for (const auto& nid : _configuration.nodes()) {
        ++voters;
        if (nid == _node_id) {
            ++in_touch;
            continue;
        }
        auto it = _peer_last_contact.find(nid);
        if (it != _peer_last_contact.end() && now - it->second < _election_timeout) {
            ++in_touch;
        }
    }
    return in_touch >= voters / 2 + 1;
}

template<raft_types Types> auto node<Types>::read_lease_enabled() const -> bool {
    if constexpr (requires { _config.read_lease(); }) {
        return _config.read_lease();
    } else {
        return false;
    }
}

template<raft_types Types>
auto node<Types>::read_lease_duration() const -> std::chrono::milliseconds {
    auto drift = std::chrono::milliseconds{0};
    if constexpr (requires { _config.clock_drift_bound(); }) {
        drift = _config.clock_drift_bound();
    }
    return _config.election_timeout_min() - drift;
}

template<raft_types Types>
auto node<Types>::note_lease_ack(const node_id_type& peer, term_id_type sent_term,
                                 std::chrono::steady_clock::time_point sent_at) -> void {
    // Only an answer at this term to a request of this term is a promise: a
    // follower answers a stale-term request with its own (possibly equal,
    // newer) term without resetting its election timer.
    if (!read_lease_enabled() || _state != kythira::server_state::leader ||
        sent_term != _current_term) {
        return;
    }
    auto [it, inserted] = _lease_ack_sent.try_emplace(peer, sent_at);
    if (!inserted && it->second < sent_at) {
        it->second = sent_at;
    }
}

template<raft_types Types>
auto node<Types>::lease_expiry_locked() const
    -> std::optional<std::chrono::steady_clock::time_point> {
    if (!read_lease_enabled() || _state != kythira::server_state::leader || _lease_forfeited ||
        _transfer_target.has_value()) {
        return std::nullopt;
    }
    // A voting set's lease runs from the send time its majority-th newest
    // acknowledgement shares: at least a majority of that set promised
    // not to vote for anyone else until election_timeout_min after it.
    // This leader counts as acknowledging now (it votes for itself only).
    const auto now = std::chrono::steady_clock::now();
    const auto set_start = [&](const std::vector<node_id_type>& voters)
        -> std::optional<std::chrono::steady_clock::time_point> {
        if (voters.empty()) {
            return std::nullopt;
        }
        std::vector<std::chrono::steady_clock::time_point> acks;
        acks.reserve(voters.size());
        for (const auto& nid : voters) {
            if (nid == _node_id) {
                acks.push_back(now);
            } else if (auto it = _lease_ack_sent.find(nid); it != _lease_ack_sent.end()) {
                acks.push_back(it->second);
            }
        }
        const auto majority = voters.size() / 2 + 1;
        if (acks.size() < majority) {
            return std::nullopt;
        }
        std::ranges::sort(acks, std::greater<>{});
        return acks[majority - 1];
    };
    auto start = set_start(_configuration.nodes());
    if (!start) {
        return std::nullopt;
    }
    if (_configuration.is_joint_consensus() && _configuration.old_nodes()) {
        const auto old_start = set_start(*_configuration.old_nodes());
        if (!old_start) {
            return std::nullopt;
        }
        start = std::min(*start, *old_start);
    }
    return *start + read_lease_duration();
}

template<raft_types Types>
auto node<Types>::vote_held_by_lease_promise(const request_vote_request_type& request) const
    -> bool {
    if (!read_lease_enabled()) {
        return false;
    }
    if constexpr (requires { request.leadership_transfer(); }) {
        // The leader that sent TimeoutNow gave its lease up first.
        if (request.leadership_transfer()) {
            return false;
        }
    }
    const auto now = std::chrono::steady_clock::now();
    const auto hold = _config.election_timeout_min();
    if (now - _started_at < hold) {
        return true;
    }
    return _last_leader_contact.has_value() && now - *_last_leader_contact < hold;
}

template<raft_types Types> auto node<Types>::holds_read_lease() const -> bool {
    std::lock_guard<std::mutex> lock(_mutex);
    const auto expiry = lease_expiry_locked();
    return expiry.has_value() && std::chrono::steady_clock::now() < *expiry;
}

template<raft_types Types>
auto node<Types>::apply_peer_liveness(quorum_health<node_id_type, placement_group_id_type>& health)
    -> void {
    const auto window = _config.quorum_peer_dead_after();
    if (window <= std::chrono::milliseconds{0}) {
        return;
    }
    const auto now = std::chrono::steady_clock::now();
    bool demoted = false;
    for (const auto& nid : _configuration.nodes()) {
        if (nid == _node_id) {
            continue;  // the leader is evidently running
        }
        // A voter with no record yet joined after this leader took over: its
        // window starts now.
        auto [it, inserted] = _peer_last_contact.try_emplace(nid, now);
        if (inserted || now - it->second < window) {
            continue;
        }
        if (std::find(health.unreachable_nodes.begin(), health.unreachable_nodes.end(), nid) !=
            health.unreachable_nodes.end()) {
            continue;  // the quorum manager already counts it unreachable
        }
        _logger.warning(
            "Voter has not answered within quorum_peer_dead_after; counting it "
            "unreachable although its infrastructure reports running",
            {{"node_id", node_id_to_string(_node_id)},
             {"peer", node_id_to_string(nid)},
             {"silent_ms",
              std::to_string(std::chrono::duration_cast<std::chrono::milliseconds>(now - it->second)
                                 .count())}});
        health.unreachable_nodes.push_back(nid);
        if (health.live_node_count > 0) {
            --health.live_node_count;
        }
        const auto group = placement_of(nid);
        auto git = std::find_if(health.groups.begin(), health.groups.end(),
                                [&](const auto& g) { return g.group_id == group; });
        if (git != health.groups.end()) {
            git->unreachable_nodes.push_back(nid);
            if (git->live_count > 0) {
                --git->live_count;
            }
        }
        demoted = true;
    }
    if (!demoted) {
        return;
    }
    // Only ever worsen the manager's status: at least one voter is now down,
    // so the cluster is degraded at best.
    const auto live = health.live_node_count;
    const auto total = health.total_node_count;
    const auto majority = total / 2 + 1;
    auto status = quorum_status::degraded;
    if (live < majority) {
        status = quorum_status::lost;
    } else if (live == majority) {
        status = quorum_status::critical;
    }
    if (static_cast<int>(status) > static_cast<int>(health.status)) {
        health.status = status;
    }
}

// start_quorum_loop — called from become_leader() while _mutex is held.
// Initialises quorum loop state so that check_heartbeat_timeout() begins
// scheduling periodic assessments.
template<raft_types Types> auto node<Types>::start_quorum_loop() -> void {
    _quorum_check_active = true;
    // The first check_heartbeat_timeout() assesses immediately.  This must be
    // the explicit flag: steady_clock counts from boot on Linux, so a default
    // time point is not reliably a full quorum_check_interval in the past.
    _quorum_immediate_check = true;
    ++_quorum_epoch;
    _last_quorum_check = std::chrono::steady_clock::time_point{};
    // Req 13.7 — every voter gets a full quorum_peer_dead_after window under
    // this leader before it can be judged dead.
    _peer_last_contact.clear();
    const auto now = std::chrono::steady_clock::now();
    for (const auto& nid : _configuration.nodes()) {
        _peer_last_contact[nid] = now;
    }
}

// stop_quorum_loop — called from become_follower/candidate while _mutex is held.
// Req 14.7 — pending provisions and replacement records are leader-local and
// are dropped here; a provision_node call still in flight sees the epoch bump
// and discards its result.
template<raft_types Types> auto node<Types>::stop_quorum_loop() -> void {
    _quorum_check_active = false;
    _quorum_immediate_check = false;
    ++_quorum_epoch;
    _pending_provisions.clear();
    _pending_replacements.clear();
    _heartbeat_failure_counts.clear();
    _peer_last_contact.clear();
}

template<raft_types Types>

auto node<Types>::get_node_id() const -> node_id_type {
    return _node_id;
}

template<raft_types Types>

auto node<Types>::get_current_term() const -> term_id_type {
    std::lock_guard<std::mutex> lock(_mutex);
    return _current_term;
}

template<raft_types Types>

auto node<Types>::get_state() const -> kythira::server_state {
    std::lock_guard<std::mutex> lock(_mutex);
    return _state;
}

template<raft_types Types>

auto node<Types>::is_leader() const -> bool {
    std::lock_guard<std::mutex> lock(_mutex);
    return _state == kythira::server_state::leader;
}

template<raft_types Types> auto node<Types>::known_leader() const -> std::optional<node_id_type> {
    std::lock_guard<std::mutex> lock(_mutex);
    return _known_leader;
}

template<raft_types Types>

auto node<Types>::debug_state() const noexcept -> debug_snapshot {
    std::lock_guard<std::mutex> lock(_mutex);
    return debug_snapshot{
        .current_term = _current_term,
        .commit_index = _commit_index,
        .last_applied = _last_applied,
        .is_leader = (_state == kythira::server_state::leader),
        .log = std::span<const log_entry_type>(_log),
    };
}

template<raft_types Types>

auto node<Types>::is_running() const noexcept -> bool {
    return _running.load(std::memory_order_acquire);
}

template<raft_types Types>

auto node<Types>::randomize_election_timeout() -> void {
    // Randomize election timeout between min and max to prevent split votes
    std::uniform_int_distribution<std::chrono::milliseconds::rep> dist(
        _config.election_timeout_min().count(), _config.election_timeout_max().count());
    _election_timeout = std::chrono::milliseconds{dist(_rng)};
}

// Stub implementations for methods to be implemented in later tasks
template<raft_types Types>
auto node<Types>::submit_command(const std::vector<std::byte>& command,
                                 std::chrono::milliseconds timeout) -> future_type {
    std::unique_lock<std::mutex> lock(_mutex);

    // Only leaders can accept client commands
    if (_state != kythira::server_state::leader) {
        _logger.debug(
            "Rejected command submission: not leader",
            {{"node_id", node_id_to_string(_node_id)},
             {"state", _state == kythira::server_state::follower ? "follower" : "candidate"}});

        // Emit command rejection metric
        _metrics.set_metric_name("command_rejected");
        _metrics.add_dimension("node_id", node_id_to_string(_node_id));
        _metrics.add_dimension("reason", "not_leader");
        _metrics.add_one();
        _metrics.emit();

        // Return a failed future
        promise_type promise;
        auto future = promise.getFuture();
        promise.setException(std::make_exception_ptr(std::runtime_error("Not leader")));
        return future;
    }

    // A leader whose campaigning is suppressed is only handing over
    // (set_campaign_suppressed()); each command would move the target's goal.
    if (_campaign_suppressed) {
        _logger.debug("Rejected command submission: campaigning is suppressed",
                      {{"node_id", node_id_to_string(_node_id)}});
        _metrics.set_metric_name("command_rejected");
        _metrics.add_dimension("node_id", node_id_to_string(_node_id));
        _metrics.add_dimension("reason", "campaign_suppressed");
        _metrics.add_one();
        _metrics.emit();

        promise_type promise;
        auto future = promise.getFuture();
        promise.setException(std::make_exception_ptr(kythira::leader_transfer_exception(
            "campaigning is suppressed; retry against the new leader")));
        return future;
    }

    // Ongaro §3.10: a leader transferring leadership stops accepting new client
    // commands. Not politeness — necessity. The transfer waits for the target's
    // match index to reach this leader's last log index, and every command
    // accepted here moves that target further away. Without the block, a
    // steadily-written shard can never transfer at all.
    // The block also covers the gap after an accepted TimeoutNow; see
    // _handed_over_until.
    if (_transfer_target.has_value() || (_handed_over_term == _current_term &&
                                         std::chrono::steady_clock::now() < _handed_over_until)) {
        _logger.debug("Rejected command submission: leadership transfer in flight",
                      {{"node_id", node_id_to_string(_node_id)},
                       {"target", _transfer_target ? node_id_to_string(*_transfer_target)
                                                   : std::string{"(handed over)"}}});
        _metrics.set_metric_name("command_rejected");
        _metrics.add_dimension("node_id", node_id_to_string(_node_id));
        _metrics.add_dimension("reason", "leadership_transfer");
        _metrics.add_one();
        _metrics.emit();

        promise_type promise;
        auto future = promise.getFuture();
        promise.setException(std::make_exception_ptr(kythira::leader_transfer_exception(
            "leadership transfer in flight; retry against the new leader")));
        return future;
    }

    if (auto refused = refuse_behind_inherited_admin_entry_locked()) {
        return std::move(*refused);
    }

    auto submission_start = std::chrono::steady_clock::now();

    _logger.info("Received client command", {{"node_id", node_id_to_string(_node_id)},
                                             {"term", std::to_string(_current_term)},
                                             {"command_size", std::to_string(command.size())}});

    // Emit command received metric
    _metrics.set_metric_name("command_received");
    _metrics.add_dimension("node_id", node_id_to_string(_node_id));
    _metrics.add_dimension("term", std::to_string(_current_term));
    _metrics.add_one();
    _metrics.emit();

    // Step 1: Append command to leader's log
    log_entry_type entry{
        ._term = _current_term, ._index = get_last_log_index() + 1, ._command = command};

    pending_barrier pending;
    try {
        persist_append(entry, pending);
        _log.push_back(entry);

        _logger.debug("Appended command to log", {{"node_id", node_id_to_string(_node_id)},
                                                  {"log_index", std::to_string(entry._index)},
                                                  {"term", std::to_string(entry._term)}});

        // Emit log append metric
        _metrics.set_metric_name("log_entry_appended");
        _metrics.add_dimension("node_id", node_id_to_string(_node_id));
        _metrics.add_dimension("log_index", std::to_string(entry._index));
        _metrics.add_one();
        _metrics.emit();

    } catch (const std::exception& e) {
        _logger.error("Failed to append command to log",
                      {{"node_id", node_id_to_string(_node_id)}, {"error", e.what()}});

        // Emit log append failure metric
        _metrics.set_metric_name("log_append_failed");
        _metrics.add_dimension("node_id", node_id_to_string(_node_id));
        _metrics.add_one();
        _metrics.emit();

        // Return failed future
        promise_type promise;
        auto future = promise.getFuture();
        promise.setException(std::current_exception());
        return future;
    }

    // Step 2: Register operation with CommitWaiter BEFORE replication
    promise_type promise;
    auto future = promise.getFuture();

    auto entry_index = entry._index;
    auto node_id = _node_id;
    auto& logger = _logger;
    auto& metrics = _metrics;

    // Create shared promise that can be captured by both callbacks
    auto shared_promise = std::make_shared<promise_type>(std::move(promise));

    _commit_waiter.register_operation(
        entry_index,
        // Fulfill callback - called when entry is committed and applied
        [shared_promise, entry_index, node_id, &logger, &metrics,
         submission_start](std::vector<std::byte> result) mutable {
            auto latency = std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - submission_start);

            logger.info("Command committed and applied",
                        {{"node_id", node_id_to_string(node_id)},
                         {"log_index", std::to_string(entry_index)},
                         {"latency_ms", std::to_string(latency.count())}});

            // Emit command completion metric
            metrics.set_metric_name("command_completed");
            metrics.add_dimension("node_id", node_id_to_string(node_id));
            metrics.add_dimension("log_index", std::to_string(entry_index));
            metrics.add_one();
            metrics.emit();

            // Emit command latency metric
            metrics.set_metric_name("command_latency");
            metrics.add_dimension("node_id", node_id_to_string(node_id));
            metrics.add_duration(latency);
            metrics.emit();

            shared_promise->setValue(std::move(result));
        },
        // Reject callback - called on timeout or leadership loss
        [shared_promise, entry_index, node_id, &logger, &metrics](std::exception_ptr ex) mutable {
            try {
                std::rethrow_exception(ex);
            } catch (const kythira::commit_timeout_exception<log_index_type>& e) {
                logger.warning("Command timed out waiting for commit",
                               {{"node_id", node_id_to_string(node_id)},
                                {"log_index", std::to_string(entry_index)},
                                {"timeout_ms", std::to_string(e.get_timeout().count())}});

                // Emit timeout metric
                metrics.set_metric_name("command_timeout");
                metrics.add_dimension("node_id", node_id_to_string(node_id));
                metrics.add_dimension("log_index", std::to_string(entry_index));
                metrics.add_one();
                metrics.emit();

            } catch (const kythira::leadership_lost_exception<term_id_type>& e) {
                logger.warning("Command cancelled due to leadership loss",
                               {{"node_id", node_id_to_string(node_id)},
                                {"log_index", std::to_string(entry_index)},
                                {"old_term", std::to_string(e.get_old_term())},
                                {"new_term", std::to_string(e.get_new_term())}});

                // Emit leadership loss metric
                metrics.set_metric_name("command_leadership_lost");
                metrics.add_dimension("node_id", node_id_to_string(node_id));
                metrics.add_dimension("log_index", std::to_string(entry_index));
                metrics.add_one();
                metrics.emit();

            } catch (const std::exception& e) {
                logger.warning("Command cancelled", {{"node_id", node_id_to_string(node_id)},
                                                     {"log_index", std::to_string(entry_index)},
                                                     {"error", e.what()}});

                // Emit cancellation metric
                metrics.set_metric_name("command_cancelled");
                metrics.add_dimension("node_id", node_id_to_string(node_id));
                metrics.add_dimension("log_index", std::to_string(entry_index));
                metrics.add_one();
                metrics.emit();
            }

            shared_promise->setException(ex);
        },
        timeout > std::chrono::milliseconds{0} ? std::optional{timeout} : std::nullopt);

    _logger.debug("Registered operation with CommitWaiter",
                  {{"node_id", node_id_to_string(_node_id)},
                   {"log_index", std::to_string(entry_index)},
                   {"timeout_ms", std::to_string(timeout.count())}});

    // Step 3: the durability barrier, before this entry counts toward anything
    // (`.kiro/specs/durable-append-barrier/` Requirement 1.1).
    //
    // Release lock first — replicate_to_followers() acquires _mutex itself for each I/O phase,
    // and the barrier must be waited for with the lock down or no two concurrent submissions
    // can ever join the same fsync (Requirement 3.2). This is the call site group commit
    // exists for: N clients submitting at once each leave their bytes with the engine and
    // then queue behind one barrier.
    lock.unlock();
    if (!settle_barrier(pending)) {
        // Requirement 1.5: the append is not advertised — `_durable_log_index`
        // was not advanced, so advance_commit_index() withholds this leader's
        // own acknowledgement — and the failure reaches the caller rather than
        // being logged and forgotten.
        _commit_waiter.cancel_operations_for_index(
            entry_index, "durability barrier failed; entry is not durable");
        return future;
    }
    replicate_to_followers();

    // Emit replication trigger metric
    _metrics.set_metric_name("replication_triggered");
    _metrics.add_dimension("node_id", node_id_to_string(_node_id));
    _metrics.add_dimension("log_index", std::to_string(entry_index));
    _metrics.add_one();
    _metrics.emit();

    // Step 4: Return future that completes when entry is committed AND applied
    // The future will be fulfilled by CommitWaiter when apply_committed_entries
    // calls notify_committed_and_applied
    return future;
}

// ─────────────────────────────────────────────────────────────────────────────
// Administration entries (multi-Raft, `.kiro/specs/multi-raft/` §5.1)
// ─────────────────────────────────────────────────────────────────────────────

template<raft_types Types>
auto node<Types>::set_admin_entry_handler(admin_entry_handler_type handler) -> void {
    std::lock_guard<std::mutex> lock(_mutex);
    _admin_entry_handler = std::move(handler);
}

template<raft_types Types>
auto node<Types>::log_entries_between(log_index_type from, log_index_type to) const
    -> std::vector<log_entry_type> {
    std::lock_guard<std::mutex> lock(_mutex);
    std::vector<log_entry_type> out;
    if (to < from) {
        return out;
    }
    out.reserve(static_cast<std::size_t>(to - from) + 1);
    for (const auto& entry : _log) {
        if (entry.index() >= from && entry.index() <= to) {
            out.push_back(entry);
        }
    }
    std::sort(out.begin(), out.end(), [](const log_entry_type& a, const log_entry_type& b) {
        return a.index() < b.index();
    });
    return out;
}

template<raft_types Types> auto node<Types>::last_applied_index() const -> log_index_type {
    std::lock_guard<std::mutex> lock(_mutex);
    return _last_applied;
}

template<raft_types Types> auto node<Types>::progress() const -> log_progress {
    log_progress p;
    {
        std::lock_guard<std::mutex> lock(_mutex);
        p._last_log = get_last_log_index();
        p._commit = _commit_index;
        p._applied = _last_applied;
        p._leader = _state == kythira::server_state::leader;
        p._slowest_match = p._last_log;
        if (p._leader) {
            for (const auto& [peer, match] : _match_index) {
                if (peer != _node_id && match < p._slowest_match) {
                    p._slowest_match = match;
                }
            }
        }
    }
    // The waiter has its own lock; taking it outside the node's keeps the
    // two from nesting.
    p._pending_commands = _commit_waiter.get_pending_count();
    return p;
}

template<raft_types Types>
auto node<Types>::last_caught_up() const -> std::optional<std::chrono::steady_clock::time_point> {
    std::lock_guard<std::mutex> lock(_mutex);
    return _last_caught_up;
}

template<raft_types Types>
auto node<Types>::match_index_of(const node_id_type& node) const -> std::optional<log_index_type> {
    std::lock_guard<std::mutex> lock(_mutex);
    if (_state != kythira::server_state::leader) {
        // Only a leader tracks match indices; a follower's map is stale
        // leftovers from a term it no longer leads, and returning those would
        // let a merge coordinator compute min_index from fiction.
        return std::nullopt;
    }
    if (node == _node_id) {
        // The leader holds everything in its own log by definition, and it is
        // not in `_match_index`.
        return get_last_log_index();
    }
    auto it = _match_index.find(node);
    return it == _match_index.end() ? std::nullopt : std::optional{it->second};
}

template<raft_types Types> auto node<Types>::last_log_index() const -> log_index_type {
    std::lock_guard<std::mutex> lock(_mutex);
    return get_last_log_index();
}

template<raft_types Types>
auto node<Types>::set_campaign_requires_log_entries(bool required) -> void {
    std::lock_guard<std::mutex> lock(_mutex);
    _campaign_requires_log_entries = required;
}

template<raft_types Types> auto node<Types>::set_campaign_suppressed(bool suppressed) -> void {
    std::lock_guard<std::mutex> lock(_mutex);
    _campaign_suppressed = suppressed;
    if (!suppressed) {
        return;
    }
    _timeout_now_pending = false;
    if (_state != kythira::server_state::leader) {
        return;
    }
    if (const auto target = suppressed_handover_target_locked()) {
        // Stepping down now would strand entries only this node and the
        // witness hold; drive_suppressed_handover() hands over instead.
        _logger.info("Campaigning is suppressed: leading on until a data member has every entry",
                     {{"node_id", node_id_to_string(_node_id)},
                      {"term", std::to_string(_current_term)},
                      {"target", node_id_to_string(*target)}});
        return;
    }
    _logger.info(
        "Stepping down: campaigning is suppressed",
        {{"node_id", node_id_to_string(_node_id)}, {"term", std::to_string(_current_term)}});
    become_follower(_current_term);
}

template<raft_types Types>
auto node<Types>::suppressed_handover_target_locked() const -> std::optional<node_id_type> {
    const auto last = get_last_log_index();
    std::optional<node_id_type> best;
    log_index_type best_match{0};
    for (const auto& id : voters_of(_configuration)) {
        if (id == _node_id || is_witness_locked(id)) {
            continue;
        }
        if (holds_index(id, last)) {
            return std::nullopt;  // it can win on its own timer
        }
        const auto it = _match_index.find(id);
        const auto matched = it == _match_index.end() ? log_index_type{0} : it->second;
        if (!best || matched > best_match) {
            best = id;
            best_match = matched;
        }
    }
    return best;  // nothing when no voter can campaign: no one to wait for
}

template<raft_types Types> auto node<Types>::drive_suppressed_handover() -> void {
    node_id_type target{};
    std::chrono::milliseconds timeout{};
    {
        std::lock_guard<std::mutex> lock(_mutex);
        if (!_campaign_suppressed || _state != kythira::server_state::leader ||
            _transfer_target.has_value()) {
            return;
        }
        const auto chosen = suppressed_handover_target_locked();
        if (!chosen) {
            _logger.info("Stepping down: campaigning is suppressed and a data member has caught up",
                         {{"node_id", node_id_to_string(_node_id)},
                          {"term", std::to_string(_current_term)}});
            become_follower(_current_term);
            return;
        }
        target = *chosen;
        // Long enough to catch up a few heartbeats' worth and for the
        // target's election; a transfer that runs out is simply restarted
        // on a later tick.
        timeout = 2 * _config.election_timeout_max();
    }
    transfer_leadership(target, timeout)
        .thenTry([](auto&&) { return std::vector<std::byte>{}; })
        .detach();
}

template<raft_types Types> auto node<Types>::hold_lagging(node_id_type id, bool held) -> void {
    std::lock_guard<std::mutex> lock(_mutex);
    const auto it = std::ranges::find(_held_lagging, id);
    if (held && it == _held_lagging.end()) {
        _held_lagging.push_back(id);
    } else if (!held && it != _held_lagging.end()) {
        _held_lagging.erase(it);
    }
}

template<raft_types Types>
auto node<Types>::set_append_ack_observer(append_ack_observer observer) -> void {
    std::lock_guard<std::mutex> lock(_mutex);
    _append_ack_observer = std::move(observer);
}

template<raft_types Types> auto node<Types>::campaign_suppressed() const -> bool {
    std::lock_guard<std::mutex> lock(_mutex);
    return _campaign_suppressed;
}

template<raft_types Types> auto node<Types>::log_bounds() const -> log_bounds_view {
    std::lock_guard<std::mutex> lock(_mutex);
    return log_bounds_view{.last_log_index = get_last_log_index(),
                           .last_log_term = get_last_log_term(),
                           .snapshot_index = _snapshot_index};
}

template<raft_types Types>
auto node<Types>::leadership_history() const -> std::vector<leadership_record> {
    std::lock_guard<std::mutex> lock(_mutex);
    return {_leadership_history.begin(), _leadership_history.end()};
}

template<raft_types Types> auto node<Types>::current_membership() const -> membership_view {
    std::lock_guard<std::mutex> lock(_mutex);
    const bool joint = _configuration.is_joint_consensus();
    return membership_view{.voters = _configuration.nodes(),
                           .learners = _configuration.learners(),
                           .joint = joint,
                           .old_voters = joint && _configuration.old_nodes()
                                             ? *_configuration.old_nodes()
                                             : std::vector<node_id_type>{}};
}

// ─────────────────────────────────────────────────────────────────────────────
// Leadership transfer (Ongaro's dissertation §3.10)
// ─────────────────────────────────────────────────────────────────────────────

template<raft_types Types>
auto node<Types>::transfer_leadership(node_id_type target, std::chrono::milliseconds timeout)
    -> future_type {
    auto fail = [](const std::string& why) {
        promise_type promise;
        auto future = promise.getFuture();
        promise.setException(std::make_exception_ptr(kythira::leader_transfer_exception(why)));
        return future;
    };

    if constexpr (!network_client_with_timeout_now<network_client_type, node_id_type>) {
        // Refused at run time rather than at compile time: a Types bundle
        // without TimeoutNow is a legitimate configuration, and every other
        // multi-Raft feature works on it. Only the placement driver's
        // `transfer_leader` operator and `scatter` are unavailable, and both
        // are advisory and already know how to be skipped.
        promise_type promise;
        auto future = promise.getFuture();
        promise.setException(std::make_exception_ptr(kythira::leader_transfer_unsupported_exception(
            "transport does not implement TimeoutNow; see network_client_with_timeout_now")));
        return future;
    } else {
        std::unique_lock<std::mutex> lock(_mutex);

        if (_state != kythira::server_state::leader) {
            return fail("not the leader");
        }
        if (target == _node_id) {
            return fail("target is this node; it is already the leader");
        }
        if (!_membership.is_node_in_configuration(target, _configuration)) {
            return fail("target is not in the cluster configuration");
        }
        // A learner cannot win an election, so telling one to campaign would
        // burn a term and change nothing. Requirement 2.1 of
        // `.kiro/specs/non-voting-nodes/` is the same rule from the other side.
        const auto& learners = _configuration.learners();
        if (std::find(learners.begin(), learners.end(), target) != learners.end()) {
            return fail("target is a learner and can never win an election");
        }
        if (is_witness_locked(target)) {
            return fail("target is a witness and never campaigns");
        }
        if (_transfer_target.has_value()) {
            return fail("a leadership transfer to " + node_id_to_string(*_transfer_target) +
                        " is already in flight");
        }

        _transfer_target = target;
        _lease_forfeited = true;  // see _lease_forfeited
        _transfer_deadline = std::chrono::steady_clock::now() + timeout;
        _transfer_promise = std::make_shared<promise_type>();
        _timeout_now_sent = false;
        _transfer_term = _current_term;
        auto future = _transfer_promise->getFuture();

        _logger.info("Leadership transfer requested",
                     {{"node_id", node_id_to_string(_node_id)},
                      {"target", node_id_to_string(target)},
                      {"term", std::to_string(_current_term)},
                      {"timeout_ms", std::to_string(timeout.count())}});
        _metrics.set_metric_name("leader_transfer_requested");
        _metrics.add_dimension("node_id", node_id_to_string(_node_id));
        _metrics.add_dimension("target", node_id_to_string(target));
        _metrics.add_count(1);
        _metrics.emit();

        lock.unlock();
        drive_leader_transfer();
        return future;
    }
}

template<raft_types Types>
auto node<Types>::leadership_transfer_target() const -> std::optional<node_id_type> {
    std::lock_guard<std::mutex> lock(_mutex);
    return _transfer_target;
}

template<raft_types Types>
auto node<Types>::finish_leader_transfer(std::exception_ptr error) -> std::function<void()> {
    auto promise = std::move(_transfer_promise);
    _transfer_promise.reset();
    _transfer_target.reset();
    _timeout_now_sent = false;
    if (!promise) {
        return [] {};
    }
    // Settled by the caller after it drops _mutex. A continuation attached to
    // this future may call straight back into the node — the multi-Raft scatter
    // does exactly that, transferring the next child from the completion of the
    // last — and settling under the lock would deadlock on the first one.
    return [promise, error] {
        if (error) {
            promise->setException(error);
        } else {
            promise->setValue(std::vector<std::byte>{});
        }
    };
}

template<raft_types Types> auto node<Types>::drive_leader_transfer() -> void {
    if constexpr (!network_client_with_timeout_now<network_client_type, node_id_type>) {
        return;
    } else {
        std::unique_lock<std::mutex> lock(_mutex);
        if (!_transfer_target.has_value()) {
            return;
        }

        const auto target = *_transfer_target;

        // The deadline is checked FIRST, and before the leadership check,
        // because it is one of only two things that actually know whether the
        // transfer succeeded. The other is the TimeoutNow response.
        if (std::chrono::steady_clock::now() >= _transfer_deadline) {
            _logger.warning("Leadership transfer timed out",
                            {{"node_id", node_id_to_string(_node_id)},
                             {"target", node_id_to_string(target)},
                             {"timeout_now_sent", _timeout_now_sent ? "true" : "false"}});
            _metrics.set_metric_name("leader_transfer_timed_out");
            _metrics.add_dimension("node_id", node_id_to_string(_node_id));
            _metrics.add_dimension("target", node_id_to_string(target));
            _metrics.add_count(1);
            _metrics.emit();
            auto settle = finish_leader_transfer(std::make_exception_ptr(
                kythira::leader_transfer_exception("leadership transfer deadline elapsed")));
            lock.unlock();
            settle();
            return;
        }

        if (_state != kythira::server_state::leader && _known_leader == target &&
            _known_leader_term == _current_term && _current_term > _transfer_term) {
            // The target itself is now leading, in a term after the one this
            // node led when the transfer was asked for: it sent this node a
            // valid AppendEntries as leader of the current term. That is the
            // transfer's goal, met, whether it won on our TimeoutNow or on its
            // own election timer after something else deposed us first (a
            // fresh leader can lose to a pre-vote already in flight when it
            // won, before it ever sends TimeoutNow). Without this the caller
            // waits out its whole deadline and is told the move failed while
            // the target holds leadership.
            _logger.info("Leadership transfer: target is now the leader",
                         {{"node_id", node_id_to_string(_node_id)},
                          {"target", node_id_to_string(target)},
                          {"term", std::to_string(_current_term)},
                          {"timeout_now_sent", _timeout_now_sent ? "true" : "false"}});
            auto settle = finish_leader_transfer(nullptr);
            lock.unlock();
            settle();
            return;
        }

        if (_state != kythira::server_state::leader) {
            // No longer the leader, so there is nothing left to DRIVE: a
            // non-leader can neither send TimeoutNow nor push replication. The
            // transfer is deliberately NOT settled here.
            //
            // Inferring the verdict from leadership state is unsound in both
            // directions, and both races are real rather than theoretical:
            //
            //  * Reporting SUCCESS is wrong when the target is unreachable and
            //    leadership was lost for an unrelated reason — nobody won, and
            //    a placement driver told "done" stops trying while the hotspot
            //    stays.
            //  * Reporting FAILURE is wrong on the ordinary successful path,
            //    where the target accepts, wins, and deposes this node *before*
            //    its TimeoutNow response arrives back here. That ordering is
            //    not an edge case; it is the common one.
            //
            // So the verdict comes only from the two things that know it: the
            // TimeoutNow response, or the caller's deadline above. Until one of
            // them lands the transfer stays pending, bounded by that deadline.
            _logger.debug(
                "Leadership transfer: no longer leader, awaiting the outcome",
                {{"node_id", node_id_to_string(_node_id)}, {"target", node_id_to_string(target)}});
            return;
        }

        if (_timeout_now_sent) {
            // Already invited; nothing to do but wait for the election or the
            // deadline. Sending a second invitation would cost another term.
            return;
        }

        const auto my_last = get_last_log_index();
        auto it = _match_index.find(target);
        const auto matched = it == _match_index.end() ? log_index_type{0} : it->second;

        if (matched < my_last) {
            // Not caught up yet. Push, and come back on the next tick. This is
            // why the leader stops accepting commands for the duration: without
            // that, `my_last` moves every time a client writes and the target
            // never arrives.
            _logger.debug("Leadership transfer waiting for target to catch up",
                          {{"node_id", node_id_to_string(_node_id)},
                           {"target", node_id_to_string(target)},
                           {"match_index", std::to_string(matched)},
                           {"last_log_index", std::to_string(my_last)}});
            lock.unlock();
            send_append_entries_to(target);
            return;
        }

        timeout_now_request_type request{_current_term, _node_id, my_last};
        _timeout_now_sent = true;
        const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(
            _transfer_deadline - std::chrono::steady_clock::now());
        lock.unlock();

        _logger.info("Sending TimeoutNow",
                     {{"node_id", node_id_to_string(_node_id)},
                      {"target", node_id_to_string(target)},
                      {"last_log_index", std::to_string(request.last_log_index())}});

        _network_client.send_timeout_now(target, request, remaining)
            .thenTry([this, target, stop_flag = _stop_flag, scope = _async_scope](auto&& result) {
                // The ticket is what makes this guard load-bearing rather than
                // advisory: while it is held, stop()'s drain cannot return, so
                // `this` cannot be destroyed underneath the body below.
                const auto drain_ticket = scope->enter();
                if (!drain_ticket || stop_flag->load(std::memory_order_acquire)) {
                    return;
                }
                std::unique_lock<std::mutex> inner(_mutex);
                if (!_transfer_target.has_value() || *_transfer_target != target) {
                    return;
                }
                std::exception_ptr error;
                if (result.hasException()) {
                    // A target running a build without TimeoutNow will refuse
                    // every retry the same way, so end the transfer now and
                    // report it as the transport-level gap it is: the
                    // multi-Raft host records `unsupported` for this type,
                    // exactly as for a Types bundle without the concept.
                    try {
                        std::rethrow_exception(result.exception());
                    } catch (const kythira::rpc_not_implemented_exception& e) {
                        _logger.warning("Leadership transfer target does not implement TimeoutNow",
                                        {{"node_id", node_id_to_string(_node_id)},
                                         {"target", node_id_to_string(target)}});
                        auto settle = finish_leader_transfer(std::make_exception_ptr(
                            kythira::leader_transfer_unsupported_exception(e.what())));
                        inner.unlock();
                        settle();
                        return;
                    } catch (...) {
                    }
                    error = std::make_exception_ptr(
                        kythira::leader_transfer_exception("TimeoutNow RPC failed"));
                } else if (!result.value().success()) {
                    error = std::make_exception_ptr(kythira::leader_transfer_exception(
                        "target refused TimeoutNow; it is not caught up or is in a later term"));
                }
                if (error) {
                    // A refusal is TRANSIENT by construction. The target says
                    // no when it is momentarily in a later term (its own
                    // election timer fired) or when its log is briefly behind
                    // what this leader believed — both of which resolve within
                    // an election timeout. Ending the transfer on the first
                    // refusal turns an ordinary race into a failed operation,
                    // and under load that race is not rare.
                    //
                    // So the invitation is retried on the next tick rather than
                    // abandoned. Retrying is cheap: a REFUSED TimeoutNow costs
                    // nothing, because only an ACCEPTED one starts an election.
                    // The deadline the caller supplied is the budget, and
                    // `drive_leader_transfer` gives up when it elapses — which
                    // is also when the command block is released.
                    _timeout_now_sent = false;
                    _logger.debug("TimeoutNow refused; will retry within the deadline",
                                  {{"node_id", node_id_to_string(_node_id)},
                                   {"target", node_id_to_string(target)}});
                    return;
                }
                _logger.info("TimeoutNow accepted; target is campaigning",
                             {{"node_id", node_id_to_string(_node_id)},
                              {"target", node_id_to_string(target)}});
                _handed_over_term = _transfer_term;
                _handed_over_until =
                    std::max(_transfer_deadline,
                             std::chrono::steady_clock::now() + _config.election_timeout_max());
                auto settle = finish_leader_transfer(nullptr);
                inner.unlock();
                settle();
            })
            // detach() rather than a bare discard - see advertise_progress()'s
            // call for why. This is the TimeoutNow response chain, and it is the
            // only thing that reports a transfer SUCCEEDED: without detach(),
            // stdexec_backend never runs it, so an accepted invitation is never
            // observed and every successful handover is reported to the caller as
            // "deadline elapsed" — which is exactly how this was found.
            .detach();
    }
}

template<raft_types Types>
auto node<Types>::handle_timeout_now(const timeout_now_request_type& request)
    -> timeout_now_response_type {
    std::unique_lock<std::mutex> lock(_mutex);

    _logger.debug("Received TimeoutNow RPC",
                  {{"node_id", node_id_to_string(_node_id)},
                   {"from_leader", node_id_to_string(request.leader_id())},
                   {"request_term", std::to_string(request.term())},
                   {"current_term", std::to_string(_current_term)}});

    // A TimeoutNow from a term we have already left is from a leader that has
    // been deposed. Obeying it would hand the cluster back to a decision made
    // in a term that no longer exists.
    if (request.term() < _current_term) {
        return timeout_now_response_type{_current_term, false};
    }
    if (is_learner() || is_witness() || _campaign_suppressed) {
        return timeout_now_response_type{_current_term, false};
    }
    if (request.term() > _current_term) {
        // Through become_follower() rather than by hand: it also stops the
        // quorum loop if this node was the leader, and a TimeoutNow from a
        // higher term means exactly that this node has been superseded.
        become_follower(request.term());
    }

    // The leader's `match_index` is a belief formed from acknowledgements, and
    // it can be ahead of what this replica actually holds — a truncated log
    // after a crash, for instance. Campaigning short would lose an election
    // this node was told it would win, costing the cluster a term for nothing.
    if (get_last_log_index() < request.last_log_index()) {
        _logger.warning("Refusing TimeoutNow: log is behind what the leader believes",
                        {{"node_id", node_id_to_string(_node_id)},
                         {"last_log_index", std::to_string(get_last_log_index())},
                         {"leader_believes", std::to_string(request.last_log_index())}});
        return timeout_now_response_type{_current_term, false};
    }

    _logger.info("Accepting TimeoutNow; campaigning immediately",
                 {{"node_id", node_id_to_string(_node_id)},
                  {"from_leader", node_id_to_string(request.leader_id())},
                  {"term", std::to_string(_current_term)}});
    _metrics.set_metric_name("timeout_now_accepted");
    _metrics.add_dimension("node_id", node_id_to_string(_node_id));
    _metrics.add_count(1);
    _metrics.emit();

    // The campaign is DEFERRED to the next tick rather than run here, and that
    // is a correctness requirement, not tidiness.
    //
    // This function runs inside an RPC handler, on whichever thread the
    // transport dispatches on. Campaigning here would run a whole election —
    // including the outbound RequestVote round — before this response is
    // returned, so the *old leader* would not learn that its invitation was
    // accepted until after the new election finished. On a transport with a
    // bounded handler pool it is worse than slow: the election's own RPCs need
    // the very threads the handlers are sitting on.
    //
    // That is not hypothetical. It is what made `leadership_moves_to_the_named_target`
    // fail under the stdexec backend: leadership moved correctly, the TimeoutNow
    // response arrived after the transfer's deadline, and the transfer reported
    // "deadline elapsed" for a handover that had already succeeded.
    //
    // Every other election in this file starts from the tick thread
    // (`check_election_timeout`). This one now does too — one tick later, which
    // is far inside the election timeout it is bypassing.
    //
    // Note also what the deferred campaign must NOT do: go through
    // `start_pre_vote()`, even on a transport that supports it. Every other
    // follower has heard from the current leader within the last election
    // timeout and would refuse a pre-vote, so a pre-vote round would turn a
    // granted transfer into a guaranteed refusal. `check_election_timeout`
    // honours that by calling become_candidate()+start_election() directly for
    // this path.
    _timeout_now_pending = true;
    const auto term = _current_term;
    lock.unlock();

    return timeout_now_response_type{term, true};
}

template<raft_types Types>
auto node<Types>::propose_admin_entry(entry_type type, std::vector<std::byte> payload,
                                      std::chrono::milliseconds timeout) -> future_type {
    if (!is_admin_entry_type(type)) {
        // Proposing a `normal` entry through this path would append a command
        // that the apply loop then routes AWAY from the state machine — the
        // command would be silently lost.
        promise_type promise;
        auto future = promise.getFuture();
        promise.setException(std::make_exception_ptr(std::invalid_argument(
            "propose_admin_entry: entry type is not an administration type")));
        return future;
    }

    std::unique_lock<std::mutex> lock(_mutex);

    if (_state != kythira::server_state::leader) {
        _logger.debug("Rejected administration entry: not leader",
                      {{"node_id", node_id_to_string(_node_id)},
                       {"entry_type", std::to_string(static_cast<int>(type))}});
        _metrics.set_metric_name("admin_entry_rejected");
        _metrics.add_dimension("node_id", node_id_to_string(_node_id));
        _metrics.add_dimension("reason", "not_leader");
        _metrics.add_one();
        _metrics.emit();

        promise_type promise;
        auto future = promise.getFuture();
        promise.setException(std::make_exception_ptr(std::runtime_error("Not leader")));
        return future;
    }

    log_entry_type entry{._term = _current_term,
                         ._index = get_last_log_index() + 1,
                         ._command = std::move(payload),
                         ._type = type};

    try {
        // Under the lock, like the five configuration sites: an administration
        // entry is proposed at most once per split or merge, so it is not
        // worth breaking a critical section open to let it coalesce.
        persist_and_barrier_locked(entry);
        _log.push_back(entry);
    } catch (const std::exception& e) {
        _logger.error("Failed to append administration entry",
                      {{"node_id", node_id_to_string(_node_id)}, {"error", e.what()}});
        promise_type promise;
        auto future = promise.getFuture();
        promise.setException(std::current_exception());
        return future;
    }

    const auto entry_index = entry._index;

    _logger.info("Proposed administration entry",
                 {{"node_id", node_id_to_string(_node_id)},
                  {"log_index", std::to_string(entry_index)},
                  {"term", std::to_string(_current_term)},
                  {"entry_type", std::to_string(static_cast<int>(type))}});
    _metrics.set_metric_name("admin_entry_proposed");
    _metrics.add_dimension("node_id", node_id_to_string(_node_id));
    _metrics.add_dimension("entry_type", std::to_string(static_cast<int>(type)));
    _metrics.add_one();
    _metrics.emit();

    // Registered BEFORE replication, exactly as submit_command does: a fast
    // majority could otherwise commit and apply the entry before there is
    // anything waiting to be told.
    promise_type promise;
    auto future = promise.getFuture();
    auto shared_promise = std::make_shared<promise_type>(std::move(promise));

    _commit_waiter.register_operation(
        entry_index,
        [shared_promise](std::vector<std::byte> result) mutable {
            shared_promise->setValue(std::move(result));
        },
        [shared_promise](std::exception_ptr ex) mutable { shared_promise->setException(ex); },
        timeout > std::chrono::milliseconds{0} ? std::optional{timeout} : std::nullopt);

    lock.unlock();
    replicate_to_followers();
    return future;
}

template<raft_types Types>
auto node<Types>::submit_command_with_session(client_id_t client_id, serial_number_t serial_number,
                                              const std::vector<std::byte>& command,
                                              std::chrono::milliseconds timeout) -> future_type {
    std::lock_guard<std::mutex> lock(_mutex);

    // Only leaders can accept client commands
    if (_state != kythira::server_state::leader) {
        _logger.debug("Rejected command with session: not leader",
                      {{"node_id", node_id_to_string(_node_id)},
                       {"client_id", std::to_string(client_id)},
                       {"serial_number", std::to_string(serial_number)}});

        promise_type promise;
        auto future = promise.getFuture();
        promise.setException(std::make_exception_ptr(std::runtime_error("Not leader")));
        return future;
    }

    if (auto refused = refuse_behind_inherited_admin_entry_locked()) {
        return std::move(*refused);
    }

    // Check if this is a new client or existing client
    auto session_it = _client_sessions.find(client_id);

    if (session_it == _client_sessions.end()) {
        // New client - must start with serial number 1
        if (serial_number != 1) {
            _logger.warning("Rejected command: new client must start with serial number 1",
                            {{"node_id", node_id_to_string(_node_id)},
                             {"client_id", std::to_string(client_id)},
                             {"serial_number", std::to_string(serial_number)}});

            _metrics.set_metric_name("session_validation_failed");
            _metrics.add_dimension("node_id", node_id_to_string(_node_id));
            _metrics.add_dimension("reason", "invalid_initial_serial");
            _metrics.add_one();
            _metrics.emit();

            promise_type promise;
            auto future = promise.getFuture();
            promise.setException(std::make_exception_ptr(
                std::invalid_argument("New client must start with serial number 1")));
            return future;
        }

        // Create new session for this client
        _client_sessions[client_id] = client_session{};

        _logger.debug("Created new client session", {{"node_id", node_id_to_string(_node_id)},
                                                     {"client_id", std::to_string(client_id)}});
    } else {
        // Existing client - validate serial number
        auto& session = session_it->second;

        if (serial_number <= session.last_serial_number) {
            // Duplicate or old request - return cached response
            _logger.debug("Returning cached response for duplicate/old request",
                          {{"node_id", node_id_to_string(_node_id)},
                           {"client_id", std::to_string(client_id)},
                           {"serial_number", std::to_string(serial_number)},
                           {"last_serial_number", std::to_string(session.last_serial_number)}});

            _metrics.set_metric_name("duplicate_request_detected");
            _metrics.add_dimension("node_id", node_id_to_string(_node_id));
            _metrics.add_one();
            _metrics.emit();

            promise_type promise;
            auto future = promise.getFuture();
            promise.setValue(session.last_response);
            return future;
        }
        if (serial_number > session.last_serial_number + 1) {
            // Skipped serial numbers - reject
            _logger.warning(
                "Rejected command: skipped serial numbers",
                {{"node_id", node_id_to_string(_node_id)},
                 {"client_id", std::to_string(client_id)},
                 {"serial_number", std::to_string(serial_number)},
                 {"expected_serial_number", std::to_string(session.last_serial_number + 1)}});

            _metrics.set_metric_name("session_validation_failed");
            _metrics.add_dimension("node_id", node_id_to_string(_node_id));
            _metrics.add_dimension("reason", "skipped_serial_numbers");
            _metrics.add_one();
            _metrics.emit();

            promise_type promise;
            auto future = promise.getFuture();
            promise.setException(std::make_exception_ptr(std::invalid_argument(
                std::format("Serial numbers must be sequential. Expected {}, got {}",
                            session.last_serial_number + 1, serial_number))));
            return future;
        }

        // serial_number == session.last_serial_number + 1 - valid new request
    }

    // Valid request - submit command and cache response
    _logger.debug("Processing command with session",
                  {{"node_id", node_id_to_string(_node_id)},
                   {"client_id", std::to_string(client_id)},
                   {"serial_number", std::to_string(serial_number)}});

    // Release lock before calling submit_command (which will acquire it again)
    lock.~lock_guard();

    // Submit the command
    auto command_future = submit_command(command, timeout);

    // Create a continuation to cache the response
    auto shared_client_id = client_id;
    auto shared_serial_number = serial_number;
    auto& sessions_ref = _client_sessions;
    auto& mutex_ref = _mutex;
    auto& logger_ref = _logger;
    auto& metrics_ref = _metrics;
    auto node_id = _node_id;

    return command_future.thenValue([shared_client_id, shared_serial_number, &sessions_ref,
                                     &mutex_ref, &logger_ref, &metrics_ref,
                                     node_id](std::vector<std::byte> result) {
        // Cache the response
        std::lock_guard<std::mutex> cache_lock(mutex_ref);

        auto& session = sessions_ref[shared_client_id];
        session.last_serial_number = shared_serial_number;
        session.last_response = result;

        logger_ref.debug("Cached response for client session",
                         {{"node_id", node_id_to_string(node_id)},
                          {"client_id", std::to_string(shared_client_id)},
                          {"serial_number", std::to_string(shared_serial_number)}});

        metrics_ref.set_metric_name("session_response_cached");
        metrics_ref.add_dimension("node_id", node_id_to_string(node_id));
        metrics_ref.add_one();
        metrics_ref.emit();

        return result;
    });
}

template<raft_types Types>
auto node<Types>::serve_read_after_apply(node_id_type node_id,
                                         std::chrono::steady_clock::time_point start_time,
                                         std::size_t heartbeat_responses,
                                         std::chrono::milliseconds timeout,
                                         const char* confirmed_by, bool with_state) -> future_type {
    const char* cluster_type = confirmed_by != nullptr    ? confirmed_by
                               : heartbeat_responses == 0 ? "single_node"
                                                          : "multi_node";

    // Runs under _mutex, either here or from the apply path that fulfils the
    // commit waiter below.
    auto serve = [this, node_id, start_time, heartbeat_responses, cluster_type,
                  with_state]() -> std::vector<std::byte> {
        try {
            // A persistent group's read confirms the read index and returns
            // nothing: its state can be far larger than memory, and callers
            // read through with_state_machine (persistent-state-machine
            // Requirement 5.1).
            // A barrier (read_barrier) returns nothing either: its caller
            // reads through with_state_machine too.
            std::vector<std::byte> state;
            if constexpr (!k_persistent_state) {
                if (with_state) {
                    state = _state_machine.get_state();
                }
            }

            // Nanoseconds, kept at full resolution for the metric. The
            // millisecond cast is for the human-readable log line only:
            // casting first and widening back recorded every sub-millisecond
            // read as exactly zero, which is most of them.
            auto elapsed = std::chrono::duration_cast<std::chrono::nanoseconds>(
                std::chrono::steady_clock::now() - start_time);
            auto duration = std::chrono::duration_cast<std::chrono::milliseconds>(elapsed);

            _logger.info("Read request completed successfully",
                         {{"node_id", node_id_to_string(node_id)},
                          {"state_size", std::to_string(state.size())},
                          {"duration_ms", std::to_string(duration.count())},
                          {"last_applied", std::to_string(_last_applied)},
                          {"heartbeat_responses", std::to_string(heartbeat_responses)}});

            _metrics.set_metric_name("raft_read_request_success");
            _metrics.add_dimension("node_id", node_id_to_string(node_id));
            _metrics.add_dimension("cluster_type", cluster_type);
            _metrics.add_one();
            _metrics.emit();

            _metrics.set_metric_name("raft_read_latency");
            _metrics.add_dimension("node_id", node_id_to_string(node_id));
            _metrics.add_duration(elapsed);
            _metrics.emit();

            return state;
        } catch (const std::exception& e) {
            _logger.error("Failed to get state from state machine",
                          {{"node_id", node_id_to_string(node_id)}, {"error", e.what()}});

            _metrics.set_metric_name("raft_read_request_failed");
            _metrics.add_dimension("node_id", node_id_to_string(node_id));
            _metrics.add_dimension("reason", "state_machine_error");
            _metrics.add_one();
            _metrics.emit();

            throw;
        }
    };

    auto fail = [this, node_id](std::string_view reason, std::exception_ptr ep) {
        _logger.warning("Read request failed before serving state",
                        {{"node_id", node_id_to_string(node_id)}, {"reason", std::string(reason)}});
        _metrics.set_metric_name("raft_read_request_failed");
        _metrics.add_dimension("node_id", node_id_to_string(node_id));
        _metrics.add_dimension("reason", std::string(reason));
        _metrics.add_one();
        _metrics.emit();
        promise_type promise;
        auto future = promise.getFuture();
        promise.setException(std::move(ep));
        return future;
    };

    // Bring the commit index and the state machine up to date first: a
    // single-node leader's no-op otherwise commits only on its next tick, and
    // the apply path works in batches of at most 100 that can trail the
    // commit index.
    advance_commit_index();
    for (auto applied = _last_applied; _last_applied < _commit_index; applied = _last_applied) {
        apply_committed_entries();
        if (_last_applied == applied) {
            break;
        }
    }

    // The read index is the commit index, unless this leader has not yet
    // committed an entry of its own term: then the committed prefix it knows
    // may be short of what an earlier leader committed, and the read must wait
    // for its first entry of this term (the election no-op) instead. Terms
    // never decrease along the log, so that entry is the lowest index above the
    // commit index that still carries the current term.
    log_index_type read_index = _commit_index;
    if (term_at(_commit_index) != std::optional<term_id_type>{_current_term}) {
        read_index = get_last_log_index();
        if (term_at(read_index) != std::optional<term_id_type>{_current_term}) {
            return fail("no_entry_in_term",
                        std::make_exception_ptr(std::runtime_error(
                            "read_state: leader holds no log entry of its own term")));
        }
        while (read_index - 1 > _commit_index &&
               term_at(read_index - 1) == std::optional<term_id_type>{_current_term}) {
            --read_index;
        }
    }

    // The apply loop above made no progress on a committed entry: the state
    // machine failed it (application_failure_policy::halt) or the entry is
    // missing, and nothing will move last_applied past it. Waiting would only
    // run the read into its timeout, so it fails now.
    if (_last_applied < read_index && read_index <= _commit_index) {
        return fail("apply_stalled",
                    std::make_exception_ptr(std::runtime_error(
                        "read_state: the state machine has stopped applying committed entries "
                        "at index " +
                        std::to_string(_last_applied + 1))));
    }

    if (_last_applied >= read_index) {
        promise_type promise;
        auto future = promise.getFuture();
        try {
            promise.setValue(serve());
        } catch (...) {
            promise.setException(std::current_exception());
        }
        return future;
    }

    const auto remaining = timeout - std::chrono::duration_cast<std::chrono::milliseconds>(
                                         std::chrono::steady_clock::now() - start_time);
    if (remaining <= std::chrono::milliseconds{0}) {
        return fail("read_index_timeout",
                    std::make_exception_ptr(
                        kythira::commit_timeout_exception<log_index_type>(read_index, timeout)));
    }

    _logger.debug("Read waiting for the read index to apply",
                  {{"node_id", node_id_to_string(node_id)},
                   {"read_index", std::to_string(read_index)},
                   {"commit_index", std::to_string(_commit_index)},
                   {"last_applied", std::to_string(_last_applied)}});

    // Both callbacks run under _mutex (apply path, tick timeout sweep, or step
    // down), so neither may take it, and the continuation a caller chains on
    // the returned future runs there too, exactly as for submit_command().
    auto shared_promise = std::make_shared<promise_type>();
    auto future = shared_promise->getFuture();
    _commit_waiter.register_operation(
        read_index,
        [shared_promise, serve](std::vector<std::byte>) mutable {
            try {
                shared_promise->setValue(serve());
            } catch (...) {
                shared_promise->setException(std::current_exception());
            }
        },
        [this, node_id, shared_promise](std::exception_ptr ep) mutable {
            _logger.warning("Read request failed waiting for the read index to apply",
                            {{"node_id", node_id_to_string(node_id)}});
            _metrics.set_metric_name("raft_read_request_failed");
            _metrics.add_dimension("node_id", node_id_to_string(node_id));
            _metrics.add_dimension("reason", "read_index_not_applied");
            _metrics.add_one();
            _metrics.emit();
            shared_promise->setException(std::move(ep));
        },
        remaining);
    return future;
}

template<raft_types Types>
auto node<Types>::read_state(std::chrono::milliseconds timeout) -> future_type {
    return linearizable_read(timeout, true);
}

template<raft_types Types>
auto node<Types>::read_barrier(std::chrono::milliseconds timeout) -> future_type {
    return linearizable_read(timeout, false);
}

template<raft_types Types>
auto node<Types>::linearizable_read(std::chrono::milliseconds timeout, bool with_state)
    -> future_type {
    auto start_time = std::chrono::steady_clock::now();

    // Heartbeat parameters gathered under the lock; network I/O happens outside it.
    // Keeping network I/O inside the lock would self-deadlock when the Folly chain
    // resolves synchronously and the thenValue callback below tries to re-acquire _mutex.
    struct heartbeat_params {
        node_id_type follower_id;
        append_entries_request_type request;
    };
    std::vector<heartbeat_params> pending_heartbeats;
    term_id_type current_term{};
    node_id_type node_id{};

    {
        std::lock_guard<std::mutex> lock(_mutex);

        _logger.debug("Received read_state request",
                      {{"node_id", node_id_to_string(_node_id)},
                       {"state", _state == kythira::server_state::leader
                                     ? "leader"
                                     : (_state == kythira::server_state::follower ? "follower"
                                                                                  : "candidate")},
                       {"timeout_ms", std::to_string(timeout.count())}});

        // Emit metrics for read request received
        _metrics.set_metric_name("raft_read_request_received");
        _metrics.add_dimension("node_id", node_id_to_string(_node_id));
        _metrics.add_one();
        _metrics.emit();

        // Only leaders can serve linearizable reads
        if (_state != kythira::server_state::leader) {
            _logger.debug(
                "Rejected read request: not leader",
                {{"node_id", node_id_to_string(_node_id)},
                 {"state", _state == kythira::server_state::follower ? "follower" : "candidate"}});

            _metrics.set_metric_name("raft_read_request_rejected");
            _metrics.add_dimension("node_id", node_id_to_string(_node_id));
            _metrics.add_dimension("reason", "not_leader");
            _metrics.add_one();
            _metrics.emit();

            promise_type promise;
            auto future = promise.getFuture();
            promise.setException(std::make_exception_ptr(
                kythira::leadership_lost_exception(_current_term, _current_term)));
            return future;
        }

        // For single-node cluster, return immediately (no need for heartbeat confirmation)
        if (_configuration.nodes().size() == 1) {
            _logger.debug("Single-node cluster, serving without heartbeat confirmation",
                          {{"node_id", node_id_to_string(_node_id)},
                           {"commit_index", std::to_string(_commit_index)},
                           {"last_applied", std::to_string(_last_applied)}});

            return serve_read_after_apply(_node_id, start_time, 0, timeout, nullptr, with_state);
        }

        // A leader holding a read lease (khold Requirement 8) needs no
        // heartbeat round: until the lease ends, no other leader can have
        // been elected, so this leader's committed prefix is the newest.
        if (const auto expiry = lease_expiry_locked();
            expiry.has_value() && std::chrono::steady_clock::now() < *expiry) {
            _metrics.set_metric_name("raft_read_lease_hit");
            _metrics.add_dimension("node_id", node_id_to_string(_node_id));
            _metrics.add_one();
            _metrics.emit();
            return serve_read_after_apply(_node_id, start_time, 0, timeout, "lease", with_state);
        }

        // Multi-node: build heartbeat request parameters under the lock so that
        // _next_index, _commit_index, _current_term are read consistently.
        _logger.debug("Multi-node cluster, sending heartbeats to verify leadership",
                      {{"node_id", node_id_to_string(_node_id)},
                       {"follower_count", std::to_string(_configuration.nodes().size() - 1)},
                       {"timeout_ms", std::to_string(timeout.count())}});

        pending_heartbeats.reserve(_configuration.nodes().size() - 1);
        for (const auto& follower_id : _configuration.nodes()) {
            if (follower_id == _node_id) {
                {
                    continue;
                }
            }

            auto next_idx = _next_index[follower_id];
            log_index_type prev_log_index = next_idx - 1;
            term_id_type prev_log_term = term_id_type{0};

            if (prev_log_index > 0) {
                if (const auto term = term_at(prev_log_index)) {
                    prev_log_term = *term;
                }
            }

            pending_heartbeats.push_back(
                {follower_id,
                 append_entries_request_type{_current_term, _node_id, prev_log_index, prev_log_term,
                                             std::vector<log_entry_type>{},  // heartbeat
                                             _commit_index}});
        }

        current_term = _current_term;
        node_id = _node_id;
    }  // _mutex released — network I/O and the async callback below run without it

    // Send heartbeats to all followers and collect responses
    std::vector<kythira::future_default<append_entries_response_type>> heartbeat_futures;
    heartbeat_futures.reserve(pending_heartbeats.size());

    for (auto& [follower_id, request] : pending_heartbeats) {
        _logger.debug("Sending heartbeat for read verification",
                      {{"node_id", node_id_to_string(node_id)},
                       {"target", node_id_to_string(follower_id)},
                       {"term", std::to_string(current_term)}});

        heartbeat_futures.push_back(
            _network_client.send_append_entries(follower_id, request, timeout));
    }

    // NOTE: intentionally NOT kythira::raft_future_collector::collect_majority() here.
    // That helper computes majority as (futures.size() / 2) + 1, which is correct
    // for "strict majority of exactly these futures" — but heartbeat_futures excludes
    // the leader itself (see the `if (follower_id == _node_id) continue;` loop above),
    // so the true cluster majority only requires the leader's own implicit vote plus
    // floor(heartbeat_futures.size() / 2) more, not a majority of the followers alone.
    // Using collect_majority's formula here would require ALL followers to ack in a
    // 3-node cluster (majority-of-2-followers = 2), making read_state() unavailable
    // the moment a single follower is unreachable — defeating Raft's whole point of
    // tolerating N/2 failures. required_follower_acks below is the corrected value:
    // for a cluster of (heartbeat_futures.size() + 1) total nodes, true majority is
    // (N/2)+1 including the leader's own vote, so followers needed = (N/2)+1-1 = N/2,
    // i.e. (heartbeat_futures.size() + 1) / 2 with integer division.
    //
    // collect_n_successes_with_timeout, not collect_all_with_timeout: the latter
    // (via collectAll) waits for every heartbeat future to individually settle
    // before checking whether enough acked, even once required_follower_acks has
    // already been reached — so a single partitioned follower whose connect
    // attempt takes its full per-future timeout to fail (real behavior against an
    // AWS NACL DENY rule, which silently drops packets rather than sending a
    // fast RST) made every linearizable read pay that full timeout regardless of
    // how quickly the actually-required followers responded. Confirmed on a real
    // multi-AZ EC2 run: an otherwise-healthy leader's own /v1/root-ca read
    // stayed unavailable for the entire isolation window even though a live
    // majority (leader + one follower) was available throughout.
    // collect_n_successes_with_timeout resolves the instant required_follower_
    // acks successes are in, without waiting on a partitioned follower at all.
    const std::size_t required_follower_acks = (heartbeat_futures.size() + 1) / 2;
    return kythira::raft_future_collector<append_entries_response_type>::
        collect_n_successes_with_timeout(std::move(heartbeat_futures), required_follower_acks,
                                         timeout)
            .thenError([this, node_id, start_time](
                           std::exception_ptr ep) -> std::vector<append_entries_response_type> {
                std::lock_guard<std::mutex> lock(_mutex);

                auto end_time = std::chrono::steady_clock::now();
                auto duration =
                    std::chrono::duration_cast<std::chrono::milliseconds>(end_time - start_time);

                std::string error_message;
                try {
                    std::rethrow_exception(ep);
                } catch (const std::exception& e) {
                    error_message = e.what();
                } catch (...) {
                    error_message = "unknown exception";
                }

                _logger.error("Read request failed",
                              {{"node_id", node_id_to_string(node_id)},
                               {"error", error_message},
                               {"duration_ms", std::to_string(duration.count())}});

                _metrics.set_metric_name("raft_read_request_failed");
                _metrics.add_dimension("node_id", node_id_to_string(node_id));
                _metrics.add_dimension("reason", "heartbeat_collection_failed");
                _metrics.add_one();
                _metrics.emit();

                // Re-throw the exception
                std::rethrow_exception(ep);

                // This line is unreachable but needed for compilation
                return std::vector<append_entries_response_type>{};
            })
            .thenValue([this, current_term, node_id, start_time, timeout, with_state](
                           std::vector<append_entries_response_type> responses) -> future_type {
                std::lock_guard<std::mutex> lock(_mutex);

                _logger.debug("Received majority heartbeat responses",
                              {{"node_id", node_id_to_string(node_id)},
                               {"response_count", std::to_string(responses.size())}});

                // Check if we're still the leader and term hasn't changed
                if (_state != kythira::server_state::leader) {
                    _logger.warning(
                        "Lost leadership during read operation",
                        {{"node_id", node_id_to_string(node_id)},
                         {"current_state",
                          _state == kythira::server_state::follower ? "follower" : "candidate"}});

                    _metrics.set_metric_name("raft_read_request_aborted");
                    _metrics.add_dimension("node_id", node_id_to_string(node_id));
                    _metrics.add_dimension("reason", "leadership_lost");
                    _metrics.add_one();
                    _metrics.emit();

                    throw kythira::leadership_lost_exception(current_term, _current_term);
                }

                if (_current_term != current_term) {
                    _logger.warning("Term changed during read operation",
                                    {{"node_id", node_id_to_string(node_id)},
                                     {"old_term", std::to_string(current_term)},
                                     {"new_term", std::to_string(_current_term)}});

                    _metrics.set_metric_name("raft_read_request_aborted");
                    _metrics.add_dimension("node_id", node_id_to_string(node_id));
                    _metrics.add_dimension("reason", "term_changed");
                    _metrics.add_one();
                    _metrics.emit();

                    throw kythira::leadership_lost_exception(current_term, _current_term);
                }

                // Check for higher terms in responses
                for (const auto& response : responses) {
                    if (response.term() > _current_term) {
                        _logger.info("Discovered higher term in heartbeat response, stepping down",
                                     {{"node_id", node_id_to_string(node_id)},
                                      {"current_term", std::to_string(_current_term)},
                                      {"response_term", std::to_string(response.term())}});

                        become_follower(response.term());

                        _metrics.set_metric_name("raft_read_request_aborted");
                        _metrics.add_dimension("node_id", node_id_to_string(node_id));
                        _metrics.add_dimension("reason", "higher_term_discovered");
                        _metrics.add_one();
                        _metrics.emit();

                        throw kythira::leadership_lost_exception(current_term, response.term());
                    }
                }

                // Leadership is confirmed, but a majority acknowledging this
                // term says nothing about what the state machine holds. A leader
                // only knows the full committed prefix once it has committed an
                // entry of its own term (Raft thesis §6.4): until its election
                // no-op commits, its commit index can sit below an entry an
                // earlier leader committed and acknowledged to a client, and
                // reading now would return state without that write. The
                // committed prefix must also have reached the state machine,
                // which applies in batches and can trail the commit index.
                return serve_read_after_apply(node_id, start_time, responses.size(), timeout,
                                              nullptr, with_state);
            });
}

template<raft_types Types>

auto node<Types>::start() -> void {
    // Check if already running
    if (_running.load(std::memory_order_acquire)) {
        _logger.warning("Attempted to start node that is already running",
                        {{"node_id", node_id_to_string(_node_id)}});
        return;
    }

    // Clear any stop signal left over from a previous stop() so that restart works.
    // Safe because stop() is synchronous — all threads using _stop_requested have
    // already exited by the time the caller invokes start() again.
    _stop_requested.store(false, std::memory_order_release);

    // Replace the shared stop flag with a fresh one so that async callbacks from the
    // previous run (which captured the old shared_ptr) continue to see the old flag
    // as true, while new callbacks from this run see false.
    _stop_flag = std::make_shared<std::atomic<bool>>(false);

    // The error handlers' retry continuations capture `this` and are run by the
    // future backend on threads nothing joins, so they need the same guard every
    // other async callback here has. Re-shared on every start() for the same
    // reason the flag itself is replaced: continuations still pending from the
    // previous run keep the old flag, which is already true.
    _append_entries_error_handler.set_stop_flag(_stop_flag);
    _request_vote_error_handler.set_stop_flag(_stop_flag);
    _request_pre_vote_error_handler.set_stop_flag(_stop_flag);
    _install_snapshot_error_handler.set_stop_flag(_stop_flag);

    // A fresh scope per run, for the same reason the flag is replaced rather
    // than reset: continuations still pending from the previous run hold the
    // previous scope, which is closed, so they are refused instead of being
    // admitted into this run's drain accounting.
    _async_scope = std::make_shared<kythira::async_scope>();
    _append_entries_error_handler.set_async_scope(_async_scope);
    _request_vote_error_handler.set_async_scope(_async_scope);
    _request_pre_vote_error_handler.set_async_scope(_async_scope);
    _install_snapshot_error_handler.set_async_scope(_async_scope);

    // InstallSnapshot retries follow the configuration. Nothing applied
    // raft_configuration::_install_snapshot_retry_policy before; its default
    // is the handler's built-in policy, so a default configuration behaves
    // as it did.
    {
        const auto& p = _config.install_snapshot_retry_policy();
        if (p.is_valid()) {
            _install_snapshot_error_handler.set_retry_policy(
                "install_snapshot", typename install_snapshot_error_handler_t::retry_policy{
                                        .initial_delay = p.initial_delay,
                                        .max_delay = p.max_delay,
                                        .backoff_multiplier = p.backoff_multiplier,
                                        .jitter_factor = p.jitter_factor,
                                        .max_attempts = p.max_attempts});
        }
    }

    _logger.info("Starting Raft node", {{"node_id", node_id_to_string(_node_id)}});

    // Initialize from persistent storage (recover state after crash)
    initialize_from_storage();

    // Register this node with the peer-discovery back-end. With the default
    // no_op_peer_discovery this is a no-op that resolves immediately.
    _peer_discovery.register_node(_node_id, _self_address).get();

    if (is_fresh_node()) {
        // Fresh node: either join an existing cluster or found a new one.
        run_bootstrap();
    } else {
        // Restarting node: launch reconnect loop in the background so that if
        // configured peers are unreachable the node can re-discover them.
        // With no_op_peer_discovery the loop exits immediately on first RPC.
        _reconnect_thread = std::thread([this]() { run_reconnect(); });
    }

    // stop() may have been called while bootstrap was in progress
    if (_stop_requested.load(std::memory_order_acquire)) {
        return;
    }

    // Register RPC handlers with network server
    register_rpc_handlers();

    // Start any lifecycle-capable peer2peer_replicator (e.g.
    // tcp_gossip_peer2peer_replicator's background listener/gossip thread) now
    // that this object has reached its final address inside node<Types> —
    // never call this any earlier, since a node_config<Types>-constructed
    // instance may still be moved before this point. Detected structurally
    // (not via a named concept) so peer2peer_replicator_type implementations
    // with no such lifecycle (no_op_peer2peer_replicator,
    // static_peer2peer_replicator) are unaffected.
    if constexpr (requires { _peer2peer_replicator.start(); }) {
        _peer2peer_replicator.start();
    }

    // Start the network server
    _network_server.start();

    // Reset election timer
    {
        std::lock_guard<std::mutex> lock(_mutex);
        _last_heartbeat = std::chrono::steady_clock::now();
    }

    // A previous stop() closed the commit waiter; accept operations again.
    _commit_waiter.reopen();

    // Mark as running
    {
        std::lock_guard<std::mutex> lock(_mutex);
        _started_at = std::chrono::steady_clock::now();
    }
    _running.store(true, std::memory_order_release);

    _logger.info("Raft node started successfully",
                 {{"node_id", node_id_to_string(_node_id)},
                  {"state", "follower"},
                  {"current_term", std::to_string(_current_term)}});
}

template<raft_types Types>

auto node<Types>::stop() -> void {
    // Signal bootstrap / reconnect loops first — this is safe even if start() is
    // still in progress (run_bootstrap / run_reconnect check _stop_requested).
    _stop_requested.store(true, std::memory_order_release);
    _stop_flag->store(true, std::memory_order_release);
    {
        std::lock_guard<std::mutex> lk(_reconnect_cv_mutex);
        _reconnect_cv.notify_all();
    }

    // Always join the reconnect thread here so that stop() is fully synchronous
    // even in the not-running early-return path below. Without this, a stop/start/stop
    // sequence leaves the thread joinable and the destructor calls std::terminate().
    if (_reconnect_thread.joinable()) {
        _reconnect_thread.join();
    }

    if (!_running.load(std::memory_order_acquire)) {
        _logger.warning("Attempted to stop node that is not running",
                        {{"node_id", node_id_to_string(_node_id)}});
        drain_async_continuations();
        return;
    }

    _logger.info("Stopping Raft node", {{"node_id", node_id_to_string(_node_id)}});

    // Mark as not running
    _running.store(false, std::memory_order_release);

    // Cancel all pending client operations, and refuse any registered from
    // here on. A caller that passed its leader check just before this line
    // (the state stays leader after stop) would otherwise register after the
    // cancel and block forever, since no tick is left to time it out.
    _commit_waiter.close("Node shutdown");

    // A leadership transfer is driven by the tick, and after this there are no
    // more ticks. Settling it here is what keeps `stop()` from leaving a caller
    // blocked on a future nothing will ever complete.
    {
        std::unique_lock<std::mutex> lock(_mutex);
        if (_transfer_target.has_value()) {
            auto settle = finish_leader_transfer(std::make_exception_ptr(
                kythira::leader_transfer_exception("node stopped during leadership transfer")));
            lock.unlock();
            settle();
        }
    }

    // A pending add_server() is driven by the tick too.
    {
        std::unique_lock<std::mutex> lock(_mutex);
        auto settle = abandon_server_addition(
            std::make_exception_ptr(std::runtime_error("node stopped during server addition")));
        lock.unlock();
        settle();
    }

    // Stop the network server
    _network_server.stop();

    // After _running is cleared, so no tick can start the worker again.
    stop_quorum_worker();

    if constexpr (requires { _peer2peer_replicator.stop(); }) {
        _peer2peer_replicator.stop();
    }

    // Last, deliberately. Everything above has already been told to stop and the
    // network server is down, so a guarded body still running cannot be waiting
    // on work that only a later step would have completed -- draining earlier
    // would convert a memory bug into a shutdown hang, which is the trade this
    // whole change exists to avoid making in the other direction.
    drain_async_continuations();

    _logger.info("Raft node stopped successfully", {{"node_id", node_id_to_string(_node_id)}});
}

/// @brief Refuse new guarded continuations and wait for those already running.
///
/// `_stop_flag` asks callbacks to stop; this waits until the ones that were
/// already inside have left, which is the part a flag cannot do. Until it
/// returns, a callback that passed its flag check but has not finished can still
/// be inside this object when the caller destroys it -- PR #177's
/// AddressSanitizer report is that window being hit for real.
///
/// Called from every `stop()` exit path, including the not-running early return,
/// so a stop/start/stop sequence cannot skip it. `close_and_drain()` is
/// idempotent, so the repeat costs nothing.
///
/// **Must be called holding no lock a guarded body might acquire.** Those bodies
/// take `_mutex`; draining while holding it would deadlock immediately.
/// `stop()` holds `_mutex` at neither call site, and that has to stay true.
///
/// The wait has no deadline on purpose. Giving up early would hand a live
/// callback's object back to a caller that is about to destroy it -- trading a
/// diagnosable hang for memory corruption, which is both the worse failure and
/// the harder one to attribute. A slow drain says so while it is still stuck.
template<raft_types Types> auto node<Types>::drain_async_continuations() -> void {
    _async_scope->close_and_drain([this](std::chrono::milliseconds elapsed) {
        _logger.warning("Still draining in-flight async continuations during stop()",
                        {{"node_id", node_id_to_string(_node_id)},
                         {"elapsed_ms", std::to_string(elapsed.count())}});
    });
}

template<raft_types Types>

auto node<Types>::add_server(node_id_type new_node) -> future_type {
    std::lock_guard<std::mutex> lock(_mutex);

    _logger.info("Add server requested",
                 {{"node_id", node_id_to_string(_node_id)},
                  {"new_node", node_id_to_string(new_node)},
                  {"current_state", _state == kythira::server_state::leader      ? "leader"
                                    : _state == kythira::server_state::candidate ? "candidate"
                                                                                 : "follower"}});

    // Only leaders can add servers
    if (_state != kythira::server_state::leader) {
        _logger.warning(
            "Cannot add server: not leader",
            {{"node_id", node_id_to_string(_node_id)}, {"new_node", node_id_to_string(new_node)}});

        promise_type promise;
        auto future = promise.getFuture();
        promise.setException(
            std::make_exception_ptr(std::runtime_error("Not leader - cannot add server")));
        return future;
    }

    // Check if configuration change is already in progress. A previous
    // add_server() still catching up its learner counts: its promotion would
    // otherwise collide with this one.
    if (membership_change_in_progress()) {
        _logger.warning(
            "Cannot add server: configuration change already in progress",
            {{"node_id", node_id_to_string(_node_id)}, {"new_node", node_id_to_string(new_node)}});

        promise_type promise;
        auto future = promise.getFuture();
        promise.setException(std::make_exception_ptr(
            std::runtime_error("Configuration change already in progress")));
        return future;
    }

    // Validate new node is not already in configuration
    if (_membership.is_node_in_configuration(new_node, _configuration)) {
        _logger.warning(
            "Cannot add server: already in configuration",
            {{"node_id", node_id_to_string(_node_id)}, {"new_node", node_id_to_string(new_node)}});

        promise_type promise;
        auto future = promise.getFuture();
        promise.setException(
            std::make_exception_ptr(std::runtime_error("Node already in configuration")));
        return future;
    }

    // Validate new node with membership manager
    if (!_membership.validate_new_node(new_node)) {
        _logger.warning(
            "Cannot add server: validation failed",
            {{"node_id", node_id_to_string(_node_id)}, {"new_node", node_id_to_string(new_node)}});

        promise_type promise;
        auto future = promise.getFuture();
        promise.setException(std::make_exception_ptr(std::runtime_error("Node validation failed")));
        return future;
    }

    // An existing learner skips straight to catch-up: it is already
    // replicating, and appending a second learner entry for it would list it
    // twice.
    const auto& current_learners = _configuration.learners();
    const bool already_learner = std::find(current_learners.begin(), current_learners.end(),
                                           new_node) != current_learners.end();

    _logger.info("Starting server addition: catching up as a learner first",
                 {{"node_id", node_id_to_string(_node_id)},
                  {"new_node", node_id_to_string(new_node)},
                  {"already_learner", already_learner ? "true" : "false"}});

    const auto now = std::chrono::steady_clock::now();
    pending_server_addition pending;
    pending._node = new_node;
    pending._promise = std::make_shared<promise_type>();
    pending._round_start = now;
    pending._rounds = 1;
    pending._last_progress = now;

    if (!already_learner) {
        // Requirement 9.4: the new server joins as a non-voting member. This
        // is the same plain (non-joint) entry add_learner() appends, without
        // its placement-capacity check: add_server() is the uncapacitated
        // administrative path and has never applied one.
        cluster_configuration_type learner_config = _configuration;
        learner_config._learners.push_back(new_node);

        auto command = encode_configuration(learner_config);
        const auto entry_index = get_last_log_index() + 1;
        log_entry_type entry{._term = _current_term,
                             ._index = entry_index,
                             ._command = std::move(command),
                             ._type = entry_type::configuration};

        // Initialize tracking before appending so replication starts on the next heartbeat.
        _next_index[new_node] = entry_index;
        _match_index[new_node] = 0;
        append_log_entry(entry);
        // Requirement 1.3: a configuration entry gets exactly what a command entry
        // gets. One that is lost is worse than a lost command, not better.
        persist_and_barrier_locked(entry);
        _configuration = learner_config;
        sync_peer2peer_membership();
        pending._learner_entry_index = entry_index;
    }

    // Round one replicates everything up to and including the learner entry.
    pending._round_target = get_last_log_index();
    auto match_it = _match_index.find(new_node);
    pending._last_match = match_it == _match_index.end() ? log_index_type{0} : match_it->second;
    auto future = pending._promise->getFuture();
    _server_addition = std::move(pending);

    _metrics.set_metric_name("raft_add_server_started");
    _metrics.add_dimension("node_id", node_id_to_string(_node_id));
    _metrics.add_dimension("new_node", node_id_to_string(new_node));
    _metrics.add_one();
    _metrics.emit();

    // The rest is driven by check_heartbeat_timeout() through
    // drive_server_addition(): the promotion starts once the learner has
    // caught up, and the future resolves when C_new commits.
    return future;
}

template<raft_types Types>
auto node<Types>::candidate_in_configuration(const node_id_type& candidate) -> bool {
    if (_configuration.nodes().empty()) {
        return true;
    }
    return _membership.is_node_in_configuration(candidate, _configuration);
}

template<raft_types Types> auto node<Types>::membership_change_in_progress() -> bool {
    // A joint configuration counts even when the synchronizer has nothing in
    // flight: a timed-out change, or one inherited from a deposed leader,
    // leaves its joint entry in the log, and a change started on top of it
    // would build its entries from C_old,new.
    return _config_synchronizer.is_configuration_change_in_progress() ||
           _server_addition.has_value() || _configuration.is_joint_consensus();
}

template<raft_types Types>
auto node<Types>::abandon_server_addition(std::exception_ptr error) -> std::function<void()> {
    if (!_server_addition.has_value()) {
        return [] {};
    }
    auto promise = std::move(_server_addition->_promise);
    const auto new_node = _server_addition->_node;
    _server_addition.reset();

    _metrics.set_metric_name("raft_add_server_failed");
    _metrics.add_dimension("node_id", node_id_to_string(_node_id));
    _metrics.add_dimension("new_node", node_id_to_string(new_node));
    _metrics.add_one();
    _metrics.emit();

    // The node is deliberately left in place as a learner. Removing it would
    // be a second configuration change on a path that is already failing, and
    // a learner is harmless: it never votes and is never counted toward a
    // quorum. A retried add_server() resumes from it; remove_learner() drops it.
    return [promise, error] { promise->setException(error); };
}

template<raft_types Types> auto node<Types>::drive_server_addition() -> void {
    std::unique_lock<std::mutex> lock(_mutex);
    if (!_server_addition.has_value()) {
        return;
    }
    auto& pending = *_server_addition;
    const auto new_node = pending._node;

    auto fail = [&](const std::string& why) {
        _logger.warning("Add server abandoned", {{"node_id", node_id_to_string(_node_id)},
                                                 {"new_node", node_id_to_string(new_node)},
                                                 {"reason", why}});
        auto settle = abandon_server_addition(std::make_exception_ptr(std::runtime_error(why)));
        lock.unlock();
        settle();
    };

    if (_state != kythira::server_state::leader) {
        fail("Not leader - leadership lost while the new server was catching up");
        return;
    }

    const auto now = std::chrono::steady_clock::now();
    auto match_it = _match_index.find(new_node);
    const auto matched = match_it == _match_index.end() ? log_index_type{0} : match_it->second;
    if (matched > pending._last_match) {
        pending._last_match = matched;
        pending._last_progress = now;
    }

    // Applied, not merely committed: applying the learner entry assigns
    // _configuration, and a joint entry appended before that would be
    // overwritten by it.
    const bool learner_entry_applied = _last_applied >= pending._learner_entry_index;

    if (matched >= pending._round_target && learner_entry_applied) {
        const auto round_took =
            std::chrono::duration_cast<std::chrono::milliseconds>(now - pending._round_start);
        if (round_took < _config.election_timeout_min()) {
            _logger.info("New server caught up; promoting it with joint consensus",
                         {{"node_id", node_id_to_string(_node_id)},
                          {"new_node", node_id_to_string(new_node)},
                          {"rounds", std::to_string(pending._rounds)},
                          {"match_index", std::to_string(matched)}});
            auto promise = std::move(pending._promise);
            _server_addition.reset();
            auto promotion = begin_voter_promotion(new_node);
            lock.unlock();

            std::move(promotion)
                .thenTry([this, promise, new_node, stop_flag = _stop_flag,
                          scope = _async_scope](auto try_result) {
                    const auto drain_ticket = scope->enter();
                    const bool stopped =
                        !drain_ticket || stop_flag->load(std::memory_order_acquire);
                    if (try_result.hasException()) {
                        if (!stopped) {
                            _metrics.set_metric_name("raft_add_server_failed");
                            _metrics.add_dimension("node_id", node_id_to_string(_node_id));
                            _metrics.add_dimension("new_node", node_id_to_string(new_node));
                            _metrics.add_one();
                            _metrics.emit();
                        }
                        promise->setException(try_result.exception());
                        return;
                    }
                    if (!stopped) {
                        _logger.info("Add server completed successfully",
                                     {{"node_id", node_id_to_string(_node_id)},
                                      {"new_node", node_id_to_string(new_node)}});
                        _metrics.set_metric_name("raft_add_server_success");
                        _metrics.add_dimension("node_id", node_id_to_string(_node_id));
                        _metrics.add_dimension("new_node", node_id_to_string(new_node));
                        _metrics.add_one();
                        _metrics.emit();
                    }
                    promise->setValue(std::vector<std::byte>{});
                })
                // detach() rather than a discard: under stdexec_backend a
                // discarded continuation never runs, and the caller's future
                // would never settle.
                .detach();
            return;
        }

        if (pending._rounds >= max_catch_up_rounds) {
            fail("New server did not catch up within " + std::to_string(max_catch_up_rounds) +
                 " rounds");
            return;
        }

        // The round took longer than an election timeout, so the log grew
        // meaningfully meanwhile. Chase the new tail.
        ++pending._rounds;
        pending._round_start = now;
        pending._round_target = get_last_log_index();
        _logger.debug("New server catch-up round started",
                      {{"node_id", node_id_to_string(_node_id)},
                       {"new_node", node_id_to_string(new_node)},
                       {"round", std::to_string(pending._rounds)},
                       {"round_target", std::to_string(pending._round_target)},
                       {"previous_round_ms", std::to_string(round_took.count())}});
        return;
    }

    // Same budget a joint-consensus change gets, applied to progress rather
    // than to the whole catch-up: a large log may take many such intervals,
    // but one with no progress at all means the server is not answering.
    const auto stall_limit = _config.append_entries_timeout() * 10;
    if (now - pending._last_progress >= stall_limit) {
        fail("New server made no replication progress while catching up");
    }
}

template<raft_types Types>

auto node<Types>::remove_server(node_id_type old_node) -> future_type {
    std::lock_guard<std::mutex> lock(_mutex);

    _logger.info("Remove server requested",
                 {{"node_id", node_id_to_string(_node_id)},
                  {"old_node", node_id_to_string(old_node)},
                  {"current_state", _state == kythira::server_state::leader      ? "leader"
                                    : _state == kythira::server_state::candidate ? "candidate"
                                                                                 : "follower"}});

    // Only leaders can remove servers
    if (_state != kythira::server_state::leader) {
        _logger.warning(
            "Cannot remove server: not leader",
            {{"node_id", node_id_to_string(_node_id)}, {"old_node", node_id_to_string(old_node)}});

        promise_type promise;
        auto future = promise.getFuture();
        promise.setException(
            std::make_exception_ptr(std::runtime_error("Not leader - cannot remove server")));
        return future;
    }

    // Check if configuration change is already in progress
    if (membership_change_in_progress()) {
        _logger.warning(
            "Cannot remove server: configuration change already in progress",
            {{"node_id", node_id_to_string(_node_id)}, {"old_node", node_id_to_string(old_node)}});

        promise_type promise;
        auto future = promise.getFuture();
        promise.setException(std::make_exception_ptr(
            std::runtime_error("Configuration change already in progress")));
        return future;
    }

    // Validate server is in current configuration
    if (!_membership.is_node_in_configuration(old_node, _configuration)) {
        _logger.warning(
            "Cannot remove server: not in configuration",
            {{"node_id", node_id_to_string(_node_id)}, {"old_node", node_id_to_string(old_node)}});

        promise_type promise;
        auto future = promise.getFuture();
        promise.setException(
            std::make_exception_ptr(std::runtime_error("Node not in configuration")));
        return future;
    }

    // Check if removing this server would leave cluster with no nodes
    if (_configuration.nodes().size() <= 1) {
        _logger.warning(
            "Cannot remove server: would leave cluster empty",
            {{"node_id", node_id_to_string(_node_id)}, {"old_node", node_id_to_string(old_node)}});

        promise_type promise;
        auto future = promise.getFuture();
        promise.setException(
            std::make_exception_ptr(std::runtime_error("Cannot remove last node from cluster")));
        return future;
    }

    bool removing_self = (old_node == _node_id);

    _logger.info("Starting server removal with joint consensus",
                 {{"node_id", node_id_to_string(_node_id)},
                  {"old_node", node_id_to_string(old_node)},
                  {"removing_self", removing_self ? "true" : "false"}});

    // Create new configuration without the removed node
    std::vector<node_id_type> new_nodes;
    for (const auto& n : _configuration.nodes()) {
        if (n != old_node) {
            new_nodes.push_back(n);
        }
    }

    // C_new (final target): non-joint, used by config synchronizer to know when we are done.
    // Learners are preserved unchanged — remove_server() only affects the voting set.
    cluster_configuration_type new_config{new_nodes, false, std::nullopt,
                                          _configuration.learners()};
    carry_witnesses(new_config, _configuration);

    // Start configuration change using ConfigurationSynchronizer
    auto timeout = _config.append_entries_timeout() * 10;  // Longer timeout for config changes
    auto config_future = _config_synchronizer.start_configuration_change(new_config, timeout);

    // Build C_old+new joint configuration and append it as a configuration log entry.
    // Do NOT erase old_node from _next_index/_match_index yet: it must continue receiving
    // AppendEntries during the joint phase for quorum and catchup. Cleanup happens when C_new
    // commits in apply_committed_entries().
    cluster_configuration_type joint_config{new_nodes, true, _configuration.nodes(),
                                            _configuration.learners()};
    carry_witnesses(joint_config, _configuration);
    auto joint_bytes = encode_configuration(joint_config);
    const auto joint_idx = get_last_log_index() + 1;
    log_entry_type joint_entry{._term = _current_term,
                               ._index = joint_idx,
                               ._command = std::move(joint_bytes),
                               ._type = entry_type::configuration};
    append_log_entry(joint_entry);
    // Requirement 1.3: a configuration entry gets exactly what a command entry
    // gets. One that is lost is worse than a lost command, not better.
    persist_and_barrier_locked(joint_entry);
    _configuration = joint_config;
    sync_peer2peer_membership();
    _unresponsive_followers.erase(old_node);

    _metrics.set_metric_name("raft_remove_server_started");
    _metrics.add_dimension("node_id", node_id_to_string(_node_id));
    _metrics.add_dimension("old_node", node_id_to_string(old_node));
    _metrics.add_dimension("removing_self", removing_self ? "true" : "false");
    _metrics.add_one();
    _metrics.emit();

    // Return the future from configuration synchronizer
    return config_future.thenTry([this, old_node, old_config = _configuration, new_config,
                                  stop_flag = _stop_flag, scope = _async_scope](auto try_result) {
        // The ticket is what makes this guard load-bearing rather than
        // advisory: while it is held, stop()'s drain cannot return, so
        // `this` cannot be destroyed underneath the body below.
        const auto drain_ticket = scope->enter();
        if (!drain_ticket || stop_flag->load(std::memory_order_acquire)) {
            throw std::runtime_error("node stopped");
        }
        if (try_result.hasException()) {
            _logger.error("Remove server failed", {{"node_id", node_id_to_string(_node_id)},
                                                   {"old_node", node_id_to_string(old_node)}});

            _metrics.set_metric_name("raft_remove_server_failed");
            _metrics.add_dimension("node_id", node_id_to_string(_node_id));
            _metrics.add_dimension("old_node", node_id_to_string(old_node));
            _metrics.add_one();
            _metrics.emit();

            std::rethrow_exception(try_result.exception());
        }

        _logger.info(
            "Remove server completed successfully",
            {{"node_id", node_id_to_string(_node_id)}, {"old_node", node_id_to_string(old_node)}});

        // Notify membership manager of configuration change
        _membership.handle_cluster_membership_change(old_config, new_config);

        // A leader that removed itself has already stepped down: applying
        // C_new does that, under _mutex, before this future can resolve
        // ("Leader removed from C_new, stepping down"). This continuation
        // must not do it again. It can run on another thread without the
        // lock, so a second become_follower() here raced the apply-time one:
        // both could see the leader state, cancelling pending operations
        // and emitting leadership_lost twice, and writing _state unlocked.

        _metrics.set_metric_name("raft_remove_server_success");
        _metrics.add_dimension("node_id", node_id_to_string(_node_id));
        _metrics.add_dimension("old_node", node_id_to_string(old_node));
        _metrics.add_one();
        _metrics.emit();

        return std::vector<std::byte>{};
    });
}

// ── Learner admission, removal, and promotion (.kiro/specs/non-voting-nodes/) ──

template<raft_types Types>

auto node<Types>::add_learner(node_id_type new_node) -> future_type {
    std::lock_guard<std::mutex> lock(_mutex);

    _logger.info("Add learner requested", {{"node_id", node_id_to_string(_node_id)},
                                           {"new_node", node_id_to_string(new_node)}});

    if (_state != kythira::server_state::leader) {
        _logger.warning(
            "Cannot add learner: not leader",
            {{"node_id", node_id_to_string(_node_id)}, {"new_node", node_id_to_string(new_node)}});
        promise_type promise;
        auto future = promise.getFuture();
        promise.setException(
            std::make_exception_ptr(std::runtime_error("Not leader - cannot add learner")));
        return future;
    }

    bool already_present =
        _membership.is_node_in_configuration(new_node, _configuration) ||
        std::find(_configuration.learners().begin(), _configuration.learners().end(), new_node) !=
            _configuration.learners().end();
    if (already_present) {
        _logger.warning(
            "Cannot add learner: already in configuration",
            {{"node_id", node_id_to_string(_node_id)}, {"new_node", node_id_to_string(new_node)}});
        promise_type promise;
        auto future = promise.getFuture();
        promise.setException(
            std::make_exception_ptr(std::runtime_error("Node already in configuration")));
        return future;
    }

    // Placement-capacity criterion: only admit a learner when its group has
    // room — either an independent learner_capacity declared for the group, or
    // (by default) the group's combined voting+learner count below its
    // desired-topology target_count (Requirement 2,
    // .kiro/specs/non-voting-nodes/requirements.md).
    // A node provisioned to replace a voter of its group is admitted even when
    // the group is full: the voter it replaces leaves once it is promoted
    // (Req 15.1, .kiro/specs/quorum-management/).
    auto group = placement_of(new_node);
    if (!group_has_admission_capacity(group) && !voter_replaced_by(new_node)) {
        _logger.warning(
            "Cannot add learner: placement group at capacity",
            {{"node_id", node_id_to_string(_node_id)}, {"new_node", node_id_to_string(new_node)}});
        promise_type promise;
        auto future = promise.getFuture();
        promise.setException(std::make_exception_ptr(learner_capacity_exceeded_exception()));
        return future;
    }

    // Plain (non-joint) configuration change: only _learners changes, so it commits
    // under the current voting quorum with no joint-consensus phase.
    cluster_configuration_type new_config = _configuration;
    new_config._learners.push_back(new_node);

    auto command = encode_configuration(new_config);
    const auto entry_index = get_last_log_index() + 1;
    log_entry_type entry{._term = _current_term,
                         ._index = entry_index,
                         ._command = std::move(command),
                         ._type = entry_type::configuration};

    // Initialize tracking before appending so replication starts on the next heartbeat.
    _next_index[new_node] = entry_index;
    _match_index[new_node] = 0;
    append_log_entry(entry);
    // Requirement 1.3, as above.
    persist_and_barrier_locked(entry);
    _configuration = new_config;
    sync_peer2peer_membership();

    _metrics.set_metric_name("raft_add_learner_started");
    _metrics.add_dimension("node_id", node_id_to_string(_node_id));
    _metrics.add_dimension("new_node", node_id_to_string(new_node));
    _metrics.add_one();
    _metrics.emit();

    promise_type promise;
    auto future = promise.getFuture();
    auto shared_promise = std::make_shared<promise_type>(std::move(promise));
    auto node_id = _node_id;
    auto& logger = _logger;

    _commit_waiter.register_operation(
        entry_index,
        [shared_promise, node_id, new_node, &logger](std::vector<std::byte> result) mutable {
            logger.info("Add learner completed successfully",
                        {{"node_id", node_id_to_string(node_id)},
                         {"new_node", node_id_to_string(new_node)}});
            shared_promise->setValue(std::move(result));
        },
        [shared_promise, node_id, new_node, &logger](std::exception_ptr ex) mutable {
            logger.error("Add learner failed", {{"node_id", node_id_to_string(node_id)},
                                                {"new_node", node_id_to_string(new_node)}});
            shared_promise->setException(ex);
        });

    return future;
}

template<raft_types Types>

auto node<Types>::remove_learner(node_id_type learner) -> future_type {
    std::lock_guard<std::mutex> lock(_mutex);

    _logger.info("Remove learner requested", {{"node_id", node_id_to_string(_node_id)},
                                              {"learner", node_id_to_string(learner)}});

    if (_state != kythira::server_state::leader) {
        _logger.warning(
            "Cannot remove learner: not leader",
            {{"node_id", node_id_to_string(_node_id)}, {"learner", node_id_to_string(learner)}});
        promise_type promise;
        auto future = promise.getFuture();
        promise.setException(
            std::make_exception_ptr(std::runtime_error("Not leader - cannot remove learner")));
        return future;
    }

    const auto& current_learners = _configuration.learners();
    bool is_present = std::find(current_learners.begin(), current_learners.end(), learner) !=
                      current_learners.end();
    if (!is_present) {
        _logger.warning(
            "Cannot remove learner: not in configuration",
            {{"node_id", node_id_to_string(_node_id)}, {"learner", node_id_to_string(learner)}});
        promise_type promise;
        auto future = promise.getFuture();
        promise.setException(
            std::make_exception_ptr(std::runtime_error("Node not a learner in configuration")));
        return future;
    }

    // A learner that add_server() is still catching up is about to be
    // promoted; removing it underneath would leave that promotion naming a
    // node that is no longer in the configuration.
    if (_server_addition.has_value() && _server_addition->_node == learner) {
        _logger.warning(
            "Cannot remove learner: add_server() is catching it up",
            {{"node_id", node_id_to_string(_node_id)}, {"learner", node_id_to_string(learner)}});
        promise_type promise;
        auto future = promise.getFuture();
        promise.setException(std::make_exception_ptr(
            std::runtime_error("Configuration change already in progress")));
        return future;
    }

    // Plain (non-joint) configuration change: removing a learner never affects the
    // voting set or quorum, so no joint-consensus phase is needed.
    cluster_configuration_type new_config = _configuration;
    new_config._learners.erase(
        std::remove(new_config._learners.begin(), new_config._learners.end(), learner),
        new_config._learners.end());

    auto command = encode_configuration(new_config);
    const auto entry_index = get_last_log_index() + 1;
    log_entry_type entry{._term = _current_term,
                         ._index = entry_index,
                         ._command = std::move(command),
                         ._type = entry_type::configuration};

    append_log_entry(entry);
    // Requirement 1.3, as above.
    persist_and_barrier_locked(entry);
    _configuration = new_config;
    sync_peer2peer_membership();
    // _next_index/_match_index for `learner` are cleaned up once this entry commits
    // and apply_committed_entries() observes it is no longer in nodes() or learners().

    _metrics.set_metric_name("raft_remove_learner_started");
    _metrics.add_dimension("node_id", node_id_to_string(_node_id));
    _metrics.add_dimension("learner", node_id_to_string(learner));
    _metrics.add_one();
    _metrics.emit();

    promise_type promise;
    auto future = promise.getFuture();
    auto shared_promise = std::make_shared<promise_type>(std::move(promise));
    auto node_id = _node_id;
    auto& logger = _logger;

    _commit_waiter.register_operation(
        entry_index,
        [shared_promise, node_id, learner, &logger](std::vector<std::byte> result) mutable {
            logger.info(
                "Remove learner completed successfully",
                {{"node_id", node_id_to_string(node_id)}, {"learner", node_id_to_string(learner)}});
            shared_promise->setValue(std::move(result));
        },
        [shared_promise, node_id, learner, &logger](std::exception_ptr ex) mutable {
            logger.error("Remove learner failed", {{"node_id", node_id_to_string(node_id)},
                                                   {"learner", node_id_to_string(learner)}});
            shared_promise->setException(ex);
        });

    return future;
}

template<raft_types Types>

auto node<Types>::promote_to_voter(node_id_type learner) -> future_type {
    return promote_learner(learner, false);
}

template<raft_types Types>
auto node<Types>::promote_to_witness(node_id_type learner) -> future_type {
    return promote_learner(learner, true);
}

template<raft_types Types>
auto node<Types>::promote_learner(node_id_type learner, bool as_witness) -> future_type {
    std::lock_guard<std::mutex> lock(_mutex);

    _logger.info("Promote to voter requested", {{"node_id", node_id_to_string(_node_id)},
                                                {"learner", node_id_to_string(learner)}});

    if (_state != kythira::server_state::leader) {
        _logger.warning(
            "Cannot promote to voter: not leader",
            {{"node_id", node_id_to_string(_node_id)}, {"learner", node_id_to_string(learner)}});
        promise_type promise;
        auto future = promise.getFuture();
        promise.setException(
            std::make_exception_ptr(std::runtime_error("Not leader - cannot promote to voter")));
        return future;
    }

    if (membership_change_in_progress()) {
        _logger.warning(
            "Cannot promote to voter: configuration change already in progress",
            {{"node_id", node_id_to_string(_node_id)}, {"learner", node_id_to_string(learner)}});
        promise_type promise;
        auto future = promise.getFuture();
        promise.setException(std::make_exception_ptr(
            std::runtime_error("Configuration change already in progress")));
        return future;
    }

    const auto& current_learners = _configuration.learners();
    bool is_learner_node = std::find(current_learners.begin(), current_learners.end(), learner) !=
                           current_learners.end();
    if (!is_learner_node) {
        _logger.warning(
            "Cannot promote to voter: not a learner",
            {{"node_id", node_id_to_string(_node_id)}, {"learner", node_id_to_string(learner)}});
        promise_type promise;
        auto future = promise.getFuture();
        promise.setException(
            std::make_exception_ptr(std::runtime_error("Node is not a learner in configuration")));
        return future;
    }

    // Placement-capacity criterion: only promote when the learner's group's current
    // VOTING-only count is below the group's desired-topology target_count —
    // promoting past the target would over-grow that group's voting membership
    // (Requirement 3, .kiro/specs/non-voting-nodes/requirements.md). Always uses
    // target_count, never any independent learner_capacity the group may declare
    // (Requirement 3.4). A learner blocked here is left completely unaffected: no
    // state is recorded, so it becomes a promotion candidate again the moment its
    // own group's live voting count drops (Requirement 5).
    // Same exception as add_learner(): a provisioned replacement may take its
    // group past target_count until the voter it replaces is removed.
    auto group = placement_of(learner);
    if (!group_has_promotion_capacity(group) && !voter_replaced_by(learner)) {
        _logger.warning(
            "Cannot promote to voter: placement group at voting capacity",
            {{"node_id", node_id_to_string(_node_id)}, {"learner", node_id_to_string(learner)}});
        promise_type promise;
        auto future = promise.getFuture();
        promise.setException(std::make_exception_ptr(voting_capacity_exceeded_exception()));
        return future;
    }

    return begin_voter_promotion(learner, as_witness);
}

template<raft_types Types>
auto node<Types>::begin_voter_promotion(node_id_type learner, bool as_witness) -> future_type {
    _logger.info(
        "Starting learner promotion with joint consensus",
        {{"node_id", node_id_to_string(_node_id)}, {"learner", node_id_to_string(learner)}});

    std::vector<node_id_type> new_voting = _configuration.nodes();
    new_voting.push_back(learner);

    std::vector<node_id_type> remaining_learners = _configuration.learners();
    remaining_learners.erase(
        std::remove(remaining_learners.begin(), remaining_learners.end(), learner),
        remaining_learners.end());

    // C_new (final target): non-joint, used by config synchronizer to know when we are done.
    cluster_configuration_type new_config{new_voting, false, std::nullopt, remaining_learners};
    carry_witnesses(new_config, _configuration);
    if constexpr (requires { new_config._witnesses; }) {
        if (as_witness) {
            new_config._witnesses.push_back(learner);
        }
    }

    auto timeout = _config.append_entries_timeout() * 10;  // Longer timeout for config changes
    auto config_future = _config_synchronizer.start_configuration_change(new_config, timeout);

    // Build C_old+new joint configuration and append it as a configuration log entry.
    cluster_configuration_type joint_config{new_voting, true, _configuration.nodes(),
                                            remaining_learners};
    carry_witnesses(joint_config, new_config);
    auto joint_bytes = encode_configuration(joint_config);
    const auto joint_idx = get_last_log_index() + 1;
    log_entry_type joint_entry{._term = _current_term,
                               ._index = joint_idx,
                               ._command = std::move(joint_bytes),
                               ._type = entry_type::configuration};
    // Deliberately do NOT touch _next_index[learner]/_match_index[learner] here: they
    // already exist from the learner's time as a non-voting replica, and resetting them
    // would force a wasteful resend of already-replicated entries (Requirement 6.6).
    append_log_entry(joint_entry);
    // Requirement 1.3: a configuration entry gets exactly what a command entry
    // gets. One that is lost is worse than a lost command, not better.
    persist_and_barrier_locked(joint_entry);
    _configuration = joint_config;
    sync_peer2peer_membership();

    _metrics.set_metric_name("raft_promote_to_voter_started");
    _metrics.add_dimension("node_id", node_id_to_string(_node_id));
    _metrics.add_dimension("learner", node_id_to_string(learner));
    _metrics.add_one();
    _metrics.emit();

    return config_future.thenTry([this, learner, old_config = _configuration, new_config,
                                  stop_flag = _stop_flag, scope = _async_scope](auto try_result) {
        // The ticket is what makes this guard load-bearing rather than
        // advisory: while it is held, stop()'s drain cannot return, so
        // `this` cannot be destroyed underneath the body below.
        const auto drain_ticket = scope->enter();
        if (!drain_ticket || stop_flag->load(std::memory_order_acquire)) {
            throw std::runtime_error("node stopped");
        }
        if (try_result.hasException()) {
            _logger.error("Promote to voter failed", {{"node_id", node_id_to_string(_node_id)},
                                                      {"learner", node_id_to_string(learner)}});
            std::rethrow_exception(try_result.exception());
        }

        _logger.info(
            "Promote to voter completed successfully",
            {{"node_id", node_id_to_string(_node_id)}, {"learner", node_id_to_string(learner)}});

        _membership.handle_cluster_membership_change(old_config, new_config);

        _metrics.set_metric_name("raft_promote_to_voter_success");
        _metrics.add_dimension("node_id", node_id_to_string(_node_id));
        _metrics.add_dimension("learner", node_id_to_string(learner));
        _metrics.add_one();
        _metrics.emit();

        return std::vector<std::byte>{};
    });
}

template<raft_types Types> auto node<Types>::check_peer_catch_up() -> void {
    maybe_gossip_progress();
    maybe_catch_up_from_peer();
}

template<raft_types Types>

auto node<Types>::check_election_timeout() -> void {
    // Requirement 3.2/4.1 (.kiro/specs/peer2peer-log-replication/): gossip this
    // node's own progress and check for a peer-to-peer catch-up opportunity on
    // every tick, regardless of server_state. Piggybacked here because this is
    // the one tick callback every existing binary's external timer loop already
    // calls unconditionally for every node state — unlike check_heartbeat_timeout(),
    // which returns early for non-leaders before doing any other per-tick work.
    // Both manage their own locking internally and never hold _mutex across
    // network I/O.
    check_peer_catch_up();

    std::unique_lock<std::mutex> lock(_mutex);

    // A deferred automatic snapshot whose writes have synced since the last
    // applied batch is saved here, whatever this node's state: otherwise it
    // waits for the next write, and a node whose writes stopped just past the
    // threshold keeps its whole log (a node that joins then replays every
    // entry instead of installing a snapshot).
    drive_deferred_snapshot_on_tick();

    // Only followers and candidates check for election timeout
    if (_state == kythira::server_state::leader) {
        return;
    }

    // Learners never start an election, regardless of elapsed time since the last
    // heartbeat (.kiro/specs/non-voting-nodes/requirements.md, Requirement 2.1).
    if (is_learner()) {
        return;
    }

    // Nor do witnesses: they vote, but never lead
    // (.kiro/specs/khold-block-service/ Requirement 5.2). A TimeoutNow a
    // witness accepted before its configuration said so is dropped too.
    if (is_witness()) {
        _timeout_now_pending = false;
        return;
    }

    // Nor does a node that joined through ClusterJoin and has not yet applied
    // a configuration replicated from the cluster.
    if (_awaiting_admission) {
        return;
    }

    // Nor does a node told to wait for its first log entry, while it has none
    // (set_campaign_requires_log_entries()).
    if (_campaign_requires_log_entries && get_last_log_index() == 0) {
        return;
    }

    // Nor does a node whose owner suppressed campaigning
    // (set_campaign_suppressed()), TimeoutNow included.
    if (_campaign_suppressed) {
        _timeout_now_pending = false;
        return;
    }

    // Nor does a server its own latest configuration leaves out (dissertation
    // §4.2.2). A leader that removed itself steps down once C_new commits, but
    // its followers may not have applied C_new yet; still running the joint
    // configuration, they count it as a voter and would elect it, and it would
    // then lead a cluster it is not part of, its heartbeats keeping the real
    // members from ever electing one of their own. An empty voter set is a node
    // that has not been configured yet and keeps the founding behaviour.
    {
        const auto& voters = _configuration.nodes();
        bool listed =
            voters.empty() || std::find(voters.begin(), voters.end(), _node_id) != voters.end();
        if (!listed && _configuration.is_joint_consensus() && _configuration.old_nodes()) {
            const auto& old_voters = *_configuration.old_nodes();
            listed = std::find(old_voters.begin(), old_voters.end(), _node_id) != old_voters.end();
        }
        if (!listed) {
            return;
        }
    }

    // A TimeoutNow accepted since the last tick campaigns NOW, without waiting
    // for the election timeout and without a pre-vote round — the leader has
    // already decided, and every other follower would refuse a pre-vote because
    // it has heard from that leader recently. `handle_timeout_now()` explains
    // why the campaign is deferred to here rather than run in the handler.
    if (_timeout_now_pending) {
        _timeout_now_pending = false;
        _logger.info(
            "Campaigning on a granted TimeoutNow",
            {{"node_id", node_id_to_string(_node_id)}, {"term", std::to_string(_current_term)}});
        become_candidate();
        lock.unlock();
        start_election(/*leadership_transfer=*/true);
        return;
    }

    // Check if election timeout has elapsed
    auto now = std::chrono::steady_clock::now();
    auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(now - _last_heartbeat);

    if (elapsed >= _election_timeout) {
        _logger.debug(
            "Election timeout elapsed",
            {{"node_id", node_id_to_string(_node_id)},
             {"state", _state == kythira::server_state::follower ? "follower" : "candidate"},
             {"term", std::to_string(_current_term)}});

        // `.kiro/specs/raft-pre-vote/`: Types bundles whose network_client_type
        // supports PreVote run a trial round first (start_pre_vote() only
        // escalates to become_candidate()+start_election() if it would
        // actually win a majority) — this is what stops a node that's been
        // isolated (or just restarted) from disrupting an otherwise-stable
        // cluster with a term it climbed while cut off, without changing
        // the RPC-level protocol any Types bundle that doesn't implement
        // PreVote relies on. Any Types bundle whose transport doesn't
        // support it (e.g. the in-memory simulator) falls through to
        // exactly the same become_candidate()+start_election() sequence
        // this function has always used.
        if constexpr (network_client_with_pre_vote<network_client_type, node_id_type>) {
            lock.unlock();
            start_pre_vote();
        } else {
            become_candidate();

            // Release the lock before start_election(): send_request_vote blocks on the
            // simulator CV, so the future callbacks resolve inline on this same thread.
            // The callbacks re-acquire _mutex, which would deadlock if we still held it.
            lock.unlock();
            start_election();
        }
    }
}

template<raft_types Types>

auto node<Types>::check_heartbeat_timeout() -> void {
    // FIRST, and above the leader-only early return further down. The tick is
    // the only clock this library has, so an in-flight leadership transfer is
    // driven from here — and it must be driven whatever this node's current
    // state is. Two of the three things `drive_leader_transfer()` does are
    // precisely for a node that is NO LONGER the leader: settling the caller's
    // future when the target won, and giving up when the deadline elapsed.
    // Behind the leader check, a transfer whose leader stepped down would never
    // settle and its caller would wait forever.
    // A suppressed leader's hand-over is started from here too, before the
    // transfer it starts is driven.
    drive_suppressed_handover();
    drive_leader_transfer();
    // Same reason: a pending add_server() must be failed when this node stops
    // leading, and only the tick notices that.
    drive_server_addition();
    // And a joint-consensus change that never commits (its new server died
    // after the promotion began, or this node stepped down and the entry was
    // truncated) must fail its caller once the change's timeout elapses.
    _config_synchronizer.handle_timeout();

    bool should_heartbeat = false;

    {
        std::unique_lock<std::mutex> lock(_mutex);

        // Check for timed-out operations (do this for all states)
        auto cancelled_count = _commit_waiter.cancel_timed_out_operations();
        if (cancelled_count > 0) {
            _logger.debug("Cancelled timed-out operations",
                          {{"node_id", node_id_to_string(_node_id)},
                           {"cancelled_count", std::to_string(cancelled_count)}});

            // Emit timeout cancellation metric
            _metrics.set_metric_name("operations_timed_out");
            _metrics.add_dimension("node_id", node_id_to_string(_node_id));
            _metrics.add_count(cancelled_count);
            _metrics.emit();
        }

        // Commit predicates (task 5): the member deadline check. Runs for
        // every state so a node that stopped leading drops its records.
        const bool marker_appended = drive_lagging_members();

        // Only leaders send heartbeats
        if (_state != kythira::server_state::leader) {
            return;
        }

        auto now = std::chrono::steady_clock::now();
        auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(now - _last_heartbeat);
        if (marker_appended) {
            // Ship the marker now rather than a heartbeat interval later:
            // writes are paused until it commits.
            should_heartbeat = true;
            _last_heartbeat = now;
        }

        if (elapsed >= _heartbeat_interval) {
            _logger.debug("Heartbeat timeout elapsed, sending heartbeats",
                          {{"node_id", node_id_to_string(_node_id)},
                           {"term", std::to_string(_current_term)}});

            _last_heartbeat = now;
            should_heartbeat = true;

            // raft-consensus Requirement 19.5, the leader's half of the
            // follower catch-up in handle_append_entries: retry a halted
            // apply once per heartbeat rather than only when the commit
            // index next advances.
            apply_committed_entries();
        }
    }  // _mutex released before any blocking I/O

    // send_heartbeats() does blocking network I/O whose Folly callbacks re-acquire
    // _mutex inline.  Must not hold the lock here (same pattern as check_election_timeout
    // releasing before start_election()).
    if (should_heartbeat) {
        send_heartbeats();
    }

    // Quorum assessment (Req 13) — piggybacks on the heartbeat tick so the
    // event loop does not need a separate quorum timer.  run_quorum_assessment()
    // must be called without _mutex held (it calls future.get() which may block).
    bool should_assess = false;
    {
        std::lock_guard<std::mutex> lock(_mutex);
        if (_quorum_check_active) {
            auto now = std::chrono::steady_clock::now();
            bool interval_elapsed = (now - _last_quorum_check) >= _config.quorum_check_interval();
            should_assess = _quorum_immediate_check || interval_elapsed;
            if (should_assess) {
                _quorum_immediate_check = false;
            }
        }
    }
    // Req 14.5 / 15 — advance provisioned replacements every tick rather than
    // every quorum_check_interval, so a replaced node is removed as soon as
    // its replacement's promotion commits.  Both run on the quorum worker.
    request_quorum_work(should_assess);
}

template<raft_types Types> auto node<Types>::request_quorum_work(bool assess) -> void {
    {
        std::lock_guard<std::mutex> lock(_quorum_worker_mutex);
        if (!_running.load(std::memory_order_acquire)) {
            return;
        }
        if (!_quorum_worker.joinable()) {
            _quorum_worker =
                std::jthread([this](std::stop_token stop) { quorum_worker_loop(stop); });
        }
        _quorum_work_requested = true;
        _quorum_assess_requested = _quorum_assess_requested || assess;
    }
    _quorum_worker_cv.notify_one();
}

template<raft_types Types> auto node<Types>::quorum_worker_loop(std::stop_token stop) -> void {
    while (true) {
        bool assess = false;
        {
            std::unique_lock<std::mutex> lock(_quorum_worker_mutex);
            if (!_quorum_worker_cv.wait(lock, stop, [this] { return _quorum_work_requested; })) {
                return;  // stop requested
            }
            _quorum_work_requested = false;
            assess = std::exchange(_quorum_assess_requested, false);
        }
        if (assess) {
            run_quorum_assessment();
        }
        reconcile_pending_replacements();
    }
}

template<raft_types Types> auto node<Types>::stop_quorum_worker() -> void {
    std::jthread worker;
    {
        std::lock_guard<std::mutex> lock(_quorum_worker_mutex);
        worker = std::move(_quorum_worker);
        _quorum_work_requested = false;
        _quorum_assess_requested = false;
    }
    // jthread's destructor requests stop, which wakes the wait, and joins.
    // A pass already under way finishes first: a quorum manager call is
    // bounded by its own timeout.
}

// Placeholder implementations for private methods
template<raft_types Types>

auto node<Types>::initialize_from_storage() -> void {
    _logger.info("Initializing node from persistent storage",
                 {{"node_id", node_id_to_string(_node_id)}});

    // Load current term
    _current_term = _persistence.load_current_term();

    // Load voted_for
    _voted_for = _persistence.load_voted_for();

    // Restore from snapshot (if any): state machine, configuration, commit/applied indices
    auto snap_opt = _persistence.load_snapshot();
    if (snap_opt.has_value()) {
        const auto& snap = *snap_opt;
        if constexpr (k_persistent_state) {
            // The state is already in the engine; the snapshot is metadata
            // (persistent-state-machine Requirement 4.1). Entries up to the
            // snapshot index are gone from the log, so state older than it
            // cannot be brought forward (4.2).
            if (snap.state_machine_state() != persistent_snapshot_marker()) {
                throw std::runtime_error(
                    "persistent state machine: the saved snapshot holds byte-buffer state, not "
                    "persistent metadata; this store belongs to a different kind of group");
            }
            if (_state_machine.applied_index() < snap.last_included_index()) {
                _logger.error("Persistent state is older than the snapshot; refusing to start",
                              {{"node_id", node_id_to_string(_node_id)},
                               {"applied_index", std::to_string(_state_machine.applied_index())},
                               {"snapshot_index", std::to_string(snap.last_included_index())}});
                throw std::runtime_error("persistent state machine: applied index " +
                                         std::to_string(_state_machine.applied_index()) +
                                         " is below the snapshot index " +
                                         std::to_string(snap.last_included_index()) +
                                         "; the entries between were compacted away");
            }
        } else {
            try {
                _state_machine.restore_from_snapshot(snap.state_machine_state(),
                                                     snap.last_included_index());
            } catch (...) {
                _logger.warning("Failed to restore state machine from snapshot during init",
                                {{"node_id", node_id_to_string(_node_id)}});
            }
        }
        _last_applied = snap.last_included_index();
        _commit_index = snap.last_included_index();
        _snapshot_index = snap.last_included_index();
        _snapshot_term = snap.last_included_term();
        _configuration = snap.configuration();
        _boot_configuration = _configuration;

        _logger.info("Restored from snapshot",
                     {{"node_id", node_id_to_string(_node_id)},
                      {"last_included_index", std::to_string(snap.last_included_index())}});
    }

    // Reload log entries from persistence (entries after the snapshot point).
    //
    // The store is the only source of truth here, so the in-memory log is
    // rebuilt from it rather than appended to. A node restarted in-process by
    // stop() + start() still holds its previous run's log, and appending the
    // persisted entries onto it duplicated every index after the last applied
    // one, which broke the log-matching check for any leader that later
    // replicated to it. For the same reason the reload starts after the
    // snapshot, not after `_last_applied`: on an in-process restart the latter
    // survives from the previous run, and starting there would drop committed
    // entries no snapshot covers. In a fresh process the two are equal.
    _log.clear();
    ++_log_truncations;
    log_index_type first_needed =
        snap_opt.has_value() ? snap_opt->last_included_index() + 1 : log_index_type{1};
    log_index_type last_persisted = _persistence.get_last_log_index();
    if (last_persisted >= first_needed) {
        auto entries = _persistence.get_log_entries(first_needed, last_persisted);
        for (auto& entry : entries) {
            _log.push_back(std::move(entry));
        }
        _logger.info("Reloaded log entries from persistence",
                     {{"node_id", node_id_to_string(_node_id)},
                      {"first_index", std::to_string(first_needed)},
                      {"last_index", std::to_string(last_persisted)},
                      {"count", std::to_string(_log.size())}});
    }

    // Scan log backward for the most recent configuration entry and restore it
    for (auto it = _log.rbegin(); it != _log.rend(); ++it) {
        if (it->type() == entry_type::configuration) {
            _configuration = deserialize_configuration<node_id_type>(it->command());
            adopt_replicated_placement(it->command());
            _logger.info("Restored configuration from log entry",
                         {{"node_id", node_id_to_string(_node_id)},
                          {"log_index", std::to_string(it->index())}});
            break;
        }
    }

    if constexpr (k_persistent_state) {
        // Requirement 4.1: replay starts after what the engine already holds,
        // which may be past the snapshot. An applied entry was committed, so
        // the commit index moves up with it.
        const auto applied = _state_machine.applied_index();
        if (applied > _last_applied) {
            _last_applied = applied;
        }
        if (_last_applied > _commit_index) {
            _commit_index = _last_applied;
        }
        // Requirement 4.3: state ahead of the log means the log lost a tail
        // the state machine had applied. Raft guarantees an applied entry was
        // committed, so start anyway and say so.
        if (applied > get_last_log_index()) {
            _logger.warning("Persistent state is ahead of the log; treating it as committed",
                            {{"node_id", node_id_to_string(_node_id)},
                             {"applied_index", std::to_string(applied)},
                             {"last_log_index", std::to_string(get_last_log_index())}});
        }
        // file-install-snapshot Requirement 3.5, and the leader's
        // checkpoints, which no transfer can use after a restart.
        remove_stale_staging_directories();
        _checkpoints = checkpoint_registry(_config.snapshot_staging_directory(),
                                           _config.snapshot_checkpoint_max_unused_age());
        if (!persistent_compaction_enabled() && !_persistent_compaction_off_logged) {
            _persistent_compaction_off_logged = true;
            _logger.info(
                "Persistent state machine: log compaction is off "
                "(persistent_log_compaction), so the whole log is kept",
                {{"node_id", node_id_to_string(_node_id)}});
        }
    }

    // Everything that came back off the store is durable by definition — it
    // survived. Starting the watermark anywhere lower would make a restarted
    // leader withhold its own acknowledgement for entries it demonstrably
    // holds, and it would never catch up: nothing re-barriers an entry that is
    // already on disk.
    _durable_log_index = get_last_log_index();

    _logger.info("Node initialized from storage", {{"node_id", node_id_to_string(_node_id)},
                                                   {"current_term", std::to_string(_current_term)},
                                                   {"last_applied", std::to_string(_last_applied)},
                                                   {"log_size", std::to_string(_log.size())}});

    // Covers both _configuration assignments above (snapshot restore and
    // log-scan restore) — called once, single-threaded, before start() has
    // spawned any other thread (Requirement 11.1).
    sync_peer2peer_membership();
}

template<raft_types Types>

auto node<Types>::cluster_members() const -> std::vector<node_id_type> {
    auto members = _configuration.nodes();
    if (_configuration.is_joint_consensus()) {
        const auto& old_nodes = _configuration.old_nodes().value();
        for (const auto& id : old_nodes) {
            if (std::ranges::find(members, id) == members.end()) {
                members.push_back(id);
            }
        }
    }
    return members;
}

template<raft_types Types>

auto node<Types>::sync_peer2peer_membership() -> void {
    // Fire-and-forget, matching advertise_progress()'s error-handling posture
    // (Requirement 11.3) — a failure or delay here must never block the
    // log-mutating operation that triggered it.
    _peer2peer_replicator.update_membership(cluster_members());
}

template<raft_types Types>

auto node<Types>::register_rpc_handlers() -> void {
    // Register RequestVote handler
    _network_server.register_request_vote_handler(
        [this](const request_vote_request_type& request) -> request_vote_response_type {
            return this->handle_request_vote(request);
        });

    // Register RequestPreVote handler if the network server supports it
    // (`.kiro/specs/raft-pre-vote/`)
    if constexpr (network_server_with_pre_vote<network_server_type, node_id_type>) {
        _network_server.register_request_pre_vote_handler(
            [this](const request_pre_vote_request_type& request) -> request_pre_vote_response_type {
                return this->handle_request_pre_vote(request);
            });
    }

    // Register TimeoutNow handler if the network server supports it
    // (leadership transfer, Ongaro's dissertation §3.10)
    if constexpr (network_server_with_timeout_now<network_server_type, node_id_type>) {
        _network_server.register_timeout_now_handler(
            [this](const timeout_now_request_type& request) -> timeout_now_response_type {
                return this->handle_timeout_now(request);
            });
    }

    // Register AppendEntries handler
    _network_server.register_append_entries_handler(
        [this](const append_entries_request_type& request) -> append_entries_response_type {
            return this->handle_append_entries(request);
        });

    // Register InstallSnapshot handler
    _network_server.register_install_snapshot_handler(
        [this](const install_snapshot_request_type& request) -> install_snapshot_response_type {
            return this->handle_install_snapshot(request);
        });

    // Register ClusterJoin handler if the network server supports it
    if constexpr (network_server_with_cluster_join<network_server_type, node_id_type>) {
        _network_server.register_cluster_join_handler(
            [this](const cluster_join_request_type& req) -> cluster_join_response_type {
                return this->handle_cluster_join(req);
            });
    }

    // Register ClusterLeave handler if the network server supports it
    if constexpr (network_server_with_cluster_leave<network_server_type, node_id_type>) {
        _network_server.register_cluster_leave_handler(
            [this](const cluster_leave_request_type& req) -> cluster_leave_response_type {
                return this->handle_cluster_leave(req);
            });
    }

    // Register FetchLogEntries handler if the network server supports it
    // (.kiro/specs/peer2peer-log-replication/, Requirement 5.3)
    if constexpr (network_server_with_log_fetch<network_server_type, node_id_type>) {
        _network_server.register_fetch_log_entries_handler(
            [this](const fetch_log_entries_request_type& req) -> fetch_log_entries_response_type {
                return this->handle_fetch_log_entries(req);
            });
    }

    _logger.debug("RPC handlers registered", {{"node_id", node_id_to_string(_node_id)}});
}

template<raft_types Types>

auto node<Types>::handle_request_vote(const request_vote_request_type& request)
    -> request_vote_response_type {
    std::lock_guard<std::mutex> lock(_mutex);

    // A learner never grants a vote, unconditionally — before inspecting the
    // candidate's term or log. Defense-in-depth: start_election() already only
    // requests votes from the voting set, so a learner should never legitimately
    // receive a RequestVote (.kiro/specs/non-voting-nodes/requirements.md, Req 2.2).
    if (is_learner()) {
        return request_vote_response_type{_current_term, false};
    }

    _logger.debug("Received RequestVote RPC",
                  {{"node_id", node_id_to_string(_node_id)},
                   {"from_candidate", node_id_to_string(request.candidate_id())},
                   {"request_term", std::to_string(request.term())},
                   {"current_term", std::to_string(_current_term)},
                   {"candidate_last_log_index", std::to_string(request.last_log_index())},
                   {"candidate_last_log_term", std::to_string(request.last_log_term())}});

    // Emit metrics for vote request received
    _metrics.set_metric_name("raft_vote_request_received");
    _metrics.add_dimension("node_id", node_id_to_string(_node_id));
    _metrics.add_one();
    _metrics.emit();

    // Requirement 9.6: a removed server stops receiving heartbeats, times out
    // and campaigns with ever-higher terms. Honouring those terms would depose
    // a healthy leader once per election timeout, forever. So a candidate this
    // node does not know as a voter (C_new or, while joint, C_old) is refused
    // BEFORE the higher-term check below, leaving this node's term alone.
    if (!candidate_in_configuration(request.candidate_id())) {
        _logger.debug("Ignoring RequestVote from a server outside the configuration",
                      {{"node_id", node_id_to_string(_node_id)},
                       {"candidate", node_id_to_string(request.candidate_id())},
                       {"request_term", std::to_string(request.term())},
                       {"current_term", std::to_string(_current_term)}});

        _metrics.set_metric_name("raft_vote_denied");
        _metrics.add_dimension("node_id", node_id_to_string(_node_id));
        _metrics.add_dimension("reason", "not_in_configuration");
        _metrics.add_one();
        _metrics.emit();

        return request_vote_response_type{_current_term, false};
    }

    // Rule 1: Reply false if request term < current term (§5.1)
    if (request.term() < _current_term) {
        _logger.debug("Denying vote: request term < current term",
                      {{"node_id", node_id_to_string(_node_id)},
                       {"request_term", std::to_string(request.term())},
                       {"current_term", std::to_string(_current_term)}});

        _metrics.set_metric_name("raft_vote_denied");
        _metrics.add_dimension("node_id", node_id_to_string(_node_id));
        _metrics.add_dimension("reason", "stale_term");
        _metrics.add_one();
        _metrics.emit();

        return request_vote_response_type{_current_term, false};
    }

    // Read leases (khold Requirement 8): a voter that heard from a leader,
    // or started, within election_timeout_min refuses, and leaves its term
    // alone (dissertation §6.4.1's "disregard"): its acknowledgement may be
    // what a leader's lease counts on. Pre-vote stickiness alone is not
    // enough, since a voter can grant a pre-vote, then hear from the leader
    // and extend its lease, then get the real RequestVote. A TimeoutNow
    // campaign is exempt; its leader forfeited the lease first.
    if (vote_held_by_lease_promise(request)) {
        _logger.debug("Denying vote: a leader's read lease may still count on this voter",
                      {{"node_id", node_id_to_string(_node_id)},
                       {"candidate", node_id_to_string(request.candidate_id())},
                       {"request_term", std::to_string(request.term())}});

        _metrics.set_metric_name("raft_vote_denied");
        _metrics.add_dimension("node_id", node_id_to_string(_node_id));
        _metrics.add_dimension("reason", "lease_promise");
        _metrics.add_one();
        _metrics.emit();

        return request_vote_response_type{_current_term, false};
    }

    // Rule 2: If request term > current term, update current term and become follower (§5.1)
    //
    // The new term is stored once, on whichever path below answers: with the
    // vote when it is granted, alone when it is refused. Storing it here as
    // well put a second sequential write on every election a follower takes
    // part in (.kiro/specs/object-store-batched-layout/, Requirement 1).
    bool term_unstored = false;
    if (request.term() > _current_term) {
        _logger.info("Discovered higher term in RequestVote, becoming follower",
                     {{"node_id", node_id_to_string(_node_id)},
                      {"old_term", std::to_string(_current_term)},
                      {"new_term", std::to_string(request.term())}});

        term_unstored = become_follower(request.term(), step_down_write::deferred);
    }

    // Rule 3: Check if we've already voted for another candidate in this term
    //
    // KYTHIRA_CHAOS_SEEDED_BUG_VOTE_TERM plants the cairn M1 bug
    // (.kiro/specs/cairn-chaos-testing/ task 9): the vote is granted without
    // checking whether this term already has one, so two candidates in one
    // term can both win. Only chaos_node is ever built with it, and only under
    // -DKYTHIRA_CHAOS_SEEDED_BUG=vote_term, which no default build, defconfig
    // or CI job sets. It is not a failpoint on purpose: an agent that could
    // switch the bug on would not have found it.
#if defined(KYTHIRA_CHAOS_SEEDED_BUG_VOTE_TERM)
    constexpr bool one_vote_per_term = false;
#else
    constexpr bool one_vote_per_term = true;
#endif
    if (one_vote_per_term && _voted_for.has_value() &&
        _voted_for.value() != request.candidate_id()) {
        _logger.debug("Denying vote: already voted for another candidate",
                      {{"node_id", node_id_to_string(_node_id)},
                       {"voted_for", node_id_to_string(_voted_for.value())},
                       {"candidate", node_id_to_string(request.candidate_id())},
                       {"term", std::to_string(_current_term)}});

        _metrics.set_metric_name("raft_vote_denied");
        _metrics.add_dimension("node_id", node_id_to_string(_node_id));
        _metrics.add_dimension("reason", "already_voted");
        _metrics.add_one();
        _metrics.emit();

        // Unreachable after a step-down, which clears the vote; kept so that
        // no refusal can answer from a term storage does not hold.
        if (term_unstored) {
            persist_term_locked();
        }
        return request_vote_response_type{_current_term, false};
    }

    // Rule 4: Check if candidate's log is at least as up-to-date as receiver's log (§5.4.1)
    // Log is more up-to-date if:
    // - Last log term is higher, OR
    // - Last log terms are equal AND last log index is >= receiver's last log index
    auto my_last_log_index = get_last_log_index();
    auto my_last_log_term = get_last_log_term();

    bool candidate_log_up_to_date = false;
    if (request.last_log_term() > my_last_log_term) {
        // Candidate's last log term is higher - candidate is more up-to-date
        candidate_log_up_to_date = true;
    } else if (request.last_log_term() == my_last_log_term) {
        // Same last log term - compare log lengths
        candidate_log_up_to_date = (request.last_log_index() >= my_last_log_index);
    }
    // else: candidate's last log term is lower - candidate is not up-to-date
    if (!candidate_log_up_to_date &&
        witness_vouches_for(request.candidate_id(), request.last_log_index())) {
        candidate_log_up_to_date = true;
    }

    if (!candidate_log_up_to_date) {
        _logger.debug("Denying vote: candidate log not up-to-date",
                      {{"node_id", node_id_to_string(_node_id)},
                       {"candidate", node_id_to_string(request.candidate_id())},
                       {"my_last_log_term", std::to_string(my_last_log_term)},
                       {"my_last_log_index", std::to_string(my_last_log_index)},
                       {"candidate_last_log_term", std::to_string(request.last_log_term())},
                       {"candidate_last_log_index", std::to_string(request.last_log_index())}});

        _metrics.set_metric_name("raft_vote_denied");
        _metrics.add_dimension("node_id", node_id_to_string(_node_id));
        _metrics.add_dimension("reason", "log_not_up_to_date");
        _metrics.add_one();
        _metrics.emit();

        if (term_unstored) {
            persist_term_locked();
        }
        return request_vote_response_type{_current_term, false};
    }

    // All checks passed - grant vote
    _voted_for = request.candidate_id();

    // Persist voted_for before responding (§5.2) — together with the term, and
    // the term first (see persist_term_and_vote_locked()).
    persist_term_and_vote_locked();

    // Reset election timer when granting vote (§5.2)
    reset_election_timer();

    // Notify reconnect thread: we have peer contact
    {
        std::lock_guard<std::mutex> lk(_reconnect_cv_mutex);
        _reconnect_cv.notify_all();
    }

    _logger.info("Granting vote", {{"node_id", node_id_to_string(_node_id)},
                                   {"candidate", node_id_to_string(request.candidate_id())},
                                   {"term", std::to_string(_current_term)}});

    _metrics.set_metric_name("raft_vote_granted");
    _metrics.add_dimension("node_id", node_id_to_string(_node_id));
    _metrics.add_dimension("candidate", node_id_to_string(request.candidate_id()));
    _metrics.add_one();
    _metrics.emit();

    return request_vote_response_type{_current_term, true};
}

template<raft_types Types>

// `.kiro/specs/raft-pre-vote/`: answers "if you called a real election right
// now, would I vote for you?" without mutating any local state — no term
// bump, no become_follower(), no _voted_for write, no persistence. Two
// checks gate a grant, deliberately different from handle_request_vote()'s:
//
//   1. Leader-stickiness: if we've heard a valid AppendEntries from a
//      genuine leader within the last election_timeout, refuse outright,
//      regardless of the candidate's term or log. This is what stops an
//      isolated node's climbed-while-cut-off term from disrupting an
//      otherwise-stable majority once it reconnects — the isolated node's
//      PreVote broadcasts never reach anyone (it's isolated), so it never
//      wins a majority of pre-votes, so it never increments its real term
//      at all. Uses _last_leader_contact, NOT _last_heartbeat/
//      reset_election_timer() — the latter is also touched by this node's
//      OWN candidacy/leadership transitions and granting a real vote, which
//      would incorrectly suppress pre-vote grants during an ordinary split
//      vote between two mutually-reachable candidates (neither of which has
//      heard from any leader either, but that's not what this check is
//      about).
//   2. The same log-up-to-date comparison as handle_request_vote()'s Rule 4
//      (candidate's last_log_term/last_log_index at least as current as
//      ours) — this is what stops a genuinely-behind node (not just a
//      recently-isolated one) from being able to disrupt progress even once
//      the stickiness window has elapsed.
auto node<Types>::handle_request_pre_vote(const request_pre_vote_request_type& request)
    -> request_pre_vote_response_type {
    std::lock_guard<std::mutex> lock(_mutex);

    if (is_learner()) {
        return request_pre_vote_response_type{_current_term, false};
    }

    _logger.debug("Received RequestPreVote RPC",
                  {{"node_id", node_id_to_string(_node_id)},
                   {"from_candidate", node_id_to_string(request.candidate_id())},
                   {"request_term", std::to_string(request.term())},
                   {"current_term", std::to_string(_current_term)}});

    // Requirement 9.6, as in handle_request_vote(): a pre-vote granted here
    // would only lead to a real RequestVote that is refused anyway.
    if (!candidate_in_configuration(request.candidate_id())) {
        _logger.debug("Denying pre-vote: candidate is outside the configuration",
                      {{"node_id", node_id_to_string(_node_id)},
                       {"candidate", node_id_to_string(request.candidate_id())}});
        return request_pre_vote_response_type{_current_term, false};
    }

    // A leader still in touch with a majority refuses, the way a follower
    // that heard from a leader recently does. `_last_leader_contact` only
    // records contact from *another* leader, so without this a leader granted
    // any pre-vote whose log check passed: one grant plus the candidate's own
    // vote is a majority of three, and a follower cut off from the leader's
    // heartbeats could pass its pre-vote round, campaign at a higher term and
    // depose a healthy leader on rejoining (found by
    // http_pre_vote_timeout_now_test). "In touch" means a majority of voters,
    // counting itself, answered it within an election timeout
    // (`_peer_last_contact`), which is etcd's CheckQuorum lease. A leader
    // that can no longer reach a majority still grants, so it can be replaced
    // when it can hear peers but not reach them.
    if (_state == kythira::server_state::leader && leader_has_recent_quorum_contact()) {
        _logger.debug("Denying pre-vote: this node leads with a live quorum",
                      {{"node_id", node_id_to_string(_node_id)},
                       {"candidate", node_id_to_string(request.candidate_id())}});
        return request_pre_vote_response_type{_current_term, false};
    }

    if (_last_leader_contact.has_value()) {
        auto now = std::chrono::steady_clock::now();
        auto since_leader_contact =
            std::chrono::duration_cast<std::chrono::milliseconds>(now - *_last_leader_contact);
        if (since_leader_contact < _election_timeout) {
            _logger.debug(
                "Denying pre-vote: heard from a leader recently",
                {{"node_id", node_id_to_string(_node_id)},
                 {"candidate", node_id_to_string(request.candidate_id())},
                 {"since_leader_contact_ms", std::to_string(since_leader_contact.count())}});
            return request_pre_vote_response_type{_current_term, false};
        }
    }

    auto my_last_log_index = get_last_log_index();
    auto my_last_log_term = get_last_log_term();

    bool candidate_log_up_to_date = false;
    if (request.last_log_term() > my_last_log_term) {
        candidate_log_up_to_date = true;
    } else if (request.last_log_term() == my_last_log_term) {
        candidate_log_up_to_date = (request.last_log_index() >= my_last_log_index);
    }
    if (!candidate_log_up_to_date &&
        witness_vouches_for(request.candidate_id(), request.last_log_index())) {
        candidate_log_up_to_date = true;
    }

    if (!candidate_log_up_to_date) {
        _logger.debug("Denying pre-vote: candidate log not up-to-date",
                      {{"node_id", node_id_to_string(_node_id)},
                       {"candidate", node_id_to_string(request.candidate_id())},
                       {"my_last_log_term", std::to_string(my_last_log_term)},
                       {"my_last_log_index", std::to_string(my_last_log_index)},
                       {"candidate_last_log_term", std::to_string(request.last_log_term())},
                       {"candidate_last_log_index", std::to_string(request.last_log_index())}});
        return request_pre_vote_response_type{_current_term, false};
    }

    _logger.debug("Granting pre-vote", {{"node_id", node_id_to_string(_node_id)},
                                        {"candidate", node_id_to_string(request.candidate_id())}});

    return request_pre_vote_response_type{_current_term, true};
}

template<raft_types Types>

auto node<Types>::handle_append_entries(const append_entries_request_type& request)
    -> append_entries_response_type {
    // A `unique_lock` rather than a `lock_guard` because the durability
    // barrier below is waited for with the lock down (Requirement 3.2).
    std::unique_lock<std::mutex> lock(_mutex);

    _logger.debug("Received AppendEntries RPC",
                  {{"node_id", node_id_to_string(_node_id)},
                   {"from_leader", node_id_to_string(request.leader_id())},
                   {"request_term", std::to_string(request.term())},
                   {"current_term", std::to_string(_current_term)},
                   {"prev_log_index", std::to_string(request.prev_log_index())},
                   {"prev_log_term", std::to_string(request.prev_log_term())},
                   {"num_entries", std::to_string(request.entries().size())},
                   {"leader_commit", std::to_string(request.leader_commit())}});

    // Emit metrics for AppendEntries received
    _metrics.set_metric_name("raft_append_entries_received");
    _metrics.add_dimension("node_id", node_id_to_string(_node_id));
    _metrics.add_dimension("is_heartbeat", request.entries().empty() ? "true" : "false");
    _metrics.add_one();
    _metrics.emit();

    // Rule 1: Reply false if request term < current term (§5.1)
    if (request.term() < _current_term) {
        _logger.debug("Rejecting AppendEntries: request term < current term",
                      {{"node_id", node_id_to_string(_node_id)},
                       {"request_term", std::to_string(request.term())},
                       {"current_term", std::to_string(_current_term)}});

        _metrics.set_metric_name("raft_append_entries_rejected");
        _metrics.add_dimension("node_id", node_id_to_string(_node_id));
        _metrics.add_dimension("reason", "stale_term");
        _metrics.add_one();
        _metrics.emit();

        return append_entries_response_type{_current_term, false, std::nullopt, std::nullopt};
    }

    // Rule 2: If request term >= current term, update current term and become follower (§5.1)
    if (request.term() > _current_term) {
        _logger.info("Discovered higher term in AppendEntries, becoming follower",
                     {{"node_id", node_id_to_string(_node_id)},
                      {"old_term", std::to_string(_current_term)},
                      {"new_term", std::to_string(request.term())}});

        become_follower(request.term());
    } else if (_state == kythira::server_state::candidate) {
        // If we're a candidate and receive AppendEntries from valid leader, become follower
        _logger.info(
            "Received valid AppendEntries as candidate, becoming follower",
            {{"node_id", node_id_to_string(_node_id)}, {"term", std::to_string(_current_term)}});

        become_follower(_current_term);
    }

    // Reset election timer on valid AppendEntries (§5.2)
    reset_election_timer();

    // `.kiro/specs/raft-pre-vote/`: this is the ONLY place that updates
    // _last_leader_contact — deliberately not shared with
    // reset_election_timer(), which is also called from this node's own
    // become_candidate()/become_leader()/vote-granting paths (see
    // handle_request_pre_vote()'s comment for why that distinction matters).
    _last_leader_contact = std::chrono::steady_clock::now();

    // Track the current leader for ClusterJoin redirect responses and notify
    // the reconnect thread that peer contact has been established. Written
    // under both mutexes (this one is already held): the other readers take
    // _mutex, but run_reconnect() reads it under _reconnect_cv_mutex alone,
    // and a write under _mutex only let that thread see a torn optional
    // (found by ThreadSanitizer, November 9, 2026).
    {
        std::lock_guard<std::mutex> lk(_reconnect_cv_mutex);
        _known_leader = request.leader_id();
        _reconnect_cv.notify_all();
    }
    _known_leader_term = _current_term;

    // Rules 3-5 (consistency check, conflict-truncation, append) — extracted into
    // append_entries_with_consistency_check() (.kiro/specs/peer2peer-log-replication/,
    // Requirement 6.1) so the peer-to-peer fetch path shares this exact logic.
    pending_barrier pending;
    append_entries_response_type response;
    try {
        response = append_entries_with_consistency_check(
            request.prev_log_index(), request.prev_log_term(), request.entries(), pending);
    } catch (const std::exception& e) {
        // A refused write. The entries stored before it are in the log and
        // await a barrier the leader's retry takes (cover_held_entries_locked);
        // the refused one and those after it are in neither. Answered as a
        // failure, and logged: a transport that drops a throwing handler's
        // request (the simulator does) would otherwise hide it entirely.
        _logger.error("AppendEntries could not store its entries",
                      {{"node_id", node_id_to_string(_node_id)},
                       {"prev_log_index", std::to_string(request.prev_log_index())},
                       {"entries", std::to_string(request.entries().size())},
                       {"error", e.what()}});
        return append_entries_response_type{_current_term, false, std::nullopt, std::nullopt};
    }
    if (!response.success()) {
        return response;
    }
    cover_held_entries_locked(
        pending, request.prev_log_index() + static_cast<log_index_type>(request.entries().size()));

    // Requirement 1.2: the barrier is taken **before** this returns success.
    // Returning success is the follower's promise to the leader that it holds
    // these entries, and the leader counts that promise toward a commit — so
    // it is the exact boundary Raft's safety argument needs the fsync to be
    // on the other side of.
    //
    // The lock is released across the wait so that a concurrent AppendEntries
    // for another group sharing this engine can join the same barrier, which
    // is the whole of Requirement 3.2.
    //
    // The lock is released **only when the barrier can actually block**. For a
    // memory engine, or a file engine configured without barriers, there is no
    // syscall to wait for and nothing to coalesce with, so breaking the
    // critical section open would introduce a new interleaving window in every
    // existing test and buy nothing (Requirements 5.1, 5.2).
    if (pending._any) {
        bool durable = false;
        const auto term_before_barrier = _current_term;
        if (barrier_can_block()) {
            lock.unlock();
            durable = take_barrier(pending);
            lock.lock();
        } else {
            durable = take_barrier(pending);
        }
        if (!durable) {
            // Requirement 1.5: not advertised. The leader retries, and the
            // entries stay in this node's log — they are simply not counted
            // as held until a barrier does cover them.
            return append_entries_response_type{_current_term, false, std::nullopt, std::nullopt};
        }
        // With `_mutex` released, a newer leader may have been heard from:
        // its AppendEntries can have truncated the entries this request
        // brought and replaced them with its own. Answering success now, in
        // the old term, told the old leader this node held entries it had
        // just thrown away, and the old leader counted that toward a commit
        // the new leader's log does not contain: an acknowledged write lost.
        // Answer in the current term instead, which also steps that leader
        // down.
        const bool still_held = mark_durable_locked(pending);
        if (!still_held || _current_term != term_before_barrier) {
            _logger.info("AppendEntries outlived by a newer term or truncation during its barrier",
                         {{"node_id", node_id_to_string(_node_id)},
                          {"request_term", std::to_string(request.term())},
                          {"current_term", std::to_string(_current_term)}});
            return append_entries_response_type{_current_term, false, std::nullopt, std::nullopt};
        }
    }

    // Rule 6: If leaderCommit > commitIndex, set commitIndex = min(leaderCommit, index of last new
    // entry)
    if (request.leader_commit() > _commit_index) {
        auto old_commit_index = _commit_index;
        // "index of last NEW entry" (Figure 2), i.e. the last index this
        // RPC actually verified against the leader — NOT get_last_log_index().
        // A follower can hold stale entries from an older term beyond that
        // point (the consistency check only proves the prefix through
        // prev_log_index + entries.size()); using the whole log committed and
        // applied those unverified entries whenever leader_commit reached
        // past them, diverging this replica's state machine.
        auto last_new_index =
            request.prev_log_index() + static_cast<log_index_type>(request.entries().size());
        _commit_index = std::max(_commit_index, std::min(request.leader_commit(), last_new_index));

        _logger.debug("Updated commit index",
                      {{"node_id", node_id_to_string(_node_id)},
                       {"old_commit_index", std::to_string(old_commit_index)},
                       {"new_commit_index", std::to_string(_commit_index)},
                       {"leader_commit", std::to_string(request.leader_commit())}});

        // Apply newly committed entries to state machine
        apply_committed_entries();
    } else if (_last_applied < _commit_index) {
        // raft-consensus Requirement 19.5: an applied index that lags the
        // commit index catches up. Under application_failure_policy::halt a
        // failed apply() leaves exactly that lag behind, and without this
        // branch only a later commit-index advance would retry it, so a
        // follower stayed behind for as long as the cluster took no writes.
        apply_committed_entries();
    }

    // A batch-limited apply can leave entries for the next request, and a
    // follower still being sent the log has a commit index short of the
    // leader's: neither is caught up yet.
    if (_commit_index >= request.leader_commit() && _last_applied >= _commit_index) {
        _last_caught_up = std::chrono::steady_clock::now();
    }

    _logger.debug("AppendEntries succeeded",
                  {{"node_id", node_id_to_string(_node_id)},
                   {"last_log_index", std::to_string(get_last_log_index())},
                   {"commit_index", std::to_string(_commit_index)}});

    _metrics.set_metric_name("raft_append_entries_accepted");
    _metrics.add_dimension("node_id", node_id_to_string(_node_id));
    _metrics.add_dimension("entries_appended", std::to_string(request.entries().size()));
    _metrics.add_one();
    _metrics.emit();

    return response;
}

template<raft_types Types>

auto node<Types>::append_entries_with_consistency_check(log_index_type prev_log_index,
                                                        term_id_type prev_log_term,
                                                        const std::vector<log_entry_type>& entries,
                                                        pending_barrier& pending)
    -> append_entries_response_type {
    // Rule 3: Reply false if log doesn't contain an entry at prevLogIndex whose term matches
    // prevLogTerm (§5.3)
    if (prev_log_index > 0) {
        // Check if we have an entry at prevLogIndex
        if (prev_log_index > get_last_log_index()) {
            // We don't have enough entries
            _logger.debug("Rejecting AppendEntries: log too short",
                          {{"node_id", node_id_to_string(_node_id)},
                           {"prev_log_index", std::to_string(prev_log_index)},
                           {"last_log_index", std::to_string(get_last_log_index())}});

            _metrics.set_metric_name("raft_append_entries_rejected");
            _metrics.add_dimension("node_id", node_id_to_string(_node_id));
            _metrics.add_dimension("reason", "log_too_short");
            _metrics.add_one();
            _metrics.emit();

            // Return conflict information for faster log backtracking
            auto conflict_index = get_last_log_index() + 1;
            return append_entries_response_type{_current_term, false, conflict_index, std::nullopt};
        }

        // Check if the term at prevLogIndex matches prevLogTerm. The snapshot
        // boundary counts: an entry compacted into the snapshot was
        // committed, so it matches by the Log Matching property.
        auto prev_entry = get_log_entry(prev_log_index);
        const bool at_boundary = !prev_entry.has_value() && prev_log_index == _snapshot_index &&
                                 prev_log_term == _snapshot_term;
        if (!at_boundary && (!prev_entry.has_value() || prev_entry->term() != prev_log_term)) {
            // Term mismatch at prevLogIndex
            auto conflict_term = prev_entry.has_value() ? prev_entry->term() : term_id_type{0};

            _logger.debug("Rejecting AppendEntries: term mismatch at prevLogIndex",
                          {{"node_id", node_id_to_string(_node_id)},
                           {"prev_log_index", std::to_string(prev_log_index)},
                           {"expected_term", std::to_string(prev_log_term)},
                           {"actual_term", std::to_string(conflict_term)}});

            _metrics.set_metric_name("raft_append_entries_rejected");
            _metrics.add_dimension("node_id", node_id_to_string(_node_id));
            _metrics.add_dimension("reason", "term_mismatch");
            _metrics.add_one();
            _metrics.emit();

            // Find the first index of the conflicting term for faster backtracking
            log_index_type conflict_index = prev_log_index;
            if (prev_entry.has_value()) {
                // Search backwards to find first entry with this term
                for (log_index_type i = prev_log_index; i > 0; --i) {
                    auto entry = get_log_entry(i);
                    if (!entry.has_value() || entry->term() != conflict_term) {
                        conflict_index = i + 1;
                        break;
                    }
                    if (i == 1) {
                        conflict_index = 1;
                    }
                }
            }

            return append_entries_response_type{_current_term, false, conflict_index,
                                                conflict_term};
        }
    }

    // Rule 4: If an existing entry conflicts with a new one (same index but different terms),
    // delete the existing entry and all that follow it (§5.3)
    bool log_modified = false;
    for (std::size_t i = 0; i < entries.size(); ++i) {
        const auto& new_entry = entries[i];
        auto entry_index = prev_log_index + i + 1;

        // Check if we have an entry at this index
        if (entry_index <= get_last_log_index()) {
            auto existing_entry = get_log_entry(entry_index);
            if (existing_entry.has_value() && existing_entry->term() != new_entry.term()) {
                // A committed entry can never conflict with a legitimate
                // leader's log (Leader Completeness, §5.4). Only a forged or
                // buggy sender can get here, and truncating would rewrite
                // history this node already applied — refuse instead.
                if (entry_index <= _commit_index) {
                    _logger.error("Rejecting AppendEntries that conflicts with a committed entry",
                                  {{"node_id", node_id_to_string(_node_id)},
                                   {"conflict_index", std::to_string(entry_index)},
                                   {"commit_index", std::to_string(_commit_index)}});
                    return append_entries_response_type{_current_term, false, std::nullopt,
                                                        std::nullopt};
                }
                // Conflict detected - delete this entry and all that follow
                _logger.info("Detected log conflict, truncating log",
                             {{"node_id", node_id_to_string(_node_id)},
                              {"conflict_index", std::to_string(entry_index)},
                              {"existing_term", std::to_string(existing_entry->term())},
                              {"new_term", std::to_string(new_entry.term())}});

                // Truncate log from conflict point. The vector position is
                // relative to the first retained entry, not to index 1: after
                // a snapshot/compaction `_log.front().index()` is > 1, and the
                // old `begin() + (entry_index - 1)` then pointed past end()
                // (undefined behaviour) or at the wrong entry.
                // existing_entry.has_value() guarantees entry_index lies
                // within [front().index(), back().index()].
                _log.erase(
                    _log.begin() + static_cast<std::ptrdiff_t>(entry_index - _log.front().index()),
                    _log.end());
                log_modified = true;

                // Persist truncation
                _persistence.truncate_log(entry_index);
                ++_log_truncations;
                // Entries that no longer exist cannot be durable. Without this
                // the watermark would still name a truncated index and a later
                // barrier would appear to have covered entries this node threw
                // away.
                if (_durable_log_index >= entry_index) {
                    _durable_log_index = entry_index - 1;
                }
                // Their sequences are discarded with them; a barrier on one
                // could never succeed.
                _undurable_seqs.erase(_undurable_seqs.lower_bound(entry_index),
                                      _undurable_seqs.end());
                break;
            }
        }
    }

    // Rule 5: Append any new entries not already in the log. They are a
    // suffix of `entries`: everything from the first index past the last one
    // this log holds.
    for (std::size_t i = 0; i < entries.size(); ++i) {
        if (prev_log_index + i + 1 > get_last_log_index()) {
            // One barrier covers every entry this RPC brought — the caller
            // takes it before returning success, which is the follower's
            // response boundary (Requirement 1.2). An AppendEntries carrying
            // four entries therefore costs one fsync, not four; on an engine
            // without a barrier but with bulk appends it costs one
            // append_log_entries call.
            const std::span<const log_entry_type> run(entries.data() + i, entries.size() - i);
            persist_and_append_run(run, pending);
            log_modified = true;

            _logger.debug("Appended new log entries",
                          {{"node_id", node_id_to_string(_node_id)},
                           {"first_index", std::to_string(prev_log_index + i + 1)},
                           {"count", std::to_string(run.size())}});
            break;
        }
    }

    // After any log modification (truncation or append), rescan backward for the most recent
    // configuration entry and update _configuration.  This handles both the "follower receives
    // a config entry" path and the "log is truncated past a config entry" path in one place.
    // Applies identically whether entries arrived from the leader or a peer
    // (.kiro/specs/peer2peer-log-replication/design.md Property 2/3) — nothing about
    // this rescan is leader-specific.
    if (log_modified) {
        cluster_configuration_type reverted = _boot_configuration;
        for (auto it = _log.rbegin(); it != _log.rend(); ++it) {
            if (it->type() == entry_type::configuration) {
                reverted = deserialize_configuration<node_id_type>(it->command());
                adopt_replicated_placement(it->command());
                break;
            }
        }
        _configuration = reverted;
        sync_peer2peer_membership();
        // No term write here: the term only changes in become_follower(),
        // which stores it before this node answers.
    }

    return append_entries_response_type{_current_term, true, std::nullopt, std::nullopt};
}

template<raft_types Types>

auto node<Types>::handle_install_snapshot(const install_snapshot_request_type& request)
    -> install_snapshot_response_type {
    std::lock_guard<std::mutex> lock(_mutex);

    _logger.debug("Received InstallSnapshot RPC",
                  {{"node_id", node_id_to_string(_node_id)},
                   {"from_leader", node_id_to_string(request.leader_id())},
                   {"request_term", std::to_string(request.term())},
                   {"current_term", std::to_string(_current_term)},
                   {"last_included_index", std::to_string(request.last_included_index())},
                   {"last_included_term", std::to_string(request.last_included_term())},
                   {"offset", std::to_string(request.offset())},
                   {"data_size", std::to_string(request.data().size())},
                   {"done", request.done() ? "true" : "false"}});

    // Emit metrics for InstallSnapshot received
    _metrics.set_metric_name("raft_install_snapshot_received");
    _metrics.add_dimension("node_id", node_id_to_string(_node_id));
    _metrics.add_dimension("is_first_chunk", request.offset() == 0 ? "true" : "false");
    _metrics.add_dimension("is_last_chunk", request.done() ? "true" : "false");
    _metrics.add_one();
    _metrics.emit();

    // Rule 1: Reply immediately if term < currentTerm (§7)
    if (request.term() < _current_term) {
        _logger.debug("Rejecting InstallSnapshot: request term < current term",
                      {{"node_id", node_id_to_string(_node_id)},
                       {"request_term", std::to_string(request.term())},
                       {"current_term", std::to_string(_current_term)}});

        emit_install_snapshot_rejected(install_snapshot_reject_reason::stale_term);
        return install_snapshot_response_locked(install_snapshot_reject_reason::stale_term);
    }

    // Rule 2: If request term > current term, update current term and become follower
    if (request.term() > _current_term) {
        _logger.info("Discovered higher term in InstallSnapshot, becoming follower",
                     {{"node_id", node_id_to_string(_node_id)},
                      {"old_term", std::to_string(_current_term)},
                      {"new_term", std::to_string(request.term())}});

        become_follower(request.term());
    }

    // Reset election timer on valid InstallSnapshot
    reset_election_timer();

    // A persistent group takes format-1 transfers only, staged as files and
    // ingested by its state machine (file-install-snapshot Requirements 3
    // and 4); a byte-buffer group takes format 0 only (Requirement 4.3).
    if constexpr (k_persistent_state) {
        return handle_format1_install_snapshot_locked(request);
    }
    if constexpr (requires { request.format(); }) {
        if (request.format() != install_snapshot_format::byte_buffer) {
            _logger.warning("Rejecting InstallSnapshot: format 1 sent to a byte-buffer group",
                            {{"node_id", node_id_to_string(_node_id)},
                             {"from_leader", node_id_to_string(request.leader_id())},
                             {"format", std::to_string(request.format())}});
            emit_install_snapshot_rejected(install_snapshot_reject_reason::format_mismatch);
            return install_snapshot_response_locked(
                install_snapshot_reject_reason::format_mismatch);
        }
    }

    // Rule 3: Create new snapshot file if first chunk (offset is 0)
    // For simplicity, we'll accumulate chunks in memory and install when done
    // In production, you'd want to write chunks to disk incrementally
    //
    // The buffer is a MEMBER, not a function-local static keyed by node id.
    // It was the latter, which is a process-wide table shared by every
    // `node<Types>` instance of this instantiation. That was survivable while
    // one process hosted one Raft group; under multi-Raft
    // (`.kiro/specs/multi-raft/`) every group's replica on a host carries the
    // SAME node id, so all of them collided on one entry and one group's
    // snapshot overwrote another's mid-transfer — a replica silently ending up
    // with a different shard's state, which no Raft-level invariant re-checks.
    // It was also mutated without synchronisation from several threads.

    if (request.offset() == 0) {
        // First chunk - initialize buffer
        _snapshot_buffer = request.data();
        _snapshot_buffer_open = true;

        _logger.debug("Started receiving snapshot",
                      {{"node_id", node_id_to_string(_node_id)},
                       {"last_included_index", std::to_string(request.last_included_index())},
                       {"last_included_term", std::to_string(request.last_included_term())},
                       {"first_chunk_size", std::to_string(request.data().size())}});
    } else {
        // Subsequent chunk - append to buffer
        if (!_snapshot_buffer_open) {
            // Missing first chunk - reject
            _logger.error("Received snapshot chunk without first chunk",
                          {{"node_id", node_id_to_string(_node_id)},
                           {"offset", std::to_string(request.offset())}});

            emit_install_snapshot_rejected(install_snapshot_reject_reason::missing_first_chunk);
            return install_snapshot_response_locked(
                install_snapshot_reject_reason::missing_first_chunk);
        }

        auto& buffer = _snapshot_buffer;
        if (buffer.size() != request.offset()) {
            // Offset mismatch - reject
            _logger.error("Snapshot chunk offset mismatch",
                          {{"node_id", node_id_to_string(_node_id)},
                           {"expected_offset", std::to_string(buffer.size())},
                           {"actual_offset", std::to_string(request.offset())}});

            emit_install_snapshot_rejected(install_snapshot_reject_reason::offset_mismatch);
            return install_snapshot_response_locked(install_snapshot_reject_reason::offset_mismatch,
                                                    buffer.size());
        }

        // Append chunk data
        buffer.insert(buffer.end(), request.data().begin(), request.data().end());

        _logger.debug("Received snapshot chunk",
                      {{"node_id", node_id_to_string(_node_id)},
                       {"offset", std::to_string(request.offset())},
                       {"chunk_size", std::to_string(request.data().size())},
                       {"total_size", std::to_string(buffer.size())}});
    }

    // Rule 4: Reply and wait for more data chunks if done is false
    if (!request.done()) {
        _logger.debug("Waiting for more snapshot chunks",
                      {{"node_id", node_id_to_string(_node_id)},
                       {"bytes_received", std::to_string(_snapshot_buffer.size())}});

        return install_snapshot_response_type{_current_term};
    }

    // A snapshot that does not reach past what this node has already
    // committed carries nothing new — and installing it would roll the state
    // machine BACK to an older point (a delayed or duplicated InstallSnapshot
    // from a legitimate leader, or a replayed one). Drop it.
    if (request.last_included_index() <= _commit_index) {
        _logger.info("Ignoring stale InstallSnapshot at or below commit index",
                     {{"node_id", node_id_to_string(_node_id)},
                      {"last_included_index", std::to_string(request.last_included_index())},
                      {"commit_index", std::to_string(_commit_index)}});
        _snapshot_buffer.clear();
        _snapshot_buffer.shrink_to_fit();
        _snapshot_buffer_open = false;

        emit_install_snapshot_rejected(install_snapshot_reject_reason::stale_snapshot);
        return install_snapshot_response_locked(install_snapshot_reject_reason::stale_snapshot);
    }

    // Rule 5: Save snapshot file, discard any existing or partial snapshot with smaller index
    auto& complete_snapshot_data = _snapshot_buffer;

    _logger.info("Installing complete snapshot",
                 {{"node_id", node_id_to_string(_node_id)},
                  {"last_included_index", std::to_string(request.last_included_index())},
                  {"last_included_term", std::to_string(request.last_included_term())},
                  {"snapshot_size", std::to_string(complete_snapshot_data.size())}});

    // Create snapshot object
    snapshot_type snap{
        request.last_included_index(), request.last_included_term(),
        _configuration,  // Use current configuration (leader will send updated config if needed)
        complete_snapshot_data};

    complete_snapshot_install_locked(snap, _snapshot_buffer.size());

    _snapshot_buffer.clear();
    _snapshot_buffer.shrink_to_fit();
    _snapshot_buffer_open = false;

    // Rule 9: Reply with current term
    return install_snapshot_response_type{_current_term};
}

template<raft_types Types>
auto node<Types>::complete_snapshot_install_locked(const snapshot_type& snap,
                                                   std::size_t installed_bytes) -> void {
    // Rule 6: If existing log entry has same index and term as snapshot's last included entry,
    // retain log entries following it and reply
    bool retain_log = false;
    if (snap.last_included_index() <= get_last_log_index()) {
        auto entry_at_snapshot_index = get_log_entry(snap.last_included_index());
        if (entry_at_snapshot_index.has_value() &&
            entry_at_snapshot_index->term() == snap.last_included_term()) {
            // Log entry matches snapshot - retain entries after snapshot
            retain_log = true;

            _logger.debug("Retaining log entries after snapshot",
                          {{"node_id", node_id_to_string(_node_id)},
                           {"snapshot_index", std::to_string(snap.last_included_index())},
                           {"last_log_index", std::to_string(get_last_log_index())}});
        }
    }

    // Rule 8: Reset state machine using snapshot contents. Done BEFORE the log
    // is touched: a state machine may reject snapshot contents it cannot
    // trust (restore_from_snapshot throws — e.g. ca_state_machine refusing to
    // replace an already-bootstrapped root), and that rejection must leave
    // this node exactly as it was. Truncating first used to destroy the log
    // even when the restore then failed. install_snapshot() also drops the
    // in-memory entries the snapshot covers (index <= last_included_index).
    install_snapshot(snap);

    // Rule 7: Discard the entire log if no matching entry exists
    if (!retain_log) {
        _logger.info("Discarding entire log for snapshot installation",
                     {{"node_id", node_id_to_string(_node_id)},
                      {"old_log_size", std::to_string(_log.size())},
                      {"snapshot_index", std::to_string(snap.last_included_index())}});

        _log.clear();
        _persistence.truncate_log(1);  // Clear all log entries
        ++_log_truncations;
    } else {
        // Retain entries after the snapshot index: drop only the persisted
        // prefix the snapshot now covers. (This used to call
        // truncate_log(last_included_index + 1), which deletes entries >= that
        // index — i.e. exactly the entries being retained — so they vanished
        // from disk and were lost on the next restart.)
        _persistence.delete_log_entries_before(snap.last_included_index() + 1);
    }

    // Update commit index and last applied to snapshot's last included index
    _commit_index = std::max(_commit_index, snap.last_included_index());
    _last_applied = snap.last_included_index();

    // Persist snapshot
    _persistence.save_snapshot(snap);
    persist_term_locked();

    // The snapshot covers everything through its last included index, and the
    // truncation above may have removed entries the watermark named. Clamp to
    // what is still in the log, then raise to the snapshot point — retained
    // entries above it keep whatever durability they already had rather than
    // being credited with the snapshot's.
    _durable_log_index =
        std::max(snap.last_included_index(), std::min(_durable_log_index, get_last_log_index()));
    // Sequences of entries the snapshot covers or the truncation removed are
    // discarded by the engine; none may be barriered on again.
    _undurable_seqs.erase(_undurable_seqs.upper_bound(get_last_log_index()), _undurable_seqs.end());
    _undurable_seqs.erase(_undurable_seqs.begin(), _undurable_seqs.upper_bound(_durable_log_index));

    _logger.info("Successfully installed snapshot",
                 {{"node_id", node_id_to_string(_node_id)},
                  {"last_included_index", std::to_string(snap.last_included_index())},
                  {"last_included_term", std::to_string(snap.last_included_term())},
                  {"commit_index", std::to_string(_commit_index)},
                  {"last_applied", std::to_string(_last_applied)},
                  {"remaining_log_entries", std::to_string(_log.size())}});

    _metrics.set_metric_name("raft_install_snapshot_success");
    _metrics.add_dimension("node_id", node_id_to_string(_node_id));
    _metrics.add_dimension("snapshot_size", std::to_string(installed_bytes));
    _metrics.add_one();
    _metrics.emit();
}

template<raft_types Types>
auto node<Types>::install_snapshot_response_locked(
    std::optional<install_snapshot_reject_reason> reason,
    std::optional<std::uint64_t> bytes_received) const -> install_snapshot_response_type {
    install_snapshot_response_type response{_current_term};
    if constexpr (requires {
                      response._reject_reason;
                      response._bytes_received;
                  }) {
        response._reject_reason = reason;
        response._bytes_received = bytes_received;
    }
    return response;
}

template<raft_types Types>
auto node<Types>::emit_install_snapshot_rejected(install_snapshot_reject_reason reason) -> void {
    _metrics.set_metric_name("raft_install_snapshot_rejected");
    _metrics.add_dimension("node_id", node_id_to_string(_node_id));
    _metrics.add_dimension("reason", std::string(to_string(reason)));
    _metrics.add_one();
    _metrics.emit();
}

template<raft_types Types>
auto node<Types>::abandon_format1_transfer_locked(std::string_view why) -> void {
    if constexpr (k_persistent_state) {
        if (!_format1_transfer.has_value()) {
            return;
        }
        const auto dir = _format1_transfer->writer->directory();
        _logger.info(
            "Abandoning staged snapshot transfer",
            {{"node_id", node_id_to_string(_node_id)},
             {"last_included_index", std::to_string(_format1_transfer->index)},
             {"last_included_term", std::to_string(_format1_transfer->term)},
             {"bytes_received", std::to_string(_format1_transfer->writer->bytes_received())},
             {"why", std::string(why)}});
        _format1_transfer.reset();
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
        if (ec) {
            _logger.warning("Could not delete a snapshot staging directory",
                            {{"node_id", node_id_to_string(_node_id)},
                             {"directory", dir.string()},
                             {"error", ec.message()}});
        }
    } else {
        (void)why;
    }
}

template<raft_types Types> auto node<Types>::remove_stale_staging_directories() -> void {
    const auto& root = _config.snapshot_staging_directory();
    if (root.empty()) {
        return;
    }
    std::error_code ec;
    if (!std::filesystem::is_directory(root, ec)) {
        return;
    }
    std::size_t removed = 0;
    for (const auto& entry : std::filesystem::directory_iterator(root, ec)) {
        const auto name = entry.path().filename().string();
        if (name.starts_with(k_snapshot_staging_prefix) ||
            name.starts_with(checkpoint_registry::k_prefix)) {
            std::error_code rm;
            std::filesystem::remove_all(entry.path(), rm);
            if (rm) {
                _logger.warning("Could not delete a snapshot staging directory",
                                {{"node_id", node_id_to_string(_node_id)},
                                 {"directory", entry.path().string()},
                                 {"error", rm.message()}});
            } else {
                ++removed;
            }
        }
    }
    if (removed > 0) {
        _logger.info("Deleted snapshot staging directories left by an earlier run",
                     {{"node_id", node_id_to_string(_node_id)},
                      {"count", std::to_string(removed)},
                      {"directory", root.string()}});
    }
}

template<raft_types Types>
auto node<Types>::handle_format1_install_snapshot_locked(
    const install_snapshot_request_type& request) -> install_snapshot_response_type {
    if constexpr (!k_persistent_state) {
        (void)request;
        throw std::logic_error("format-1 InstallSnapshot on a byte-buffer group");
    } else {
        static_assert(
            requires {
                request.format();
                request.manifest();
            },
            "a persistent state machine needs an InstallSnapshot request with format() and "
            "manifest() (file-install-snapshot Requirement 1)");

        const auto index = request.last_included_index();
        const auto term = request.last_included_term();
        const auto received = [&]() -> std::optional<std::uint64_t> {
            if (_format1_transfer.has_value()) {
                return _format1_transfer->writer->bytes_received();
            }
            return std::nullopt;
        };
        const auto reject = [&](install_snapshot_reject_reason reason, const std::string& detail) {
            _logger.warning("Rejecting format-1 InstallSnapshot",
                            {{"node_id", node_id_to_string(_node_id)},
                             {"reason", std::string(to_string(reason))},
                             {"detail", detail},
                             {"last_included_index", std::to_string(index)},
                             {"offset", std::to_string(request.offset())}});
            emit_install_snapshot_rejected(reason);
            return install_snapshot_response_locked(reason, received());
        };
        // Whether the request belongs to a newer transfer than the staged
        // one: a newer leader, or the same leader's later snapshot.
        const auto newer_than_staged = [&]() {
            const auto& t = *_format1_transfer;
            if (request.term() != t.leader_term) {
                return request.term() > t.leader_term;
            }
            return std::pair{index, term} > std::pair{t.index, t.term};
        };
        const auto same_as_staged = [&]() {
            const auto& t = *_format1_transfer;
            return request.term() == t.leader_term && index == t.index && term == t.term;
        };

        // Requirement 4.3.
        if (request.format() != install_snapshot_format::file_set) {
            return reject(install_snapshot_reject_reason::format_mismatch,
                          "a persistent group installs format-1 snapshots only");
        }
        if (_config.snapshot_staging_directory().empty()) {
            return reject(install_snapshot_reject_reason::io_error,
                          "no snapshot_staging_directory is configured");
        }

        // Run a step of the writer, turning its failures into rejections. A
        // checksum or I/O failure poisons the staged files, so the transfer
        // is abandoned; an offset mismatch leaves it, so the leader can go on
        // from bytes_received.
        std::optional<install_snapshot_response_type> failure;
        const auto guarded = [&](auto&& step) -> bool {
            try {
                step();
                return true;
            } catch (const snapshot_stream_error& e) {
                const auto r = e.reason();
                if (r != install_snapshot_reject_reason::offset_mismatch) {
                    abandon_format1_transfer_locked(e.what());
                }
                failure = reject(r, e.what());
            } catch (const snapshot_manifest_error& e) {
                abandon_format1_transfer_locked(e.what());
                failure = reject(install_snapshot_reject_reason::manifest_invalid, e.what());
            } catch (const std::exception& e) {
                abandon_format1_transfer_locked(e.what());
                failure = reject(install_snapshot_reject_reason::io_error, e.what());
            }
            return false;
        };

        std::optional<snapshot_manifest> manifest;
        if (request.offset() == 0) {
            // A first chunk starts a transfer. A stale one is refused before
            // anything is written (the same rule format 0 applies on `done`).
            if (index <= _commit_index) {
                return reject(install_snapshot_reject_reason::stale_snapshot,
                              "at or below commit index " + std::to_string(_commit_index));
            }
            const auto& encoded = request.manifest();
            if (encoded.empty()) {
                return reject(install_snapshot_reject_reason::manifest_invalid,
                              "the first chunk carries no manifest");
            }
            if (!guarded([&] {
                    manifest = snapshot_manifest::decode(std::string_view(
                        reinterpret_cast<const char*>(encoded.data()), encoded.size()));
                })) {
                return *failure;
            }
            if (_format1_transfer.has_value()) {
                auto& staged = *_format1_transfer;
                const bool same_checkpoint =
                    index == staged.index && term == staged.term &&
                    manifest->digest() == staged.writer->manifest().digest();
                if (same_checkpoint) {
                    // Requirements 6.1 and 6.2: the leader started this
                    // checkpoint over (a chunk failed or timed out, or it is
                    // a new leader with the same files). Keep what is staged
                    // and say how far it got; the leader goes on from there.
                    staged.leader_term = std::max(staged.leader_term, request.term());
                    const auto have = staged.writer->bytes_received();
                    if (have > 0) {
                        _logger.info("Resuming a staged format-1 snapshot",
                                     {{"node_id", node_id_to_string(_node_id)},
                                      {"last_included_index", std::to_string(index)},
                                      {"bytes_received", std::to_string(have)}});
                        _metrics.set_metric_name("raft_install_snapshot_resumed");
                        _metrics.add_dimension("node_id", node_id_to_string(_node_id));
                        _metrics.add_one();
                        _metrics.emit();
                        return install_snapshot_response_locked(
                            install_snapshot_reject_reason::offset_mismatch, have);
                    }
                } else if (!same_as_staged() && !newer_than_staged()) {
                    // A delayed first chunk of an older transfer.
                    return reject(install_snapshot_reject_reason::stale_snapshot,
                                  "older than the transfer being staged");
                } else {
                    // Requirement 3.4.
                    abandon_format1_transfer_locked("a newer transfer started");
                }
            }
        }
        if (request.offset() == 0 && !_format1_transfer.has_value()) {
            const auto digest = manifest->digest();
            std::string tag;
            for (std::size_t i = 0; i < 8; ++i) {
                tag += std::format("{:02x}", digest[i]);
            }
            const auto dir = _config.snapshot_staging_directory() /
                             std::format("{}{}-{}-{}", k_snapshot_staging_prefix, index, term, tag);
            snapshot_stream_writer_options options;
            options.disk_margin_bytes = _config.snapshot_disk_margin_bytes();
            std::unique_ptr<snapshot_stream_writer> writer;
            if (!guarded([&] {
                    std::filesystem::create_directories(_config.snapshot_staging_directory());
                    // A directory of this name can only be the leftover of an
                    // abandoned identical transfer whose delete failed.
                    std::filesystem::remove_all(dir);
                    writer = snapshot_stream_writer::create(dir, std::move(*manifest), options);
                })) {
                return *failure;
            }
            _format1_transfer.emplace(
                format1_transfer{std::move(writer), index, term, request.term()});
            _logger.info(
                "Started staging a format-1 snapshot",
                {{"node_id", node_id_to_string(_node_id)},
                 {"last_included_index", std::to_string(index)},
                 {"last_included_term", std::to_string(term)},
                 {"total_bytes", std::to_string(_format1_transfer->writer->total_bytes())},
                 {"files", std::to_string(_format1_transfer->writer->manifest().files.size())},
                 {"directory", dir.string()}});
        } else if (!_format1_transfer.has_value()) {
            return reject(install_snapshot_reject_reason::missing_first_chunk,
                          "no transfer is being staged");
        } else if (!same_as_staged()) {
            if (!newer_than_staged()) {
                return reject(install_snapshot_reject_reason::stale_snapshot,
                              "older than the transfer being staged");
            }
            abandon_format1_transfer_locked("a newer transfer started");
            return reject(install_snapshot_reject_reason::missing_first_chunk,
                          "a newer transfer must start from offset 0");
        }

        auto& transfer = *_format1_transfer;
        if (!guarded([&] {
                // Failpoint (file-install-snapshot Requirement 8.1): a chunk
                // damaged in transit. The file it completes fails its
                // SHA-256 and the transfer is refused with `checksum`.
                if (fiu_fail("raft/snapshot/corrupt_chunk") != 0 && !request.data().empty()) {
                    auto damaged = request.data();
                    damaged.front() =
                        static_cast<std::byte>(~std::to_integer<unsigned>(damaged.front()));
                    transfer.writer->write(request.offset(), damaged);
                    return;
                }
                transfer.writer->write(request.offset(), request.data());
            })) {
            return *failure;
        }

        // Rule 4: more to come.
        if (!request.done()) {
            return install_snapshot_response_locked(std::nullopt,
                                                    _format1_transfer->writer->bytes_received());
        }

        if (!_format1_transfer->writer->complete()) {
            return reject(install_snapshot_reject_reason::offset_mismatch,
                          "done before the stream is complete");
        }
        // Rule 5's staleness check, as format 0 applies it: the commit index
        // may have moved past the snapshot while it streamed.
        if (index <= _commit_index) {
            abandon_format1_transfer_locked("stale on completion");
            emit_install_snapshot_rejected(install_snapshot_reject_reason::stale_snapshot);
            return install_snapshot_response_locked(install_snapshot_reject_reason::stale_snapshot);
        }
        if (!guarded([&] { _format1_transfer->writer->finish(); })) {
            return *failure;
        }

        // Requirement 4.1: ingest under the node mutex, then the metadata
        // snapshot and the log rule. A crash between the two is safe
        // (Requirement 4.2): restart takes the applied index from the
        // engine, which already says `index`.
        const auto dir = _format1_transfer->writer->directory();
        const auto total = _format1_transfer->writer->total_bytes();
        _logger.info("Installing staged format-1 snapshot",
                     {{"node_id", node_id_to_string(_node_id)},
                      {"last_included_index", std::to_string(index)},
                      {"last_included_term", std::to_string(term)},
                      {"total_bytes", std::to_string(total)}});
        if (!guarded([&] {
                _state_machine.ingest(dir, _format1_transfer->writer->manifest(), index);
            })) {
            return *failure;
        }
        // Failpoint (Requirement 8.1): the follower dies after the engine
        // has the snapshot and before the metadata is saved. The node
        // object is torn down by the test; restart must take the engine's
        // applied index (Requirement 4.2).
        fiu_do_on("raft/snapshot/crash_after_ingest",
                  throw std::runtime_error("chaos: crash after ingest"););
        snapshot_type snap{index, term, _configuration, persistent_snapshot_marker()};
        try {
            complete_snapshot_install_locked(snap, static_cast<std::size_t>(total));
        } catch (...) {
            abandon_format1_transfer_locked("install failed after ingest");
            throw;
        }
        abandon_format1_transfer_locked("installed");
        return install_snapshot_response_locked(std::nullopt, total);
    }
}

template<raft_types Types>

auto node<Types>::reset_election_timer() -> void {
    _last_heartbeat = std::chrono::steady_clock::now();
}

template<raft_types Types>

auto node<Types>::election_timeout_elapsed() const -> bool {
    auto now = std::chrono::steady_clock::now();
    auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(now - _last_heartbeat);
    return elapsed >= _election_timeout;
}

template<raft_types Types>

auto node<Types>::heartbeat_timeout_elapsed() const -> bool {
    auto now = std::chrono::steady_clock::now();
    auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(now - _last_heartbeat);
    return elapsed >= _heartbeat_interval;
}

template<raft_types Types>

auto node<Types>::send_heartbeats() -> void {
    // Called without _mutex held (check_heartbeat_timeout released it).
    {
        std::lock_guard<std::mutex> lock(_mutex);
        if (_state != kythira::server_state::leader) {
            return;
        }
        _logger.debug("Sending heartbeats/replication to followers",
                      {{"node_id", node_id_to_string(_node_id)},
                       {"term", std::to_string(_current_term)},
                       {"commit_index", std::to_string(_commit_index)}});
    }

    // replicate_to_followers() manages its own locking around blocking I/O.
    replicate_to_followers();

    _metrics.set_metric_name("raft_heartbeat_sent");
    _metrics.add_dimension("node_id", node_id_to_string(_node_id));
    _metrics.add_one();
    _metrics.emit();
}

template<raft_types Types>
auto node<Types>::send_heartbeat_with_retry(node_id_type target) -> void {
    // Create a lambda that sends the heartbeat (AppendEntries with empty entries)
    auto send_heartbeat_operation =
        [this, target, stop_flag = _stop_flag,
         scope = _async_scope]() -> kythira::future_default<append_entries_response_type> {
        // The ticket is what makes this guard load-bearing rather than
        // advisory: while it is held, stop()'s drain cannot return, so
        // `this` cannot be destroyed underneath the body below.
        const auto drain_ticket = scope->enter();
        if (!drain_ticket || stop_flag->load(std::memory_order_acquire)) {
            return kythira::future_factory_default::makeExceptionalFuture<
                append_entries_response_type>(
                std::make_exception_ptr(std::runtime_error("node stopped")));
        }
        // Get next index for this follower
        auto next_idx = _next_index[target];

        // Calculate prevLogIndex and prevLogTerm
        log_index_type prev_log_index = next_idx - 1;
        term_id_type prev_log_term = term_id_type{0};

        if (prev_log_index > 0) {
            if (const auto term = term_at(prev_log_index)) {
                prev_log_term = *term;
            } else {
                // Previous entry not in log (compacted) - return error
                return kythira::future_factory_default::makeExceptionalFuture<
                    append_entries_response_type>(std::make_exception_ptr(
                    std::runtime_error("Previous entry not in log, need snapshot")));
            }
        }

        // Create empty AppendEntries request (heartbeat)
        append_entries_request_type request{
            _current_term,
            _node_id,
            prev_log_index,
            prev_log_term,
            std::vector<log_entry_type>{},  // Empty entries for heartbeat
            _commit_index};

        _logger.debug("Sending heartbeat with retry",
                      {{"node_id", node_id_to_string(_node_id)},
                       {"target", node_id_to_string(target)},
                       {"term", std::to_string(_current_term)},
                       {"prev_log_index", std::to_string(prev_log_index)},
                       {"leader_commit", std::to_string(_commit_index)}});

        // Send RPC with timeout
        auto timeout = _config.append_entries_timeout();
        return _network_client.send_append_entries(target, request, timeout);
    };

    // Wrap the operation with error handler for exponential backoff retry
    auto start_time = std::chrono::steady_clock::now();

    _append_entries_error_handler
        .execute_with_retry("heartbeat", send_heartbeat_operation,
                            std::nullopt  // Use default heartbeat retry policy
                            )
        .thenTry([this, target, start_time, stop_flag = _stop_flag, scope = _async_scope](
                     kythira::try_default<append_entries_response_type> try_response) {
            // The ticket is what makes this guard load-bearing rather than
            // advisory: while it is held, stop()'s drain cannot return, so
            // `this` cannot be destroyed underneath the body below.
            const auto drain_ticket = scope->enter();
            if (!drain_ticket || stop_flag->load(std::memory_order_acquire)) {
                return;
            }
            std::lock_guard<std::mutex> lock(_mutex);

            // Calculate RPC latency
            auto end_time = std::chrono::steady_clock::now();
            auto latency =
                std::chrono::duration_cast<std::chrono::milliseconds>(end_time - start_time);

            _metrics.set_metric_name("raft_heartbeat_latency");
            _metrics.add_dimension("node_id", node_id_to_string(_node_id));
            _metrics.add_dimension("target", node_id_to_string(target));
            _metrics.add_duration(std::chrono::duration_cast<std::chrono::nanoseconds>(latency));
            _metrics.emit();

            if (try_response.hasException()) {
                // Heartbeat failed after all retries - log error and mark follower as unresponsive
                _logger.warning("Heartbeat failed after retries",
                                {{"node_id", node_id_to_string(_node_id)},
                                 {"target", node_id_to_string(target)},
                                 {"latency_ms", std::to_string(latency.count())}});

                _unresponsive_followers.insert(target);

                _metrics.set_metric_name("raft_heartbeat_failed");
                _metrics.add_dimension("node_id", node_id_to_string(_node_id));
                _metrics.add_dimension("target", node_id_to_string(target));
                _metrics.add_one();
                _metrics.emit();

                note_peer_rpc_failure(target);

                return;
            }

            auto response = try_response.value();

            // Check if we've been deposed
            if (response.term() > _current_term) {
                _logger.info("Discovered higher term in heartbeat response, stepping down",
                             {{"node_id", node_id_to_string(_node_id)},
                              {"old_term", std::to_string(_current_term)},
                              {"new_term", std::to_string(response.term())}});

                become_follower(response.term());
                return;
            }

            // Only process response if we're still leader in the same term
            if (_state != kythira::server_state::leader || response.term() != _current_term) {
                return;
            }

            // A rejected heartbeat (log mismatch) still proves the process is up.
            note_peer_contact(target);

            if (response.success()) {
                // Heartbeat succeeded - remove from unresponsive set and reset failure counter
                _unresponsive_followers.erase(target);
                note_peer_rpc_success(target);

                _logger.debug("Heartbeat succeeded",
                              {{"node_id", node_id_to_string(_node_id)},
                               {"target", node_id_to_string(target)},
                               {"latency_ms", std::to_string(latency.count())}});

                _metrics.set_metric_name("raft_heartbeat_success");
                _metrics.add_dimension("node_id", node_id_to_string(_node_id));
                _metrics.add_dimension("target", node_id_to_string(target));
                _metrics.add_one();
                _metrics.emit();
            } else {
                // Heartbeat failed due to log inconsistency - will be handled by normal replication
                _logger.debug("Heartbeat failed due to log inconsistency",
                              {{"node_id", node_id_to_string(_node_id)},
                               {"target", node_id_to_string(target)}});
            }
        })
        // detach() rather than a bare discard - see advertise_progress()'s
        // call above for why.
        .detach();
}

template<raft_types Types>

auto node<Types>::become_follower(term_id_type new_term, step_down_write write) -> bool {
    auto old_state = _state;
    auto old_term = _current_term;

    _logger.info("Transitioning to follower", {{"node_id", node_id_to_string(_node_id)},
                                               {"old_term", std::to_string(_current_term)},
                                               {"new_term", std::to_string(new_term)}});

    // If we were a leader, cancel all pending client operations
    if (old_state == kythira::server_state::leader) {
        _logger.info("Leadership lost, cancelling pending operations",
                     {{"node_id", node_id_to_string(_node_id)},
                      {"old_term", std::to_string(old_term)},
                      {"new_term", std::to_string(new_term)},
                      {"pending_count", std::to_string(_commit_waiter.get_pending_count())}});

        // Cancel all pending operations with leadership lost exception
        _commit_waiter.cancel_all_operations_leadership_lost(old_term, new_term);

        // file-install-snapshot Requirement 5.4: the transfers end on their
        // next reply; checkpoints nobody is reading go now.
        if constexpr (k_persistent_state) {
            _format1_sends.clear();
            _checkpoints.release_unused();
            emit_checkpoint_metrics();
        }

        // Emit leadership lost metric
        _metrics.set_metric_name("leadership_lost");
        _metrics.add_dimension("node_id", node_id_to_string(_node_id));
        _metrics.add_dimension("old_term", std::to_string(old_term));
        _metrics.add_dimension("new_term", std::to_string(new_term));
        _metrics.add_one();
        _metrics.emit();
    }

    _state = kythira::server_state::follower;
    // A vote belongs to its term. Moving to a newer term clears it and stores
    // the new term before this node answers anything (Figure 2: currentTerm
    // and votedFor are updated on stable storage before responding to RPCs).
    // The callers that learn a term from a heartbeat, a refused vote, an
    // AppendEntries that brings nothing new, or a response used to leave it
    // in memory only, so storage kept the previous term and its vote.
    //
    // Stepping down within the same term keeps the vote: a candidate that
    // hears from its term's leader has voted for itself in that term, and
    // forgetting it would let it vote a second time in the term.
    //
    // handle_request_vote() defers the write: it is about to store the term
    // again, with or without a vote, and two writes there cost an object
    // store a sequential PUT on the election path for nothing.
    const bool term_moved = new_term > _current_term;
    if (term_moved) {
        _current_term = new_term;
        _voted_for = std::nullopt;
        if (write == step_down_write::now) {
            persist_term_locked();
        }
    }

    // Stop quorum assessment loop if we were leader (Req 13.2)
    if (old_state == kythira::server_state::leader) {
        stop_quorum_loop();
    }

    // Reset election timer
    reset_election_timer();
    randomize_election_timeout();
    return term_moved;
}

template<raft_types Types>

auto node<Types>::become_candidate() -> void {
    auto old_state = _state;

    _logger.info("Transitioning to candidate and starting election",
                 {{"node_id", node_id_to_string(_node_id)},
                  {"old_term", std::to_string(_current_term)},
                  {"new_term", std::to_string(_current_term + 1)}});

    // Increment current term
    _current_term = _current_term + 1;
    _state = kythira::server_state::candidate;

    // Vote for self
    _voted_for = _node_id;

    // Persist state before sending RequestVote RPCs
    persist_term_and_vote_locked();

    // Stop quorum assessment loop if we were leader (Req 13.2)
    if (old_state == kythira::server_state::leader) {
        stop_quorum_loop();
    }

    // Reset election timer with new randomized timeout
    reset_election_timer();
    randomize_election_timeout();

    // start_election() is invoked by the caller after releasing _mutex.
}

template<raft_types Types>

auto node<Types>::start_election(bool leadership_transfer) -> void {
    // Called without _mutex held. Snapshot the shared state needed to build
    // vote requests before doing any network I/O.
    term_id_type snapshot_term;
    log_index_type snapshot_last_log_index;
    term_id_type snapshot_last_log_term;
    std::chrono::milliseconds snapshot_election_timeout;
    std::vector<node_id_type> peer_ids;

    {
        std::lock_guard<std::mutex> lock(_mutex);
        if (_state != kythira::server_state::candidate) {
            return;  // State changed (e.g. higher-term message) before election started
        }
        snapshot_term = _current_term;
        snapshot_last_log_index = get_last_log_index();
        snapshot_last_log_term = get_last_log_term();
        snapshot_election_timeout = _election_timeout;
        for (const auto& peer_id : _configuration.nodes()) {
            if (peer_id != _node_id) {
                peer_ids.push_back(peer_id);
            }
        }
        // During joint consensus, also request votes from C_old-only nodes
        if (_configuration.is_joint_consensus() && _configuration.old_nodes()) {
            for (const auto& peer_id : *_configuration.old_nodes()) {
                if (peer_id != _node_id &&
                    std::find(peer_ids.begin(), peer_ids.end(), peer_id) == peer_ids.end()) {
                    peer_ids.push_back(peer_id);
                }
            }
        }
    }

    _logger.info("Starting election", {{"node_id", node_id_to_string(_node_id)},
                                       {"term", std::to_string(snapshot_term)}});

    // Emit election started metric
    _metrics.set_metric_name("election_started");
    _metrics.add_dimension("node_id", node_id_to_string(_node_id));
    _metrics.add_dimension("term", std::to_string(snapshot_term));
    _metrics.add_one();
    _metrics.emit();

    // Configure retry policy for RequestVote RPCs
    typename error_handler<request_vote_response_type>::retry_policy vote_retry_policy{
        .initial_delay = std::chrono::milliseconds{100},
        .max_delay = std::chrono::milliseconds{3000},
        .backoff_multiplier = 2.0,
        .jitter_factor = 0.1,
        .max_attempts = 3};

    // Send RequestVote RPCs to all peers with retry logic.
    // Each future is tagged with the peer_id so the callback can count per-configuration for
    // joint-consensus quorum (Raft §6).
    //
    // Use the member _request_vote_error_handler (not a local) so that delayed-retry
    // lambdas hold a `this` pointer that remains valid for the lifetime of the node.
    // A local handler would be destroyed when start_election() returns, leaving the
    // Folly-executor callbacks with a dangling `this` — causing stack corruption
    // detected by clang's SSP.
    using tagged_vote_t = std::pair<node_id_type, request_vote_response_type>;
    std::vector<kythira::future_default<tagged_vote_t>> vote_futures;
    vote_futures.reserve(peer_ids.size());

    for (const auto& peer_id : peer_ids) {
        // Create RequestVote request
        request_vote_request_type vote_request{._term = snapshot_term,
                                               ._candidate_id = _node_id,
                                               ._last_log_index = snapshot_last_log_index,
                                               ._last_log_term = snapshot_last_log_term};
        if constexpr (requires { vote_request._leadership_transfer; }) {
            vote_request._leadership_transfer = leadership_transfer;
        }

        // Build a tagged future: pair<peer_id, response> so the callback can count
        // votes per configuration for joint-consensus quorum.
        auto tagged_future =
            _request_vote_error_handler
                .execute_with_retry(
                    "request_vote",
                    [this, peer_id, vote_request, stop_flag = _stop_flag, scope = _async_scope]()
                        -> kythira::future_default<request_vote_response_type> {
                        // The ticket is what makes this guard load-bearing rather than
                        // advisory: while it is held, stop()'s drain cannot return, so
                        // `this` cannot be destroyed underneath the body below.
                        const auto drain_ticket = scope->enter();
                        if (!drain_ticket || stop_flag->load(std::memory_order_acquire)) {
                            return kythira::future_factory_default::makeExceptionalFuture<
                                request_vote_response_type>(
                                std::make_exception_ptr(std::runtime_error("node stopped")));
                        }

                        _logger.debug(
                            "Sending RequestVote RPC",
                            {{"node_id", node_id_to_string(_node_id)},
                             {"peer_id", node_id_to_string(peer_id)},
                             {"term", std::to_string(vote_request._term)},
                             {"last_log_index", std::to_string(vote_request._last_log_index)},
                             {"last_log_term", std::to_string(vote_request._last_log_term)}});

                        _metrics.set_metric_name("vote_request_sent");
                        _metrics.add_dimension("node_id", node_id_to_string(_node_id));
                        _metrics.add_dimension("peer_id", node_id_to_string(peer_id));
                        _metrics.add_one();
                        _metrics.emit();

                        return _network_client.send_request_vote(peer_id, vote_request,
                                                                 _config.rpc_timeout());
                    },
                    vote_retry_policy)
                .thenTry(
                    [this, peer_id, stop_flag = _stop_flag, scope = _async_scope](
                        kythira::try_default<request_vote_response_type> result) -> tagged_vote_t {
                        // The ticket is what makes this guard load-bearing rather than
                        // advisory: while it is held, stop()'s drain cannot return, so
                        // `this` cannot be destroyed underneath the body below.
                        const auto drain_ticket = scope->enter();
                        if (!drain_ticket || stop_flag->load(std::memory_order_acquire)) {
                            throw std::runtime_error("node stopped");
                        }
                        if (result.hasException()) {
                            _logger.warning("RequestVote RPC failed after retries",
                                            {{"node_id", node_id_to_string(_node_id)},
                                             {"peer_id", node_id_to_string(peer_id)}});

                            _metrics.set_metric_name("vote_request_failed");
                            _metrics.add_dimension("node_id", node_id_to_string(_node_id));
                            _metrics.add_dimension("peer_id", node_id_to_string(peer_id));
                            _metrics.add_one();
                            _metrics.emit();

                            std::rethrow_exception(result.exception());
                        }

                        auto response = result.value();
                        _logger.debug("Received RequestVote response",
                                      {{"node_id", node_id_to_string(_node_id)},
                                       {"peer_id", node_id_to_string(peer_id)},
                                       {"vote_granted", response.vote_granted() ? "true" : "false"},
                                       {"response_term", std::to_string(response.term())}});

                        _metrics.set_metric_name("vote_response_received");
                        _metrics.add_dimension("node_id", node_id_to_string(_node_id));
                        _metrics.add_dimension("peer_id", node_id_to_string(peer_id));
                        _metrics.add_dimension("vote_granted",
                                               response.vote_granted() ? "true" : "false");
                        _metrics.add_one();
                        _metrics.emit();

                        return {peer_id, response};
                    });

        vote_futures.push_back(std::move(tagged_future));
    }

    // If there are no peers (single-node cluster), become leader immediately
    if (vote_futures.empty()) {
        _logger.info("Single-node cluster, becoming leader immediately",
                     {{"node_id", node_id_to_string(_node_id)}});
        std::lock_guard<std::mutex> lock(_mutex);
        if (_state == kythira::server_state::candidate && _current_term == snapshot_term) {
            become_leader();
        }
        return;
    }

    // Capture configuration snapshot for joint quorum evaluation in the callback
    std::vector<node_id_type> snap_c_new;
    std::optional<std::vector<node_id_type>> snap_c_old;
    {
        std::lock_guard<std::mutex> lock(_mutex);
        snap_c_new = _configuration.nodes();
        snap_c_old = _configuration.old_nodes();
    }

    auto current_term = snapshot_term;
    auto node_id = _node_id;

    raft_future_collector<tagged_vote_t>::collect_all_with_timeout(std::move(vote_futures),
                                                                   snapshot_election_timeout)
        .thenValue([this, current_term, node_id, snap_c_new = std::move(snap_c_new),
                    snap_c_old = std::move(snap_c_old), stop_flag = _stop_flag,
                    scope =
                        _async_scope](std::vector<kythira::try_default<tagged_vote_t>> results) {
            // The ticket is what makes this guard load-bearing rather than
            // advisory: while it is held, stop()'s drain cannot return, so
            // `this` cannot be destroyed underneath the body below.
            const auto drain_ticket = scope->enter();
            if (!drain_ticket || stop_flag->load(std::memory_order_acquire)) {
                return;
            }
            std::lock_guard<std::mutex> lock(_mutex);

            if (_state != kythira::server_state::candidate || _current_term != current_term) {
                _logger.debug("Election outcome irrelevant, state changed",
                              {{"node_id", node_id_to_string(node_id)},
                               {"current_term", std::to_string(_current_term)},
                               {"election_term", std::to_string(current_term)}});
                return;
            }

            // Check for higher terms from any response; step down if found
            for (const auto& r : results) {
                if (r.hasValue() && r.value().second.term() > _current_term) {
                    _logger.info("Discovered higher term during election, stepping down",
                                 {{"node_id", node_id_to_string(node_id)},
                                  {"current_term", std::to_string(_current_term)},
                                  {"discovered_term", std::to_string(r.value().second.term())}});
                    become_follower(r.value().second.term());
                    _metrics.set_metric_name("election_lost");
                    _metrics.add_dimension("node_id", node_id_to_string(node_id));
                    _metrics.add_dimension("reason", "higher_term_discovered");
                    _metrics.add_one();
                    _metrics.emit();
                    return;
                }
            }

            // Joint-consensus-aware quorum check.
            // Self counts as a vote in every configuration it belongs to.
            auto has_vote_from = [&](const node_id_type& n) -> bool {
                if (n == _node_id) {
                    {
                        return true;
                    }
                }
                for (const auto& r : results) {
                    if (r.hasValue() && r.value().first == n && r.value().second.vote_granted()) {
                        return true;
                    }
                }
                return false;
            };
            auto has_quorum = [&](const std::vector<node_id_type>& cfg) -> bool {
                std::size_t cnt = 0;
                for (const auto& n : cfg) {
                    if (has_vote_from(n)) {
                        {
                            cnt++;
                        }
                    }
                }
                return cnt * 2 > cfg.size();
            };

            bool won = false;
            if (snap_c_old.has_value()) {
                won = has_quorum(snap_c_new) && has_quorum(*snap_c_old);
            } else {
                won = has_quorum(snap_c_new);
            }

            if (won) {
                _logger.info("Election won, transitioning to leader",
                             {{"node_id", node_id_to_string(node_id)},
                              {"term", std::to_string(_current_term)}});
                become_leader();
                _metrics.set_metric_name("election_won");
                _metrics.add_dimension("node_id", node_id_to_string(node_id));
                _metrics.add_dimension("term", std::to_string(_current_term));
                _metrics.add_one();
                _metrics.emit();
            } else {
                _logger.info("Election failed, insufficient votes",
                             {{"node_id", node_id_to_string(node_id)},
                              {"term", std::to_string(_current_term)}});
                _metrics.set_metric_name("election_lost");
                _metrics.add_dimension("node_id", node_id_to_string(node_id));
                _metrics.add_dimension("reason", "insufficient_votes");
                _metrics.add_one();
                _metrics.emit();
            }
        })
        .thenError([this, current_term, node_id, stop_flag = _stop_flag,
                    scope = _async_scope](const std::exception_ptr& ex) {
            // The ticket is what makes this guard load-bearing rather than
            // advisory: while it is held, stop()'s drain cannot return, so
            // `this` cannot be destroyed underneath the body below.
            const auto drain_ticket = scope->enter();
            if (!drain_ticket || stop_flag->load(std::memory_order_acquire)) {
                return;
            }
            std::lock_guard<std::mutex> lock(_mutex);

            try {
                std::rethrow_exception(ex);
            } catch (const kythira::future_collection_exception& e) {
                _logger.warning("Failed to collect vote responses",
                                {{"node_id", node_id_to_string(node_id)},
                                 {"operation", e.get_operation()},
                                 {"failed_count", std::to_string(e.get_failed_count())}});
                _metrics.set_metric_name("election_lost");
                _metrics.add_dimension("node_id", node_id_to_string(node_id));
                _metrics.add_dimension("reason", "collection_failure");
                _metrics.add_one();
                _metrics.emit();
            } catch (...) {
                _logger.error("Unexpected error during election",
                              {{"node_id", node_id_to_string(node_id)}});
            }
        })
        // detach() rather than a bare discard - see advertise_progress()'s
        // call above for why. This is the election vote-outcome chain -
        // without detach(), stdexec_backend would never run it at all and
        // elections would never conclude.
        .detach();
}

template<raft_types Types>
auto node<Types>::note_pre_vote_not_implemented(const node_id_type& peer) -> void {
    bool first = false;
    {
        std::lock_guard<std::mutex> lock(_mutex);
        first = _pre_vote_not_implemented_warned.insert(peer).second;

        // `_metrics` itself, as every other emission here does: some
        // metrics backends (otlp_metrics) are move-only.
        _metrics.set_metric_name("raft.pre_vote.peer_not_implemented");
        _metrics.add_dimension("node_id", node_id_to_string(_node_id));
        _metrics.add_dimension("peer_id", node_id_to_string(peer));
        _metrics.add_one();
        _metrics.emit();
    }
    if (first) {
        _logger.warning(
            "Peer does not implement PreVote; counting its pre-vote as granted until it is "
            "upgraded",
            {{"node_id", node_id_to_string(_node_id)}, {"peer_id", node_id_to_string(peer)}});
    }
}

template<raft_types Types>

// `.kiro/specs/raft-pre-vote/`. Only instantiated for Types bundles whose
// network_client_type satisfies network_client_with_pre_vote — see
// check_election_timeout()'s if constexpr, the sole caller. Structurally
// mirrors start_election() closely (same peer/joint-consensus snapshot
// logic, same collect_all_with_timeout usage, same quorum-counting
// closures) but never mutates _current_term/_voted_for/persistence: only a
// majority-granted outcome escalates to the real become_candidate()+
// start_election(), which perform those mutations exactly as they did
// before this feature existed.
auto node<Types>::start_pre_vote() -> void {
    // Called without _mutex held (mirrors start_election()'s own contract).
    term_id_type prospective_term;
    log_index_type snapshot_last_log_index;
    term_id_type snapshot_last_log_term;
    std::chrono::milliseconds snapshot_election_timeout;
    std::vector<node_id_type> peer_ids;

    {
        std::lock_guard<std::mutex> lock(_mutex);
        if (_state == kythira::server_state::leader || is_learner()) {
            return;  // race: became leader, or a learner — mirrors check_election_timeout()'s own
                     // guards
        }
        // Reset the timer up front, regardless of this round's outcome —
        // otherwise a pre-vote round that doesn't win a majority would
        // leave elapsed >= _election_timeout still true, and the next
        // external check_election_timeout() tick would immediately re-fire
        // with no backoff at all.
        reset_election_timer();
        randomize_election_timeout();

        prospective_term = _current_term + 1;
        snapshot_last_log_index = get_last_log_index();
        snapshot_last_log_term = get_last_log_term();
        snapshot_election_timeout = _election_timeout;
        for (const auto& peer_id : _configuration.nodes()) {
            if (peer_id != _node_id) {
                peer_ids.push_back(peer_id);
            }
        }
        if (_configuration.is_joint_consensus() && _configuration.old_nodes()) {
            for (const auto& peer_id : *_configuration.old_nodes()) {
                if (peer_id != _node_id &&
                    std::find(peer_ids.begin(), peer_ids.end(), peer_id) == peer_ids.end()) {
                    peer_ids.push_back(peer_id);
                }
            }
        }
    }

    // Single-node cluster: no one to pre-vote against — go straight to a
    // real election (which itself becomes leader immediately when
    // vote_futures is empty). become_candidate() writes the term, vote and
    // state, so it runs under _mutex, as check_election_timeout() calls it.
    if (peer_ids.empty()) {
        {
            std::lock_guard<std::mutex> lock(_mutex);
            if (_state == kythira::server_state::leader || is_learner()) {
                return;
            }
            become_candidate();
        }
        start_election();
        return;
    }

    _logger.debug("Starting pre-vote round",
                  {{"node_id", node_id_to_string(_node_id)},
                   {"prospective_term", std::to_string(prospective_term)}});

    typename error_handler<request_pre_vote_response_type>::retry_policy pre_vote_retry_policy{
        .initial_delay = std::chrono::milliseconds{100},
        .max_delay = std::chrono::milliseconds{3000},
        .backoff_multiplier = 2.0,
        .jitter_factor = 0.1,
        .max_attempts = 3};

    using tagged_pre_vote_t = std::pair<node_id_type, request_pre_vote_response_type>;
    std::vector<kythira::future_default<tagged_pre_vote_t>> pre_vote_futures;
    pre_vote_futures.reserve(peer_ids.size());

    for (const auto& peer_id : peer_ids) {
        request_pre_vote_request_type pre_vote_request{._term = prospective_term,
                                                       ._candidate_id = _node_id,
                                                       ._last_log_index = snapshot_last_log_index,
                                                       ._last_log_term = snapshot_last_log_term};

        auto tagged_future =
            _request_pre_vote_error_handler
                .execute_with_retry(
                    "request_pre_vote",
                    [this, peer_id, pre_vote_request, stop_flag = _stop_flag,
                     scope = _async_scope]()
                        -> kythira::future_default<request_pre_vote_response_type> {
                        // The ticket is what makes this guard load-bearing rather than
                        // advisory: while it is held, stop()'s drain cannot return, so
                        // `this` cannot be destroyed underneath the body below.
                        const auto drain_ticket = scope->enter();
                        if (!drain_ticket || stop_flag->load(std::memory_order_acquire)) {
                            return kythira::future_factory_default::makeExceptionalFuture<
                                request_pre_vote_response_type>(
                                std::make_exception_ptr(std::runtime_error("node stopped")));
                        }
                        return _network_client.send_request_pre_vote(peer_id, pre_vote_request,
                                                                     _config.rpc_timeout());
                    },
                    pre_vote_retry_policy)
                .thenTry([this, peer_id, prospective_term, stop_flag = _stop_flag,
                          scope = _async_scope](
                             kythira::try_default<request_pre_vote_response_type> result)
                             -> tagged_pre_vote_t {
                    // The ticket is what makes this guard load-bearing rather than
                    // advisory: while it is held, stop()'s drain cannot return, so
                    // `this` cannot be destroyed underneath the body below.
                    const auto drain_ticket = scope->enter();
                    if (!drain_ticket || stop_flag->load(std::memory_order_acquire)) {
                        throw std::runtime_error("node stopped");
                    }
                    if (result.hasException()) {
                        // A peer running a build without PreVote answers
                        // "not implemented". Count it as a grant: a pre-vote
                        // grant changes no state on either node, and the real
                        // election that follows still needs that peer's real
                        // RequestVote, so for this peer the outcome is
                        // exactly what it was before PreVote existed.
                        // Counting it as a refusal instead would let a
                        // rolling upgrade leave a live quorum with no leader
                        // (design §3). Every other error stays a refusal.
                        try {
                            std::rethrow_exception(result.exception());
                        } catch (const kythira::rpc_not_implemented_exception&) {
                            note_pre_vote_not_implemented(peer_id);
                            return {peer_id, request_pre_vote_response_type{
                                                 ._term = prospective_term, ._vote_granted = true}};
                        }
                    }
                    return {peer_id, result.value()};
                });

        pre_vote_futures.push_back(std::move(tagged_future));
    }

    std::vector<node_id_type> snap_c_new;
    std::optional<std::vector<node_id_type>> snap_c_old;
    {
        std::lock_guard<std::mutex> lock(_mutex);
        snap_c_new = _configuration.nodes();
        snap_c_old = _configuration.old_nodes();
    }

    auto node_id = _node_id;
    const auto round_started = std::chrono::steady_clock::now();

    raft_future_collector<tagged_pre_vote_t>::collect_all_with_timeout(std::move(pre_vote_futures),
                                                                       snapshot_election_timeout)
        .thenValue([this, node_id, prospective_term, round_started,
                    snap_c_new = std::move(snap_c_new), snap_c_old = std::move(snap_c_old),
                    stop_flag = _stop_flag, scope = _async_scope](
                       std::vector<kythira::try_default<tagged_pre_vote_t>> results) {
            // The ticket is what makes this guard load-bearing rather than
            // advisory: while it is held, stop()'s drain cannot return, so
            // `this` cannot be destroyed underneath the body below.
            const auto drain_ticket = scope->enter();
            if (!drain_ticket || stop_flag->load(std::memory_order_acquire)) {
                return;
            }

            // Joint-consensus-aware quorum check — identical shape to
            // start_election()'s. Self counts as a pre-vote for itself in
            // every configuration it belongs to.
            auto has_vote_from = [&](const node_id_type& n) -> bool {
                if (n == node_id) {
                    return true;
                }
                for (const auto& r : results) {
                    if (r.hasValue() && r.value().first == n && r.value().second.vote_granted()) {
                        return true;
                    }
                }
                return false;
            };
            auto has_quorum = [&](const std::vector<node_id_type>& cfg) -> bool {
                std::size_t cnt = 0;
                for (const auto& n : cfg) {
                    if (has_vote_from(n)) {
                        cnt++;
                    }
                }
                return cnt * 2 > cfg.size();
            };

            bool won = snap_c_old.has_value() ? (has_quorum(snap_c_new) && has_quorum(*snap_c_old))
                                              : has_quorum(snap_c_new);

            if (!won) {
                _logger.debug("Pre-vote round did not reach quorum, not starting a real election",
                              {{"node_id", node_id_to_string(node_id)}});
                return;
            }

            // Re-check state fresh under lock: time has passed since the
            // snapshot above (real network I/O happened), so someone else
            // may have already become leader, or we may have heard from
            // one and stepped down. The candidacy starts under the same
            // lock: become_candidate() writes the term, vote and state that
            // RPC handlers on other threads read under _mutex, and this
            // continuation runs on whichever thread settled the last
            // pre-vote. Only start_election() runs unlocked, as it must.
            {
                std::lock_guard<std::mutex> lock(_mutex);
                if (_state == kythira::server_state::leader) {
                    return;
                }
                // A round is a question about the term it started in. The
                // collector waits out unreachable peers, so the answer can
                // come back hundreds of milliseconds later, after this node
                // already moved to another term or heard from a leader that
                // was elected meanwhile. Campaigning on it then deposes that
                // fresh leader: in dynamodb_raft_backend_test two live nodes
                // of three kept doing this to each other, each finishing a
                // round begun before the other won, and one group went from
                // term 4 to 26 in six seconds. The election timer was reset
                // when the round began, so a node that still has no leader
                // simply starts a new round.
                const bool term_moved = _current_term + 1 != prospective_term;
                const bool heard_leader =
                    _last_leader_contact.has_value() && *_last_leader_contact >= round_started;
                if (term_moved || heard_leader) {
                    _logger.debug(
                        "Pre-vote round reached quorum but is stale, not starting a "
                        "real election",
                        {{"node_id", node_id_to_string(node_id)},
                         {"prospective_term", std::to_string(prospective_term)},
                         {"current_term", std::to_string(_current_term)},
                         {"heard_leader", heard_leader ? "true" : "false"}});
                    return;
                }
                _logger.debug("Pre-vote round reached quorum, starting a real election",
                              {{"node_id", node_id_to_string(node_id)}});
                become_candidate();
            }
            start_election();
        })
        .thenError([this, node_id, stop_flag = _stop_flag,
                    scope = _async_scope](const std::exception_ptr& ex) {
            // The ticket is what makes this guard load-bearing rather than
            // advisory: while it is held, stop()'s drain cannot return, so
            // `this` cannot be destroyed underneath the body below.
            const auto drain_ticket = scope->enter();
            if (!drain_ticket || stop_flag->load(std::memory_order_acquire)) {
                return;
            }
            try {
                std::rethrow_exception(ex);
            } catch (const kythira::future_collection_exception& e) {
                _logger.debug("Failed to collect pre-vote responses",
                              {{"node_id", node_id_to_string(node_id)},
                               {"operation", e.get_operation()},
                               {"failed_count", std::to_string(e.get_failed_count())}});
            } catch (...) {
                _logger.debug("Unexpected error during pre-vote round",
                              {{"node_id", node_id_to_string(node_id)}});
            }
        })
        // detach() rather than a bare discard - see advertise_progress()'s
        // call above for why. Mirrors start_election()'s own vote-outcome
        // chain (see that function's detach() for the full rationale).
        .detach();
}

template<raft_types Types>

auto node<Types>::become_leader() -> void {
    auto old_state = _state;

    _logger.info("Transitioning to leader", {{"node_id", node_id_to_string(_node_id)},
                                             {"term", std::to_string(_current_term)}});

    _state = kythira::server_state::leader;
    _lease_ack_sent.clear();
    _lease_forfeited = false;
    _handed_over_until = {};
    if (_leadership_history.size() == leadership_history_capacity) {
        _leadership_history.pop_front();
    }
    _leadership_history.push_back(
        leadership_record{.term = _current_term, .at = std::chrono::steady_clock::now()});

    // Raft §5.4.2: advance_commit_index() only ever counts an entry toward commit_index
    // directly if entry.term() == _current_term (never a prior term's entry, even once a
    // majority of nodes hold it — see advance_commit_index()'s "only commit entries from
    // current term directly" rule). Without something of its own in the log, a new leader
    // can replicate entries inherited from previous terms to every follower and still never
    // advance commit_index. Appending a no-op barrier entry here, before next_index is
    // computed below, gives the leader something in its own term to commit; once that
    // commits, the same advance_commit_index() call pulls commit_index forward past the
    // inherited entries too (the "commit index only ever moves forward" prefix property).
    log_entry_type no_op_entry{._term = _current_term,
                               ._index = get_last_log_index() + 1,
                               ._command = {},
                               ._type = entry_type::no_op};
    append_log_entry(no_op_entry);
    // The no-op a new leader appends is a configuration-shaped entry for this
    // purpose: the commit-index advance that establishes the leader's term
    // depends on it, so it is barriered like the rest (Requirement 1.3).
    persist_and_barrier_locked(no_op_entry);

    // Dissertation §4.3: the leader appends C_new once C_old,new commits.
    // apply_committed_entries() does that only when it applies the joint
    // entry while leading, so a node that applied it as a follower (the old
    // leader's C_new had not reached it) must do it on taking over, or the
    // cluster stays joint and every later membership change is refused.
    if (_configuration.is_joint_consensus() && !has_later_configuration_entry(_last_applied)) {
        cluster_configuration_type c_new{_configuration.nodes(), false, std::nullopt,
                                         _configuration.learners()};
        carry_witnesses(c_new, _configuration);
        log_entry_type c_new_entry{._term = _current_term,
                                   ._index = get_last_log_index() + 1,
                                   ._command = encode_configuration(c_new),
                                   ._type = entry_type::configuration};
        append_log_entry(c_new_entry);
        persist_and_barrier_locked(c_new_entry);
        _logger.info("Appended C_new for a joint configuration committed before this term",
                     {{"node_id", node_id_to_string(_node_id)},
                      {"c_new_index", std::to_string(c_new_entry.index())}});
    }

    // Initialize leader-specific state
    _last_append_sent.clear();
    _append_in_flight.clear();
    _standin_in_flight.clear();
    auto last_log_idx = get_last_log_index();
    auto init_peer = [&](const node_id_type& peer_id) {
        if (peer_id != _node_id) {
            _next_index[peer_id] = last_log_idx + 1;
            _match_index[peer_id] = 0;
        }
    };
    for (const auto& peer_id : _configuration.nodes()) {
        init_peer(peer_id);
    }
    // During joint consensus, also initialize tracking for C_old-only peers so they receive
    // AppendEntries and participate in quorum.
    if (_configuration.is_joint_consensus() && _configuration.old_nodes()) {
        for (const auto& peer_id : *_configuration.old_nodes()) {
            if (_next_index.find(peer_id) == _next_index.end()) {
                init_peer(peer_id);
            }
        }
    }
    // Learners also receive AppendEntries/InstallSnapshot (replicate_to_followers()
    // iterates _next_index, not _configuration.nodes()), even though they never vote
    // or count toward quorum (.kiro/specs/non-voting-nodes/requirements.md, Req 1).
    for (const auto& peer_id : _configuration.learners()) {
        init_peer(peer_id);
    }

    // Reset heartbeat timer
    _last_heartbeat = std::chrono::steady_clock::now();

    // Start quorum assessment loop (Req 13.1)
    start_quorum_loop();
}

template<raft_types Types>

auto node<Types>::get_last_log_index() const -> log_index_type {
    // If log is empty, return commit_index (which accounts for snapshots)
    if (_log.empty()) {
        return _commit_index;
    }
    return _log.back().index();
}

template<raft_types Types>

auto node<Types>::get_last_log_term() const -> term_id_type {
    // An empty log ends at the snapshot boundary when there is one: that is
    // the entry get_last_log_index() names (see term_at()).
    if (_log.empty()) {
        return _snapshot_index > 0 && _snapshot_index == get_last_log_index() ? _snapshot_term
                                                                              : term_id_type{0};
    }
    return _log.back().term();
}

// Placeholder implementations for remaining methods
template<raft_types Types>
auto node<Types>::persist_append(const log_entry_type& entry, pending_barrier& pending) -> void {
    if constexpr (kythira::barriered_persistence_engine<persistence_engine_type>) {
        // The sequence comes back from the same critical section inside the
        // engine that wrote the bytes. Keeping the highest one is all a caller
        // needs to barrier a whole AppendEntries batch at once, because
        // sequences are monotonic per engine.
        const auto seq = _persistence.append_log_entry_sequenced(entry);
        _undurable_seqs[entry.index()] = seq;
        if (!pending._any || seq > pending._seq) {
            pending._seq = seq;
            pending._index = entry.index();
        }
        pending._any = true;
        pending._truncations = _log_truncations;
    } else {
        _persistence.append_log_entry(entry);
        // No barrier to wait for, so the entry is as durable as it will ever
        // be the moment the append returns. Advancing the watermark here keeps
        // advance_commit_index()'s self-ack unconditional for these engines.
        if (!pending._any || entry.index() > pending._index) {
            pending._index = entry.index();
        }
        pending._any = true;
        pending._truncations = _log_truncations;
    }
}

template<raft_types Types> auto node<Types>::run_is_one_durable_write() const -> bool {
    if constexpr (kythira::barriered_persistence_engine<persistence_engine_type>) {
        return _persistence.durability() == kythira::durability_class::synchronous;
    } else {
        return true;
    }
}

template<raft_types Types> auto node<Types>::barrier_can_block() const -> bool {
    if constexpr (kythira::barriered_persistence_engine<persistence_engine_type>) {
        return _persistence.durability() == kythira::durability_class::barrier;
    } else {
        return false;
    }
}

template<raft_types Types> auto node<Types>::take_barrier(const pending_barrier& pending) -> bool {
    if (!pending._any) {
        return true;
    }
    if constexpr (kythira::barriered_persistence_engine<persistence_engine_type>) {
        try {
            _persistence.barrier_through(pending._seq);
        } catch (const std::exception& e) {
            // Requirement 1.5: surfaced, not logged-and-continued. The caller
            // turns this into a failed future or a false AppendEntries
            // response; what it must not do is advertise the append.
            _logger.error("Durability barrier failed",
                          {{"node_id", node_id_to_string(_node_id)},
                           {"log_index", std::to_string(pending._index)},
                           {"error", e.what()}});
            _metrics.set_metric_name("raft_durability_barrier_failed");
            _metrics.add_dimension("node_id", node_id_to_string(_node_id));
            _metrics.add_one();
            _metrics.emit();
            return false;
        }
    }
    return true;
}

template<raft_types Types>
auto node<Types>::mark_durable_locked(const pending_barrier& pending) -> bool {
    if (pending._any && pending._truncations != _log_truncations) {
        // The barrier ran with `_mutex` released, and meanwhile a newer
        // leader's AppendEntries (or a snapshot) replaced the entries it was
        // for. It made *those* durable; the log now holds others at the same
        // indices, which their own appends barrier. Raising the watermark here
        // would credit them with a barrier they never had.
        _logger.info("Barrier outlived a log truncation; not counted",
                     {{"node_id", node_id_to_string(_node_id)},
                      {"log_index", std::to_string(pending._index)}});
        return false;
    }
    if (pending._any && pending._index > _durable_log_index) {
        _durable_log_index = pending._index;
    }
    _undurable_seqs.erase(_undurable_seqs.begin(), _undurable_seqs.upper_bound(_durable_log_index));
    return true;
}

template<raft_types Types>
auto node<Types>::cover_held_entries_locked(pending_barrier& pending, log_index_type last_new_index)
    -> void {
    if constexpr (kythira::barriered_persistence_engine<persistence_engine_type>) {
        if (last_new_index <= _durable_log_index) {
            return;
        }
        // Entries at or below `last_new_index` still waiting on a barrier.
        // Sequences are monotonic in index order within one log, so the last
        // one at or below `last_new_index` is the highest that matters.
        auto it = _undurable_seqs.upper_bound(last_new_index);
        if (it == _undurable_seqs.begin()) {
            return;
        }
        --it;
        pending._seq = std::max(pending._seq, it->second);
        pending._index = std::max(pending._index, last_new_index);
        pending._any = true;
        pending._truncations = _log_truncations;
    }
}

template<raft_types Types>
auto node<Types>::settle_barrier(const pending_barrier& pending) -> bool {
    if (!take_barrier(pending)) {
        return false;
    }
    std::lock_guard<std::mutex> lock(_mutex);
    return mark_durable_locked(pending);
}

template<raft_types Types>
auto node<Types>::persist_and_barrier_locked(const log_entry_type& entry) -> void {
    if constexpr (kythira::barriered_persistence_engine<persistence_engine_type>) {
        const auto seq = _persistence.append_log_entry_sequenced(entry);
        _persistence.barrier_through(seq);
    } else {
        _persistence.append_log_entry(entry);
    }
    if (entry.index() > _durable_log_index) {
        _durable_log_index = entry.index();
    }
}

template<raft_types Types>
auto node<Types>::persist_and_append_run(std::span<const log_entry_type> entries,
                                         pending_barrier& pending) -> void {
    if (entries.empty()) {
        return;
    }
    if constexpr (kythira::bulk_append_persistence_engine<persistence_engine_type>) {
        if (run_is_one_durable_write()) {
            _persistence.append_log_entries(entries);
            for (const auto& entry : entries) {
                append_log_entry(entry);
            }
            // No barrier to wait for, as in persist_append()'s non-barriered
            // arm: the run is as durable as it will ever be once the call
            // returns. A synchronous engine's barrier is a no-op, so the
            // sequence pending carries does not matter, but it is a true one.
            if constexpr (kythira::barriered_persistence_engine<persistence_engine_type>) {
                pending._seq = std::max(pending._seq, _persistence.durable_through());
            }
            if (!pending._any || entries.back().index() > pending._index) {
                pending._index = entries.back().index();
            }
            pending._any = true;
            pending._truncations = _log_truncations;
            return;
        }
    }
    {
        for (const auto& entry : entries) {
            // Store first: if the append throws, the entry is not in `_log`
            // either. The other order left it there, and the leader's retry
            // then found it "already held" and was answered success for an
            // entry the store never received.
            persist_append(entry, pending);
            append_log_entry(entry);
        }
    }
}

template<raft_types Types> auto node<Types>::persist_term_and_vote_locked() -> void {
    if constexpr (kythira::hard_state_persistence_engine<persistence_engine_type>) {
        _persistence.save_hard_state(_current_term, _voted_for);
    } else {
        _persistence.save_current_term(_current_term);
        if (_voted_for.has_value()) {
            _persistence.save_voted_for(_voted_for.value());
        }
    }
}

template<raft_types Types> auto node<Types>::persist_term_locked() -> void {
    if constexpr (kythira::hard_state_persistence_engine<persistence_engine_type>) {
        _persistence.save_hard_state(_current_term, _voted_for);
    } else {
        _persistence.save_current_term(_current_term);
    }
}

template<raft_types Types>

auto node<Types>::append_log_entry(const log_entry_type& entry) -> void {
    _log.push_back(entry);
}

template<raft_types Types>

auto node<Types>::term_at(log_index_type index) const -> std::optional<term_id_type> {
    if (auto entry = get_log_entry(index)) {
        return entry->term();
    }
    if (index > 0 && index == _snapshot_index) {
        return _snapshot_term;
    }
    return std::nullopt;
}

template<raft_types Types> auto node<Types>::has_inherited_admin_entry_pending() const -> bool {
    std::lock_guard<std::mutex> lock(_mutex);
    return has_inherited_admin_entry_pending_locked();
}

template<raft_types Types>
auto node<Types>::has_inherited_admin_entry_pending_locked() const -> bool {
    if (_log.empty()) {
        return false;
    }
    const auto first = _log.front().index();
    // Entries at or below `_last_applied` are applied; anything compacted is
    // below the snapshot, which is applied too.
    const auto start = std::max(first, _last_applied + 1);
    for (auto i = static_cast<std::size_t>(start - first); i < _log.size(); ++i) {
        const auto& entry = _log[i];
        if (entry.term() >= _current_term) {
            return false;
        }
        if (is_admin_entry_type(entry.type())) {
            return true;
        }
    }
    return false;
}

template<raft_types Types>
auto node<Types>::refuse_behind_inherited_admin_entry_locked() -> std::optional<future_type> {
    // Only a sharding host gives admin entries a meaning; without a handler
    // they apply as no-ops and cannot change what a later command means.
    if (!_admin_entry_handler || !has_inherited_admin_entry_pending_locked()) {
        return std::nullopt;
    }
    _logger.debug("Rejected command submission: inherited admin entry not yet applied",
                  {{"node_id", node_id_to_string(_node_id)},
                   {"term", std::to_string(_current_term)},
                   {"last_applied", std::to_string(_last_applied)}});
    _metrics.set_metric_name("command_rejected");
    _metrics.add_dimension("node_id", node_id_to_string(_node_id));
    _metrics.add_dimension("reason", "inherited_admin_entry_pending");
    _metrics.add_one();
    _metrics.emit();
    promise_type promise;
    auto future = promise.getFuture();
    promise.setException(std::make_exception_ptr(kythira::inherited_admin_entry_pending_exception(
        "an administration entry from an earlier term is not yet applied; retry")));
    return future;
}

template<raft_types Types>
auto node<Types>::has_later_configuration_entry(log_index_type index) const -> bool {
    for (auto it = _log.rbegin(); it != _log.rend() && it->index() > index; ++it) {
        if (it->type() == entry_type::configuration) {
            return true;
        }
    }
    return false;
}

template<raft_types Types>

auto node<Types>::get_log_entry(log_index_type index) const -> std::optional<log_entry_type> {
    // Handle invalid index
    if (index == 0) {
        return std::nullopt;
    }

    // Check if index is within our log bounds
    // Note: Log indices are 1-based, but vector indices are 0-based
    if (_log.empty()) {
        return std::nullopt;
    }

    // Get the first log entry's index (may not be 1 if log has been compacted)
    auto first_log_index = _log.empty() ? log_index_type{1} : _log.front().index();
    auto last_log_index = get_last_log_index();

    // Check if index is before our log (compacted by snapshot)
    if (index < first_log_index) {
        // Entry has been compacted into a snapshot
        return std::nullopt;
    }

    // Check if index is beyond our log
    if (index > last_log_index) {
        // Entry doesn't exist yet
        return std::nullopt;
    }

    // Calculate vector index from log index
    // If first_log_index is 1, then log index 1 is at vector index 0
    // If first_log_index is 100 (after compaction), then log index 100 is at vector index 0
    auto vector_index = index - first_log_index;

    // Bounds check
    if (vector_index >= _log.size()) {
        return std::nullopt;
    }

    // Return the entry
    return _log[vector_index];
}

template<raft_types Types>

auto node<Types>::replicate_to_followers() -> void {
    replicate_to_followers_impl(false);
}

template<raft_types Types>

auto node<Types>::replicate_to_followers_if_due() -> void {
    replicate_to_followers_impl(true);
}

template<raft_types Types>

auto node<Types>::replicate_to_followers_impl(bool only_due) -> void {
    // Snapshot the follower list and decide send vs. snapshot while holding _mutex.
    // The actual I/O must happen WITHOUT _mutex because the Folly callbacks (inline
    // executor) re-acquire it, which would deadlock.
    struct follower_action {
        node_id_type id;
        bool needs_snapshot;
    };
    std::vector<follower_action> actions;
    bool any_follower = false;

    {
        std::lock_guard<std::mutex> lock(_mutex);
        if (_state != kythira::server_state::leader) {
            return;
        }
        const auto now = std::chrono::steady_clock::now();
        const auto last_log_index = get_last_log_index();

        _logger.debug("Replicating to followers",
                      {{"node_id", node_id_to_string(_node_id)},
                       {"term", std::to_string(_current_term)},
                       {"last_log_index", std::to_string(get_last_log_index())},
                       {"commit_index", std::to_string(_commit_index)}});

        // Iterate _next_index rather than _configuration.nodes() so that nodes in C_old
        // that are being removed continue to receive AppendEntries during joint consensus.
        for (const auto& [peer_id, next_idx] : _next_index) {
            if (peer_id == _node_id) {
                continue;
            }
            any_follower = true;
            if (only_due) {
                const auto sent = _last_append_sent.find(peer_id);
                if (sent != _last_append_sent.end() && sent->second._last_index >= last_log_index &&
                    sent->second._commit_index >= _commit_index &&
                    now - sent->second._at < _heartbeat_interval) {
                    continue;
                }
            }
            auto first_log_index = _log.empty() ? log_index_type{1} : _log.front().index();
            // nextIndex one past the snapshot boundary needs no snapshot:
            // prevLogIndex is the boundary, whose term term_at() knows.
            const bool at_boundary = _snapshot_index > 0 && next_idx == _snapshot_index + 1;
            actions.push_back({peer_id, next_idx < first_log_index && !at_boundary});
        }
    }
    // _mutex released — safe to do blocking I/O now.

    if (actions.empty()) {
        if (!any_follower) {
            _logger.debug("No followers to replicate to",
                          {{"node_id", node_id_to_string(_node_id)}});
        }
        std::lock_guard<std::mutex> lock(_mutex);
        advance_commit_index();
        return;
    }

    for (const auto& action : actions) {
        if (action.needs_snapshot) {
            _logger.debug("Follower needs snapshot", {{"node_id", node_id_to_string(_node_id)},
                                                      {"follower", node_id_to_string(action.id)}});
            send_install_snapshot_to(action.id);
        } else {
            send_append_entries_to(action.id);
        }
    }

    // Re-acquire to advance commit index after sending to all followers.
    {
        std::lock_guard<std::mutex> lock(_mutex);
        advance_commit_index();
    }

    _metrics.set_metric_name("raft_replication_round");
    _metrics.add_dimension("node_id", node_id_to_string(_node_id));
    _metrics.add_dimension("num_followers", std::to_string(actions.size()));
    _metrics.add_one();
    _metrics.emit();
}

template<raft_types Types>

auto node<Types>::send_append_entries_to(node_id_type target) -> void {
    // --- Read phase: snapshot all needed state under _mutex ---
    // (May be called with _mutex already released by replicate_to_followers or with
    //  it held by the recursive retry path in the callback — the callback releases
    //  before calling us, so we always arrive here WITHOUT _mutex held.)
    log_index_type next_idx;
    log_index_type prev_log_index;
    term_id_type prev_log_term;
    std::vector<log_entry_type> entries_to_send;
    // How many entries the request carries; the reply handler needs only the
    // count, so the entries themselves move into the request (below).
    std::size_t entry_count = 0;
    append_entries_request_type request;
    std::chrono::milliseconds timeout;
    bool need_snapshot = false;
    bool heartbeat_only = false;  // a stand-in while the window is full
    // Pipelined: a batch built from the end of the one before it, sent while
    // that one is still in flight (see _append_in_flight). `send_from` is the
    // first index the request carries; `next_idx` the acknowledged one.
    bool pipelined = false;
    log_index_type send_from{};
    // The window has room and the log has more past this batch: send the next
    // one as soon as this one is dispatched.
    bool fill_window = false;
    // Timed because this runs on the thread that sends to EVERY follower in
    // turn (see warn_if_slow_append_send): a send that stalls starves the
    // followers after it of heartbeats.
    const auto send_entered = std::chrono::steady_clock::now();
    std::chrono::steady_clock::time_point lock_acquired;

    {
        std::lock_guard<std::mutex> lock(_mutex);
        lock_acquired = std::chrono::steady_clock::now();

        if (_state != kythira::server_state::leader) {
            return;
        }

        // A follower a configuration change removed after
        // replicate_to_followers() listed it (its C_new applied between that
        // list and this send) is not sent to. `_next_index[target]` here
        // used to put it back with next index 0, which nothing prunes again:
        // prev_log_index wrapped, every later round took it for a follower
        // behind the log and tried a snapshot, and a memory group with none
        // logged "No snapshot available to send" on every 2 ms tick for the
        // rest of the term (Redis layer-paths podman run 49713324493).
        const auto tracked = _next_index.find(target);
        if (tracked == _next_index.end()) {
            return;
        }
        next_idx = tracked->second;
        send_from = next_idx;
        auto last_log_idx = get_last_log_index();

        std::size_t window_size = 1;
        if constexpr (requires { _config.max_appends_in_flight(); }) {
            window_size = std::max<std::size_t>(1, _config.max_appends_in_flight());
        }

        // At most max_appends_in_flight() entry-carrying AppendEntries in
        // flight per follower; see _append_in_flight. The hold lasts one
        // election timeout at most: a reply that is late, queued behind
        // others or lost then costs that long, never the RPC's whole retry
        // budget, and the range is resent at most once per election timeout
        // instead of once per command.
        if (const auto busy = _append_in_flight.find(target); busy != _append_in_flight.end()) {
            const auto hold = _config.election_timeout_max();
            const auto now = std::chrono::steady_clock::now();
            auto& window = busy->second;
            // Batches an acknowledgement already covered (a later batch's
            // reply can overtake an earlier one's) are done.
            while (!window.empty() &&
                   window.front()._next_index + window.front()._count <= next_idx) {
                window.pop_front();
            }
            // The window is good only while it starts at the acknowledged
            // index (a rejection, a snapshot or a reset moved it otherwise)
            // and its oldest batch is still young.
            if (!window.empty() &&
                (window.front()._next_index != next_idx || now - window.front()._at >= hold)) {
                window.clear();
            }
            if (!window.empty()) {
                const auto end = window.back()._next_index + window.back()._count;
                // The next batch starts where the window ends, if the window
                // has room, its last batch was full, there is something past
                // it, and the entry before it is still in the log (not
                // compacted under the window). Behind a batch that was not
                // full the follower is sent nothing more until a reply: what
                // arrives meanwhile goes as one batch then. Sending each
                // small backlog at once instead (khold loopback bench, 4 KiB
                // writes at queue depth 32, windows of 4 and 8) turned every
                // few entries into a request of its own, each synced apart
                // on the follower, and random writes fell from ~900 to as
                // few as 28 IOPS.
                if (window.size() < window_size && window.back()._full && end <= last_log_idx &&
                    term_at(end - 1)) {
                    send_from = end;
                    pipelined = true;
                } else {
                    heartbeat_only = true;
                }
            }
            if (window.empty()) {
                _append_in_flight.erase(busy);
            }
            // At most one stand-in per half heartbeat interval. Every
            // client command and every host tick (2 ms in multi-raft)
            // replicates, and while a batch is in flight nothing counts the
            // follower as covered, so each of those used to send a
            // stand-in. Against a follower that answers slowly or not at
            // all (restarting, resetting connections) each stand-in held a
            // connection through its retries, and the leader filled the
            // follower's connection cap with them: every later request,
            // the batch's own retries included, was reset, and nothing
            // committed for minutes (khold docker colocated run, 12-30).
            // Half an interval keeps the follower's gap between messages
            // at no more than one heartbeat interval for any tick rate; one
            // stand-in in flight at a time (_standin_in_flight) bounds what
            // a follower that never answers can hold.
            if (heartbeat_only && !need_snapshot) {
                if (_standin_in_flight.contains(target)) {
                    return;
                }
                if (const auto sent = _last_append_sent.find(target);
                    sent != _last_append_sent.end() &&
                    now - sent->second._at < _heartbeat_interval / 2) {
                    return;
                }
                _standin_in_flight.insert(target);
            }
        }

        prev_log_index = send_from - 1;
        prev_log_term = term_id_type{0};

        if (prev_log_index > 0) {
            if (const auto term = term_at(prev_log_index)) {
                prev_log_term = *term;
            } else {
                _logger.debug("Previous entry not in log, switching to snapshot",
                              {{"node_id", node_id_to_string(_node_id)},
                               {"target", node_id_to_string(target)},
                               {"prev_log_index", std::to_string(prev_log_index)}});
                need_snapshot = true;
            }
        }

        if (!need_snapshot) {
            auto max_entries = heartbeat_only ? std::size_t{0} : _config.max_entries_per_append();
            // A byte cap too, where the configuration has one (see
            // raft_configuration::_max_append_bytes); the first entry always
            // goes so an oversized one cannot stall replication.
            std::size_t max_bytes = 0;
            if constexpr (requires { _config.max_append_bytes(); }) {
                max_bytes = _config.max_append_bytes();
            }
            std::size_t batch_bytes = 0;
            bool batch_full = false;  // stopped by a cap, not by the log's end
            const bool target_is_witness = is_witness_locked(target);
            for (log_index_type idx = send_from;
                 idx <= last_log_idx && entries_to_send.size() < max_entries; ++idx) {
                auto entry = get_log_entry(idx);
                if (entry.has_value()) {
                    const auto size = entry->command().size();
                    if (max_bytes != 0 && !entries_to_send.empty() &&
                        batch_bytes + size > max_bytes) {
                        batch_full = true;
                        break;
                    }
                    batch_bytes += size;
                    if (target_is_witness) {
                        entries_to_send.push_back(for_witness(std::move(*entry)));
                    } else {
                        entries_to_send.push_back(std::move(*entry));
                    }
                } else {
                    _logger.error(
                        "Log entry not found during replication",
                        {{"node_id", node_id_to_string(_node_id)}, {"index", std::to_string(idx)}});
                    break;
                }
            }

            // Moved, not copied, from here on: a disk-backed cache's chunk
            // entries are 4 MiB each, and this request used to be copied
            // into the retry lambda, into its continuation and into the
            // reply handler's capture, for every follower (GitHub issue
            // 942).
            entry_count = entries_to_send.size();
            if (max_entries != 0 && entry_count >= max_entries) {
                batch_full = true;
            }
            request = append_entries_request_type{
                _current_term, _node_id, prev_log_index, prev_log_term, std::move(entries_to_send),
                _commit_index};
            if (entry_count != 0) {
                auto& window = _append_in_flight[target];
                window.push_back(append_in_flight{send_from, entry_count,
                                                  std::chrono::steady_clock::now(), batch_full});
                fill_window = window_size > 1 && window.size() < window_size && batch_full &&
                              send_from + entry_count <= last_log_idx;
            }
            _last_append_sent[target] = append_sent{prev_log_index + entry_count, _commit_index,
                                                    std::chrono::steady_clock::now()};

            _logger.debug("Sending AppendEntries",
                          {{"node_id", node_id_to_string(_node_id)},
                           {"target", node_id_to_string(target)},
                           {"term", std::to_string(_current_term)},
                           {"prev_log_index", std::to_string(prev_log_index)},
                           {"prev_log_term", std::to_string(prev_log_term)},
                           {"num_entries", std::to_string(entry_count)},
                           {"leader_commit", std::to_string(_commit_index)}});

            timeout = _config.append_entries_timeout();
            // A stand-in that has not come back in half an election timeout
            // is too late to keep the follower's timer anyway; waiting the
            // full RPC timeout for it only kept the next one from going
            // (one stand-in in flight at a time, above).
            if (heartbeat_only) {
                timeout = std::min(timeout, std::chrono::duration_cast<std::chrono::milliseconds>(
                                                _config.election_timeout_min() / 2));
            }
        }
    }
    // _mutex released — safe to do blocking I/O now.

    if (need_snapshot) {
        send_install_snapshot_to(target);
        return;
    }

    auto start_time = std::chrono::steady_clock::now();
    // For read leases: the term this request carries, and a send time no
    // later than the real one (taken before the lock, so retries and lock
    // waits only make the lease shorter).
    const auto sent_term = request.term();
    const auto sent_at = send_entered;

    try {
        // Wrap the RPC call in a lambda for ErrorHandler::execute_with_retry
        auto rpc_operation =
            [this, target, request = std::move(request), timeout, stop_flag = _stop_flag,
             scope = _async_scope]() -> kythira::future_default<append_entries_response_type> {
            // The ticket is what makes this guard load-bearing rather than
            // advisory: while it is held, stop()'s drain cannot return, so
            // `this` cannot be destroyed underneath the body below.
            const auto drain_ticket = scope->enter();
            if (!drain_ticket || stop_flag->load(std::memory_order_acquire)) {
                return kythira::future_factory_default::makeExceptionalFuture<
                    append_entries_response_type>(
                    std::make_exception_ptr(std::runtime_error("node stopped")));
            }
            return _network_client.send_append_entries(target, request, timeout);
        };

        // Execute with retry using ErrorHandler (exponential backoff with
        // jitter). A stand-in is sent once: the next tick sends another
        // anyway, so a retried one only ever arrived after its replacement
        // and held a connection to the follower while it waited.
        std::optional<typename append_entries_error_handler_t::retry_policy> policy;
        if (heartbeat_only) {
            policy = typename append_entries_error_handler_t::retry_policy{
                .initial_delay = std::chrono::milliseconds{100},
                .max_delay = std::chrono::milliseconds{100},
                .backoff_multiplier = 2.0,
                .jitter_factor = 0.0,
                .max_attempts = 1};
        }
        auto response_future = _append_entries_error_handler.execute_with_retry(
            "append_entries", std::move(rpc_operation), policy);

        // Handle response asynchronously using thenTry to get folly::Try<response>
        std::move(response_future)
            .thenTry([this, target, next_idx = send_from, entry_count, heartbeat_only, pipelined,
                      start_time, sent_term, sent_at, stop_flag = _stop_flag,
                      scope = _async_scope](auto try_response) {
                // The ticket is what makes this guard load-bearing rather than
                // advisory: while it is held, stop()'s drain cannot return, so
                // `this` cannot be destroyed underneath the body below.
                const auto drain_ticket = scope->enter();
                if (!drain_ticket || stop_flag->load(std::memory_order_acquire)) {
                    return;
                }
                // Before the lock: the append ack observer times the
                // follower and the link, not this leader's own lock holds
                // (a slow local sync would otherwise make every follower
                // look as slow as the leader).
                const auto answered_at = std::chrono::steady_clock::now();
                std::unique_lock<std::mutex> lock(_mutex);

                // This RPC's slot, if it held one and nothing replaced it.
                if (heartbeat_only) {
                    _standin_in_flight.erase(target);
                }
                // A batch that succeeded leaves the window alone; one that
                // failed or was refused takes the batches after it too, since
                // they cannot apply past its gap and are resent from the
                // acknowledged index.
                bool batch_succeeded = false;
                if (!try_response.hasException()) {
                    batch_succeeded = try_response.value().success();
                }
                if (entry_count != 0) {
                    if (const auto it = _append_in_flight.find(target);
                        it != _append_in_flight.end()) {
                        auto& window = it->second;
                        if (batch_succeeded) {
                            std::erase_if(window, [&](const append_in_flight& b) {
                                return b._next_index == next_idx;
                            });
                        } else {
                            drop_appends_from_locked(target, next_idx);
                        }
                        if (window.empty()) {
                            _append_in_flight.erase(target);
                        }
                    }
                }

                // Calculate RPC latency (including retry delays)
                auto end_time = std::chrono::steady_clock::now();
                auto latency =
                    std::chrono::duration_cast<std::chrono::milliseconds>(end_time - start_time);

                _metrics.set_metric_name("raft_append_entries_latency");
                _metrics.add_dimension("node_id", node_id_to_string(_node_id));
                _metrics.add_dimension("target", node_id_to_string(target));
                _metrics.add_duration(
                    std::chrono::duration_cast<std::chrono::nanoseconds>(latency));
                _metrics.emit();

                if (try_response.hasException()) {
                    // RPC failed after all retry attempts - log error and mark follower as
                    // unresponsive
                    try {
                        std::rethrow_exception(try_response.exception());
                    } catch (const std::exception& e) {
                        auto error_msg = std::format(
                            "AppendEntries RPC failed after retries: node_id={}, target={}, "
                            "error={}",
                            node_id_to_string(_node_id), node_id_to_string(target), e.what());
                        _logger.warning(error_msg);
                    }

                    _unresponsive_followers.insert(target);
                    // A failed stand-in keeps its send time, so the
                    // half-interval spacing above still holds: a follower
                    // that refuses connections at once would otherwise be
                    // sent a stand-in on every tick. A failed batch is
                    // resent on the next tick.
                    if (!heartbeat_only) {
                        _last_append_sent.erase(target);
                    }
                    note_peer_rpc_failure(target);

                    _metrics.set_metric_name("raft_append_entries_failed");
                    _metrics.add_dimension("node_id", node_id_to_string(_node_id));
                    _metrics.add_dimension("target", node_id_to_string(target));
                    _metrics.add_one();
                    _metrics.emit();

                    return;
                }

                auto response = try_response.value();
                // Any response at all means the peer is reachable.
                note_peer_rpc_success(target);

                // Check if we've been deposed
                if (response.term() > _current_term) {
                    auto msg = std::format(
                        "Discovered higher term in AppendEntries response, stepping down: "
                        "node_id={}, old_term={}, new_term={}",
                        node_id_to_string(_node_id), _current_term, response.term());
                    _logger.info(msg);

                    become_follower(response.term());
                    return;
                }

                // Only process response if we're still leader in the same term
                if (_state != kythira::server_state::leader || response.term() != _current_term) {
                    return;
                }
                // Success or not, an answer at this term reset the follower's
                // election timer when it took the request.
                note_lease_ack(target, sent_term, sent_at);

                // A reply from a peer this leader no longer tracks — removed by a
                // configuration change that committed while the RPC was in flight —
                // must not put it back: `_next_index` is the replication fan-out,
                // so recreating the entry kept the leader sending AppendEntries to
                // the removed server for the rest of its term.
                if (!_next_index.contains(target)) {
                    return;
                }

                if (response.success()) {
                    if (entry_count != 0 && _append_ack_observer) {
                        _append_ack_observer(target,
                                             std::chrono::duration_cast<std::chrono::nanoseconds>(
                                                 answered_at - start_time));
                    }
                    // Success - update next_index and match_index. Only ever
                    // forward: heartbeats and AppendEntries to one follower
                    // overlap, so a reply to an older, shorter request can
                    // land after a newer one. Taking it as-is moved
                    // match_index backwards and, once the log was compacted,
                    // pushed next_index behind the snapshot and made an
                    // up-to-date follower take an InstallSnapshot.
                    auto new_match_index = next_idx + entry_count - 1;
                    if (new_match_index > _match_index[target]) {
                        _match_index[target] = new_match_index;
                    }
                    if (new_match_index + 1 > _next_index[target]) {
                        _next_index[target] = new_match_index + 1;
                    }

                    // Remove from unresponsive set
                    _unresponsive_followers.erase(target);

                    _logger.debug("AppendEntries succeeded",
                                  {{"node_id", node_id_to_string(_node_id)},
                                   {"target", node_id_to_string(target)},
                                   {"match_index", std::to_string(new_match_index)},
                                   {"next_index", std::to_string(_next_index[target])}});

                    _metrics.set_metric_name("raft_entries_replicated");
                    _metrics.add_dimension("node_id", node_id_to_string(_node_id));
                    _metrics.add_dimension("target", node_id_to_string(target));
                    _metrics.add_count(entry_count);
                    _metrics.emit();

                    // How far this follower trails the leader's log once the
                    // reply is counted: zero for a caught-up follower, and
                    // what an operator watches for one that is falling behind.
                    _metrics.set_metric_name("raft_follower_lag");
                    _metrics.add_dimension("node_id", node_id_to_string(_node_id));
                    _metrics.add_dimension("target", node_id_to_string(target));
                    _metrics.add_value(
                        static_cast<double>(get_last_log_index() - _match_index[target]));
                    _metrics.emit();

                    // Try to advance commit index
                    advance_commit_index();

                    // Still behind: send the next batch now rather than at the
                    // next tick or command, so a lagging follower is fed one
                    // batch after another with one in flight (_append_in_flight).
                    //
                    // Looked up, not indexed: the commit above can apply a
                    // C_new that drops `target` from `_next_index`. Until
                    // C_new applies the leader is still under C_old,new, so
                    // the removed server's own reply can be the one that
                    // completes C_old's majority, and `_next_index[target]`
                    // here put it straight back with next index 0. The leader
                    // then sent it InstallSnapshot and AppendEntries until the
                    // next configuration change pruned it again, and a
                    // removed KMS member that restarted with the data role in
                    // that window got a catalog replica nothing had added
                    // (kms_node_migration_test).
                    if (entry_count != 0 && _state == kythira::server_state::leader) {
                        if (const auto it = _next_index.find(target);
                            it != _next_index.end() && it->second <= get_last_log_index()) {
                            lock.unlock();
                            send_append_entries_to(target);
                        }
                    }
                } else if (pipelined) {
                    // A pipelined batch refused: the follower had not taken
                    // the batch before it yet (requests to one follower can
                    // arrive out of order) or that batch failed. It says
                    // nothing about where the logs diverge, so next_index
                    // stays; a real divergence shows on the batch sent from
                    // next_index itself. Its window is already dropped from
                    // here on. Resent at once only when every batch before it
                    // has been acknowledged (the follower took them after
                    // refusing this one); while an earlier batch is still out,
                    // its own reply resends, since resending now only met the
                    // same gap again, one refusal after another for as long
                    // as that batch was lost and retrying.
                    _logger.debug("Pipelined AppendEntries refused",
                                  {{"node_id", node_id_to_string(_node_id)},
                                   {"target", node_id_to_string(target)},
                                   {"request_next_index", std::to_string(next_idx)},
                                   {"next_index", std::to_string(_next_index[target])}});
                    if (next_idx == _next_index[target]) {
                        lock.unlock();
                        send_append_entries_to(target);
                    }
                } else {
                    // A rejection of a request sent from a next_index that has
                    // since moved is stale: a newer reply already moved it on
                    // (an acknowledgement, or a rejection that backed it off and
                    // retried). Heartbeats overlap, so a slow follower's
                    // rejections of earlier rounds keep arriving after it has
                    // caught up; acting on each pulled next_index back to the
                    // conflict hint every time, re-sent entries the follower
                    // already held, and, once the log was compacted past that
                    // hint, made a caught-up follower take a snapshot.
                    if (next_idx != _next_index[target]) {
                        _logger.debug("Ignoring stale AppendEntries rejection",
                                      {{"node_id", node_id_to_string(_node_id)},
                                       {"target", node_id_to_string(target)},
                                       {"request_next_index", std::to_string(next_idx)},
                                       {"next_index", std::to_string(_next_index[target])}});
                        return;
                    }

                    // Failure - decrement next_index and retry
                    _logger.debug("AppendEntries rejected, decrementing next_index",
                                  {{"node_id", node_id_to_string(_node_id)},
                                   {"target", node_id_to_string(target)},
                                   {"old_next_index", std::to_string(_next_index[target])}});

                    // Use conflict information if available for faster backtracking
                    if (response.conflict_index().has_value()) {
                        _next_index[target] = response.conflict_index().value();
                    } else {
                        // Decrement by 1 (conservative approach)
                        if (_next_index[target] > 1) {
                            _next_index[target]--;
                        }
                    }

                    _logger.debug("Retrying with new next_index",
                                  {{"node_id", node_id_to_string(_node_id)},
                                   {"target", node_id_to_string(target)},
                                   {"new_next_index", std::to_string(_next_index[target])}});

                    // Retry immediately — release lock first (send_append_entries_to acquires its
                    // own)
                    lock.unlock();
                    send_append_entries_to(target);
                }
            })
            // detach() rather than a bare discard - see
            // advertise_progress()'s call above for why. This is the
            // AppendEntries response handler - without detach(),
            // stdexec_backend would never advance next_index/match_index
            // or the commit index at all.
            .detach();

    } catch (const std::exception& e) {
        _logger.error("Exception sending AppendEntries", {{"node_id", node_id_to_string(_node_id)},
                                                          {"target", node_id_to_string(target)},
                                                          {"error", e.what()}});

        _unresponsive_followers.insert(target);
        // No reply handler will run to free the stand-in's slot, or the
        // batch's place in the window.
        const std::lock_guard<std::mutex> lock(_mutex);
        if (heartbeat_only) {
            _standin_in_flight.erase(target);
        }
        if (entry_count != 0) {
            drop_appends_from_locked(target, send_from);
        }
        fill_window = false;
    }
    warn_if_slow_append_send(target, send_entered, lock_acquired, start_time);
    // Pipelined replication: keep the window full while the log has more.
    if (fill_window) {
        send_append_entries_to(target);
    }
}

template<raft_types Types>
auto node<Types>::warn_if_slow_append_send(node_id_type target,
                                           std::chrono::steady_clock::time_point entered,
                                           std::chrono::steady_clock::time_point locked,
                                           std::chrono::steady_clock::time_point dispatched)
    -> void {
    // Handing an AppendEntries to the transport is asynchronous and takes
    // microseconds; the leader sends to its followers one after another on
    // one thread (replicate_to_followers_impl), so a send that takes a
    // heartbeat interval or more delays every follower after it, and enough
    // of them hand a follower an election. Split by where the time went:
    // waiting for _mutex, building the request under it, or dispatching the
    // RPC (including any retry continuation the backend runs inline). Added
    // for a leader whose heartbeats stopped for 430 ms right after it
    // proposed a split (multi_raft_split_integration_test, 2026-11-18),
    // where nothing in the log said which of the three it was.
    const auto now = std::chrono::steady_clock::now();
    if (now - entered < _heartbeat_interval) {
        return;
    }
    const auto ms = [](std::chrono::steady_clock::duration d) {
        return std::to_string(std::chrono::duration_cast<std::chrono::milliseconds>(d).count());
    };
    _logger.warning("Slow AppendEntries send: followers after this one wait",
                    {{"node_id", node_id_to_string(_node_id)},
                     {"target", node_id_to_string(target)},
                     {"total_ms", ms(now - entered)},
                     {"lock_wait_ms", ms(locked - entered)},
                     {"prepare_ms", ms(dispatched - locked)},
                     {"dispatch_ms", ms(now - dispatched)}});
}

template<raft_types Types>

auto node<Types>::send_install_snapshot_to(node_id_type target) -> void {
    // Only leaders send InstallSnapshot
    if (_state != kythira::server_state::leader) {
        return;
    }

    // One transfer per follower at a time. Every heartbeat round that finds
    // the follower still behind the snapshot lands here again; before the
    // transfer became asynchronous each of those blocked a thread until its
    // own copy finished, and now each would start another copy.
    {
        std::lock_guard<std::mutex> lock(_mutex);
        if (!_snapshot_transfers_in_flight.insert(target).second) {
            return;
        }
    }

    _logger.info("Sending InstallSnapshot to follower", {{"node_id", node_id_to_string(_node_id)},
                                                         {"target", node_id_to_string(target)},
                                                         {"term", std::to_string(_current_term)}});

    if constexpr (k_persistent_state) {
        // A persistent group sends a checkpoint of its engine as files
        // (file-install-snapshot Requirement 5).
        send_format1_snapshot_to(target);
        return;
    }

    // Load snapshot from persistence
    auto snapshot_opt = _persistence.load_snapshot();
    if (!snapshot_opt.has_value()) {
        _logger.error("No snapshot available to send", {{"node_id", node_id_to_string(_node_id)},
                                                        {"target", node_id_to_string(target)}});
        std::lock_guard<std::mutex> lock(_mutex);
        _snapshot_transfers_in_flight.erase(target);
        return;
    }

    auto snap = std::make_shared<const snapshot_type>(std::move(snapshot_opt.value()));
    const auto chunk_size = _config.snapshot_chunk_size();

    _logger.debug("Snapshot details",
                  {{"node_id", node_id_to_string(_node_id)},
                   {"last_included_index", std::to_string(snap->last_included_index())},
                   {"last_included_term", std::to_string(snap->last_included_term())},
                   {"snapshot_size", std::to_string(snap->state_machine_state().size())},
                   {"chunk_size", std::to_string(chunk_size)}});

    send_install_snapshot_chunk(target, std::move(snap), 0, 0);
}

template<raft_types Types>

auto node<Types>::send_install_snapshot_chunk(node_id_type target,
                                              std::shared_ptr<const snapshot_type> snap,
                                              std::size_t offset, std::size_t chunk_num) -> void {
    // Each chunk is sent from the previous chunk's reply rather than by
    // waiting on it. The transfer used to block on .get() per chunk, and it
    // is reached from an AppendEntries reply -- that is, on whichever thread
    // the transport completes futures on. A transport that completes them on
    // its own I/O thread (libcoap's) could then never deliver the reply being
    // waited for; one with a bounded completion pool deadlocked once every
    // pool thread held a waiting transfer, which multi-Raft reaches as soon
    // as a split leaves several new groups to snapshot at once.
    const auto& snapshot_data = snap->state_machine_state();
    const auto chunk_size = _config.snapshot_chunk_size();
    const std::size_t total_chunks =
        snapshot_data.empty() ? 1 : (snapshot_data.size() + chunk_size - 1) / chunk_size;

    const auto remaining = snapshot_data.size() - offset;
    const auto current_chunk_size = std::min(remaining, chunk_size);
    std::vector<std::byte> chunk_data(snapshot_data.begin() + offset,
                                      snapshot_data.begin() + offset + current_chunk_size);
    const bool is_last_chunk = (offset + current_chunk_size >= snapshot_data.size());

    install_snapshot_request_type request{_current_term,
                                          _node_id,
                                          snap->last_included_index(),
                                          snap->last_included_term(),
                                          offset,
                                          chunk_data,
                                          is_last_chunk};

    _logger.debug("Sending snapshot chunk", {{"node_id", node_id_to_string(_node_id)},
                                             {"target", node_id_to_string(target)},
                                             {"chunk", std::to_string(chunk_num + 1)},
                                             {"total_chunks", std::to_string(total_chunks)},
                                             {"offset", std::to_string(offset)},
                                             {"chunk_size", std::to_string(current_chunk_size)},
                                             {"is_last", is_last_chunk ? "true" : "false"}});

    // Send RPC with timeout and retry logic using ErrorHandler
    const auto timeout = _config.install_snapshot_timeout();
    const auto start_time = std::chrono::steady_clock::now();

    // Ends the transfer, successful or not, so the next heartbeat that finds
    // the follower behind may start a fresh one.
    const auto finish = [this, target] {
        std::lock_guard<std::mutex> lock(_mutex);
        _snapshot_transfers_in_flight.erase(target);
    };

    try {
        auto rpc_operation =
            [this, target, request, timeout, stop_flag = _stop_flag,
             scope = _async_scope]() -> kythira::future_default<install_snapshot_response_type> {
            const auto drain_ticket = scope->enter();
            if (!drain_ticket || stop_flag->load(std::memory_order_acquire)) {
                return kythira::future_factory_default::makeExceptionalFuture<
                    install_snapshot_response_type>(
                    std::make_exception_ptr(std::runtime_error("node stopped")));
            }
            return _network_client.send_install_snapshot(target, request, timeout);
        };

        // Execute with retry using ErrorHandler (exponential backoff with jitter)
        // For snapshots, use longer delays and more attempts due to larger data transfers
        auto response_future =
            _install_snapshot_error_handler.execute_with_retry("install_snapshot", rpc_operation);

        std::move(response_future)
            .thenTry([this, target, snap, offset, chunk_num, total_chunks, current_chunk_size,
                      is_last_chunk, start_time, finish, stop_flag = _stop_flag,
                      scope = _async_scope](auto try_response) {
                // While the ticket is held, stop()'s drain cannot return, so
                // `this` cannot be destroyed underneath the body below.
                const auto drain_ticket = scope->enter();
                if (!drain_ticket || stop_flag->load(std::memory_order_acquire)) {
                    return;
                }

                if (try_response.hasException()) {
                    try {
                        std::rethrow_exception(try_response.exception());
                    } catch (const std::exception& e) {
                        _logger.error(std::format(
                            "InstallSnapshot RPC failed after retries: node_id={}, target={}, "
                            "chunk={}/{}, offset={}, error={}",
                            node_id_to_string(_node_id), node_id_to_string(target), chunk_num + 1,
                            total_chunks, offset, e.what()));
                    } catch (...) {  // NOLINT(bugprone-empty-catch)
                    }

                    _metrics.set_metric_name("raft_install_snapshot_failed");
                    _metrics.add_dimension("node_id", node_id_to_string(_node_id));
                    _metrics.add_dimension("target", node_id_to_string(target));
                    _metrics.add_dimension("chunk", std::to_string(chunk_num + 1));
                    _metrics.add_dimension("total_chunks", std::to_string(total_chunks));
                    _metrics.add_one();
                    _metrics.emit();

                    // The next heartbeat that still finds the follower behind
                    // starts the transfer again from the beginning; the
                    // follower handles duplicate chunks.
                    finish();
                    return;
                }

                const auto response = try_response.value();

                const auto latency = std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::steady_clock::now() - start_time);
                _metrics.set_metric_name("raft_install_snapshot_chunk_latency");
                _metrics.add_dimension("node_id", node_id_to_string(_node_id));
                _metrics.add_dimension("target", node_id_to_string(target));
                _metrics.add_duration(
                    std::chrono::duration_cast<std::chrono::nanoseconds>(latency));
                _metrics.emit();

                {
                    std::unique_lock<std::mutex> lock(_mutex);

                    // Check if we've been deposed
                    if (response.term() > _current_term) {
                        _logger.info(std::format(
                            "Discovered higher term in InstallSnapshot response, stepping down: "
                            "node_id={}, old_term={}, new_term={}",
                            node_id_to_string(_node_id), _current_term, response.term()));
                        _snapshot_transfers_in_flight.erase(target);
                        become_follower(response.term());
                        return;
                    }

                    // Only continue if we're still leader in the same term
                    if (_state != kythira::server_state::leader ||
                        response.term() != _current_term) {
                        _snapshot_transfers_in_flight.erase(target);
                        return;
                    }

                    if (is_last_chunk) {
                        // Snapshot transfer complete - update next_index and
                        // match_index, unless the peer was removed while the
                        // transfer ran (see the AppendEntries reply path).
                        // Only ever forward, as on the AppendEntries reply
                        // path: AppendEntries may already have taken the
                        // follower past this snapshot while it was in flight.
                        if (_next_index.contains(target)) {
                            const auto last_included = snap->last_included_index();
                            if (_match_index[target] < last_included) {
                                _match_index[target] = last_included;
                            }
                            if (_next_index[target] < last_included + 1) {
                                _next_index[target] = last_included + 1;
                            }
                        }
                        _snapshot_transfers_in_flight.erase(target);
                    }
                }

                _logger.debug("Snapshot chunk sent successfully",
                              {{"node_id", node_id_to_string(_node_id)},
                               {"target", node_id_to_string(target)},
                               {"chunk", std::to_string(chunk_num + 1)}});

                if (!is_last_chunk) {
                    send_install_snapshot_chunk(target, snap, offset + current_chunk_size,
                                                chunk_num + 1);
                    return;
                }

                _logger.info("InstallSnapshot completed successfully",
                             {{"node_id", node_id_to_string(_node_id)},
                              {"target", node_id_to_string(target)},
                              {"last_included_index", std::to_string(snap->last_included_index())},
                              {"total_chunks", std::to_string(total_chunks)},
                              {"total_bytes", std::to_string(snap->state_machine_state().size())}});

                _metrics.set_metric_name("raft_install_snapshot_success");
                _metrics.add_dimension("node_id", node_id_to_string(_node_id));
                _metrics.add_dimension("target", node_id_to_string(target));
                _metrics.add_value(static_cast<double>(snap->state_machine_state().size()));
                _metrics.emit();
            })
            .detach();
    } catch (const std::exception& e) {
        _logger.error("Exception sending InstallSnapshot chunk",
                      {{"node_id", node_id_to_string(_node_id)},
                       {"target", node_id_to_string(target)},
                       {"chunk", std::to_string(chunk_num + 1)},
                       {"total_chunks", std::to_string(total_chunks)},
                       {"offset", std::to_string(offset)},
                       {"error", e.what()}});

        _metrics.set_metric_name("raft_install_snapshot_failed");
        _metrics.add_dimension("node_id", node_id_to_string(_node_id));
        _metrics.add_dimension("target", node_id_to_string(target));
        _metrics.add_dimension("chunk", std::to_string(chunk_num + 1));
        _metrics.add_one();
        _metrics.emit();
        finish();
    }
}

template<raft_types Types> auto node<Types>::emit_checkpoint_metrics() -> void {
    if constexpr (k_persistent_state) {
        _metrics.set_metric_name("raft_snapshot_checkpoints");
        _metrics.add_dimension("node_id", node_id_to_string(_node_id));
        _metrics.add_value(static_cast<double>(_checkpoints.count()));
        _metrics.emit();
        _metrics.set_metric_name("raft_snapshot_checkpoint_bytes");
        _metrics.add_dimension("node_id", node_id_to_string(_node_id));
        _metrics.add_value(static_cast<double>(_checkpoints.bytes()));
        _metrics.emit();
    }
}

template<raft_types Types> auto node<Types>::send_format1_snapshot_to(node_id_type target) -> void {
    if constexpr (!k_persistent_state) {
        (void)target;
        throw std::logic_error("format-1 InstallSnapshot from a byte-buffer group");
    } else {
        // Called with `target` already in _snapshot_transfers_in_flight.
        std::shared_ptr<const format1_send> transfer;
        {
            std::lock_guard<std::mutex> lock(_mutex);
            const auto give_up = [&](const std::string& why) {
                _logger.warning("Cannot send a format-1 snapshot",
                                {{"node_id", node_id_to_string(_node_id)},
                                 {"target", node_id_to_string(target)},
                                 {"why", why}});
                _metrics.set_metric_name("raft_install_snapshot_unsupported");
                _metrics.add_dimension("node_id", node_id_to_string(_node_id));
                _metrics.add_one();
                _metrics.emit();
                _snapshot_transfers_in_flight.erase(target);
            };
            if (_state != kythira::server_state::leader) {
                _snapshot_transfers_in_flight.erase(target);
                return;
            }
            if (_config.snapshot_staging_directory().empty()) {
                give_up("no snapshot_staging_directory is configured");
                return;
            }
            // Requirement 6.1: after a failed chunk, send the same
            // checkpoint again so the follower can resume it, as long as the
            // log still continues from it.
            if (const auto it = _format1_sends.find(target); it != _format1_sends.end()) {
                if (it->second->leader_term == _current_term &&
                    it->second->lease.index() >= _snapshot_index) {
                    transfer = it->second;
                } else {
                    _format1_sends.erase(it);
                }
            }
        }
        if (transfer) {
            _logger.info("Sending a format-1 snapshot again",
                         {{"node_id", node_id_to_string(_node_id)},
                          {"target", node_id_to_string(target)},
                          {"last_included_index", std::to_string(transfer->lease.index())}});
            send_format1_chunk(target, std::move(transfer), 0, 0);
            return;
        }
        {
            std::lock_guard<std::mutex> lock(_mutex);
            const auto give_up = [&](const std::string& why) {
                _logger.warning("Cannot send a format-1 snapshot",
                                {{"node_id", node_id_to_string(_node_id)},
                                 {"target", node_id_to_string(target)},
                                 {"why", why}});
                _metrics.set_metric_name("raft_install_snapshot_unsupported");
                _metrics.add_dimension("node_id", node_id_to_string(_node_id));
                _metrics.add_one();
                _metrics.emit();
                _snapshot_transfers_in_flight.erase(target);
            };
            if (_state != kythira::server_state::leader) {
                _snapshot_transfers_in_flight.erase(target);
                return;
            }
            // Requirement 5.1: the checkpoint is of what the state machine
            // has applied, taken under the node mutex so no apply runs
            // during it.
            const auto index = _state_machine.applied_index();
            term_id_type term{};
            if (index == _snapshot_index) {
                term = _snapshot_term;
            } else if (const auto entry = get_log_entry(index); entry.has_value()) {
                term = entry->term();
            } else {
                give_up("no term for applied index " + std::to_string(index));
                return;
            }
            checkpoint_registry::lease lease;
            try {
                lease = _checkpoints.acquire(index, term, [this](const std::filesystem::path& dir) {
                    return _state_machine.checkpoint(dir);
                });
            } catch (const std::exception& e) {
                give_up(std::string("checkpoint failed: ") + e.what());
                return;
            }
            emit_checkpoint_metrics();
            const auto encoded = lease.manifest().encode();
            transfer = std::make_shared<const format1_send>(format1_send{
                .lease = lease,
                .reader = snapshot_stream_reader(lease.directory(), lease.manifest()),
                .manifest = std::vector<std::byte>(
                    reinterpret_cast<const std::byte*>(encoded.data()),
                    reinterpret_cast<const std::byte*>(encoded.data() + encoded.size())),
                .leader_term = _current_term,
            });
            _format1_sends[target] = transfer;
            _logger.info("Sending format-1 snapshot",
                         {{"node_id", node_id_to_string(_node_id)},
                          {"target", node_id_to_string(target)},
                          {"last_included_index", std::to_string(index)},
                          {"last_included_term", std::to_string(term)},
                          {"total_bytes", std::to_string(transfer->reader.total_bytes())},
                          {"files", std::to_string(lease.manifest().files.size())}});
        }
        send_format1_chunk(target, std::move(transfer), 0, 0);
    }
}

template<raft_types Types>
auto node<Types>::send_format1_chunk(node_id_type target,
                                     std::shared_ptr<const format1_send> transfer,
                                     std::uint64_t offset, int stalls) -> void {
    if constexpr (!k_persistent_state) {
        (void)target;
        (void)transfer;
        (void)offset;
        (void)stalls;
        throw std::logic_error("format-1 InstallSnapshot from a byte-buffer group");
    } else {
        // As send_install_snapshot_chunk: each chunk is sent from the
        // previous chunk's reply. Requirement 5.1: one chunk in memory, read
        // from the checkpoint's files with positioned reads.
        const auto finish = [this, target] {
            std::lock_guard<std::mutex> lock(_mutex);
            _snapshot_transfers_in_flight.erase(target);
        };
        const auto total = transfer->reader.total_bytes();
        install_snapshot_request_type request{};
        try {
            request._term = transfer->leader_term;
            request._leader_id = _node_id;
            request._last_included_index = transfer->lease.index();
            request._last_included_term = transfer->lease.term();
            request._offset = static_cast<std::size_t>(offset);
            request._data = transfer->reader.read(offset, _config.snapshot_chunk_size());
            request._done = offset + request._data.size() >= total;
            request._format = install_snapshot_format::file_set;
            if (offset == 0) {
                request._manifest = transfer->manifest;
            }
        } catch (const std::exception& e) {
            _logger.error("Cannot read a snapshot chunk from the checkpoint",
                          {{"node_id", node_id_to_string(_node_id)},
                           {"target", node_id_to_string(target)},
                           {"offset", std::to_string(offset)},
                           {"error", e.what()}});
            finish();
            return;
        }
        const auto next_offset = offset + request._data.size();
        const bool is_last = request._done;
        const auto timeout = _config.install_snapshot_timeout();

        const auto send =
            [this, target, request, timeout, stop_flag = _stop_flag,
             scope = _async_scope]() -> kythira::future_default<install_snapshot_response_type> {
            const auto drain_ticket = scope->enter();
            if (!drain_ticket || stop_flag->load(std::memory_order_acquire)) {
                return kythira::future_factory_default::makeExceptionalFuture<
                    install_snapshot_response_type>(
                    std::make_exception_ptr(std::runtime_error("node stopped")));
            }
            return _network_client.send_install_snapshot(target, request, timeout);
        };
        // Requirement 6.3: the node-wide pacer, if any, decides when the
        // chunk may go. The wait is a future delay; no thread sleeps.
        auto rpc_operation = [send, pacer = _config.install_snapshot_pacer(),
                              bytes = request._data.size()]()
            -> kythira::future_default<install_snapshot_response_type> {
            const auto wait = pacer ? pacer->reserve(bytes) : std::chrono::nanoseconds{0};
            if (wait <= std::chrono::nanoseconds{0}) {
                return send();
            }
            return kythira::future_factory_default::makeFuture()
                .delay(std::chrono::duration_cast<std::chrono::milliseconds>(wait) +
                       std::chrono::milliseconds{1})
                .thenTry([send](const kythira::try_default<void>&) { return send(); });
        };
        try {
            _install_snapshot_error_handler.execute_with_retry("install_snapshot", rpc_operation)
                .thenTry([this, target, transfer, offset, next_offset, is_last, total, finish,
                          stalls, stop_flag = _stop_flag, scope = _async_scope](auto try_response) {
                    const auto drain_ticket = scope->enter();
                    if (!drain_ticket || stop_flag->load(std::memory_order_acquire)) {
                        return;
                    }
                    if (try_response.hasException()) {
                        std::string what = "unknown error";
                        try {
                            std::rethrow_exception(try_response.exception());
                        } catch (const std::exception& e) {
                            what = e.what();
                        } catch (...) {  // NOLINT(bugprone-empty-catch)
                        }
                        _logger.error("Format-1 InstallSnapshot chunk failed after retries",
                                      {{"node_id", node_id_to_string(_node_id)},
                                       {"target", node_id_to_string(target)},
                                       {"offset", std::to_string(offset)},
                                       {"error", what}});
                        _metrics.set_metric_name("raft_install_snapshot_failed");
                        _metrics.add_dimension("node_id", node_id_to_string(_node_id));
                        _metrics.add_dimension("target", node_id_to_string(target));
                        _metrics.add_one();
                        _metrics.emit();
                        finish();
                        return;
                    }
                    const auto response = try_response.value();
                    std::optional<std::uint64_t> resume_from;
                    {
                        std::lock_guard<std::mutex> lock(_mutex);
                        if (response.term() > _current_term) {
                            _snapshot_transfers_in_flight.erase(target);
                            become_follower(response.term());
                            return;
                        }
                        // Requirement 5.4: a transfer ends with the leadership
                        // it was started under.
                        if (_state != kythira::server_state::leader ||
                            _current_term != transfer->leader_term) {
                            _snapshot_transfers_in_flight.erase(target);
                            return;
                        }
                        const auto reason = response.reject_reason();
                        // Requirement 6.1: offset_mismatch with bytes_received
                        // means "go on from here": the follower has that much
                        // of this checkpoint staged.
                        const auto have = response.bytes_received();
                        if (reason == install_snapshot_reject_reason::offset_mismatch &&
                            have.has_value() && *have <= total && (*have != offset || stalls < 3)) {
                            resume_from = have;
                        } else if (reason.has_value()) {
                            _format1_sends.erase(target);
                            if (*reason == install_snapshot_reject_reason::stale_snapshot &&
                                _next_index.contains(target)) {
                                // Left where it was, `_next_index` would find
                                // the follower behind the compacted log on
                                // the next heartbeat and send the same
                                // snapshot again, forever: each send builds
                                // and ships the whole checkpoint, which kept
                                // a DynamoDB leader whose change log is on a
                                // remote volume too busy to answer its
                                // clients. So replication goes on from after
                                // the snapshot, as after a format-0 transfer.
                                //
                                // Only `_next_index` moves. `stale_snapshot`
                                // also answers a delayed chunk of an older
                                // transfer while the follower stages a newer
                                // one, and that follower may hold nothing
                                // past its own commit index; raising
                                // `_match_index` would count it toward the
                                // quorum for entries it lacks, and a leader
                                // could then commit (and acknowledge) an
                                // entry only a minority holds. The next
                                // AppendEntries settles it: a follower that
                                // has the snapshot's index accepts and its
                                // match index rises then; one that lacks it
                                // refuses and is walked back as usual.
                                const auto index = transfer->lease.index();
                                if (_next_index[target] < index + 1) {
                                    _next_index[target] = index + 1;
                                }
                            }
                            _logger.warning(
                                "Follower refused a format-1 snapshot chunk",
                                {{"node_id", node_id_to_string(_node_id)},
                                 {"target", node_id_to_string(target)},
                                 {"reason", std::string(to_string(*reason))},
                                 {"offset", std::to_string(offset)},
                                 {"last_included_index", std::to_string(transfer->lease.index())}});
                            _metrics.set_metric_name("raft_install_snapshot_refused");
                            _metrics.add_dimension("node_id", node_id_to_string(_node_id));
                            _metrics.add_dimension("reason", std::string(to_string(*reason)));
                            _metrics.add_one();
                            _metrics.emit();
                            // The next heartbeat that finds the follower behind
                            // starts again.
                            _snapshot_transfers_in_flight.erase(target);
                            return;
                        }
                        if (!resume_from.has_value() && is_last) {
                            _format1_sends.erase(target);
                            const auto index = transfer->lease.index();
                            if (_next_index.contains(target)) {
                                if (_match_index[target] < index) {
                                    _match_index[target] = index;
                                }
                                if (_next_index[target] < index + 1) {
                                    _next_index[target] = index + 1;
                                }
                            }
                            _snapshot_transfers_in_flight.erase(target);
                        }
                    }
                    if (resume_from.has_value()) {
                        _logger.info("Follower has part of this snapshot; going on from there",
                                     {{"node_id", node_id_to_string(_node_id)},
                                      {"target", node_id_to_string(target)},
                                      {"bytes_received", std::to_string(*resume_from)}});
                        send_format1_chunk(target, transfer, *resume_from,
                                           *resume_from == offset ? stalls + 1 : 0);
                        return;
                    }
                    if (!is_last) {
                        send_format1_chunk(target, transfer, next_offset, 0);
                        return;
                    }
                    _logger.info("Format-1 InstallSnapshot completed",
                                 {{"node_id", node_id_to_string(_node_id)},
                                  {"target", node_id_to_string(target)},
                                  {"last_included_index", std::to_string(transfer->lease.index())},
                                  {"total_bytes", std::to_string(total)}});
                    _metrics.set_metric_name("raft_install_snapshot_success");
                    _metrics.add_dimension("node_id", node_id_to_string(_node_id));
                    _metrics.add_dimension("target", node_id_to_string(target));
                    _metrics.add_value(static_cast<double>(total));
                    _metrics.emit();
                })
                .detach();
        } catch (const std::exception& e) {
            _logger.error("Exception sending a format-1 snapshot chunk",
                          {{"node_id", node_id_to_string(_node_id)},
                           {"target", node_id_to_string(target)},
                           {"offset", std::to_string(offset)},
                           {"error", e.what()}});
            finish();
        }
    }
}

// ============================================================================
// Peer-to-peer catch-up (.kiro/specs/peer2peer-log-replication/)
// ============================================================================

template<raft_types Types>

auto node<Types>::handle_fetch_log_entries(const fetch_log_entries_request_type& request)
    -> fetch_log_entries_response_type {
    std::lock_guard<std::mutex> lock(_mutex);

    _logger.debug("Received FetchLogEntries RPC",
                  {{"node_id", node_id_to_string(_node_id)},
                   {"requester_id", node_id_to_string(request.requester_id())},
                   {"from_index", std::to_string(request.from_index())},
                   {"to_index", std::to_string(request.to_index())}});

    // Requirement 5.4: available=false if this node doesn't itself have an entry
    // at from_index (already compacted into a snapshot, or simply doesn't have it
    // yet) — never blocks waiting to acquire it, never recurses into its own
    // peer2peer_replicator on the requester's behalf.
    // A witness holds descriptors, not payloads, so what it would serve is
    // not the log a data replica needs (.kiro/specs/khold-block-service/
    // task 4). Refused as unavailable, which the requester treats as a
    // failed catch-up attempt and leaves to the leader.
    if (is_witness()) {
        return fetch_log_entries_response_type{_node_id, false, term_id_type{0}, {}};
    }
    auto from_entry = get_log_entry(request.from_index());
    if (!from_entry.has_value()) {
        _logger.debug("FetchLogEntries: entry not available",
                      {{"node_id", node_id_to_string(_node_id)},
                       {"from_index", std::to_string(request.from_index())}});
        return fetch_log_entries_response_type{_node_id, false, term_id_type{0}, {}};
    }

    term_id_type prev_log_term{0};
    if (request.from_index() > 1) {
        auto prev_entry = get_log_entry(request.from_index() - 1);
        if (prev_entry.has_value()) {
            prev_log_term = prev_entry->term();
        }
        // else: the entry immediately before from_index was already compacted into
        // a snapshot whose term this node doesn't separately track here — falls
        // back to term 0, which will simply fail the requester's consistency check
        // (Requirement 6.2) and be treated as a failed catch-up attempt
        // (Requirement 7.1), never a safety issue (design.md Property 3).
    }

    // Requirement 5.5: never serve more than min(to_index, get_last_log_index()).
    auto last_index_to_serve = std::min(request.to_index(), get_last_log_index());
    std::vector<log_entry_type> entries_to_send;
    const bool requester_is_witness = is_witness_locked(request.requester_id());
    for (log_index_type idx = request.from_index(); idx <= last_index_to_serve; ++idx) {
        auto entry = get_log_entry(idx);
        if (!entry.has_value()) {
            break;
        }
        entries_to_send.push_back(requester_is_witness ? for_witness(std::move(*entry))
                                                       : std::move(*entry));
    }

    _logger.debug("FetchLogEntries: serving entries",
                  {{"node_id", node_id_to_string(_node_id)},
                   {"requester_id", node_id_to_string(request.requester_id())},
                   {"count", std::to_string(entries_to_send.size())}});

    return fetch_log_entries_response_type{_node_id, true, prev_log_term,
                                           std::move(entries_to_send)};
}

template<raft_types Types>

auto node<Types>::maybe_gossip_progress() -> void {
    // Requirement 3.2: advertised regardless of server_state (leader, candidate,
    // or follower) — a lagging leader that just lost an election still has
    // entries other nodes may need.
    address_type self_address;
    term_id_type term;
    log_index_type last_log_index;
    node_id_type self_id;
    {
        std::lock_guard<std::mutex> lock(_mutex);
        auto now = std::chrono::steady_clock::now();
        // Requirement 3.1: gated by progress_gossip_interval so this does not
        // fire on every maintenance-thread tick.
        if (std::chrono::duration_cast<std::chrono::milliseconds>(now - _last_progress_gossip) <
            _config.progress_gossip_interval()) {
            return;
        }
        _last_progress_gossip = now;
        self_address = _self_address;
        term = _current_term;
        last_log_index = get_last_log_index();
        self_id = _node_id;
    }

    // Requirement 3.3: best-effort, fire-and-forget — a transport error here must
    // never block or delay any Raft-critical operation. Captures _stop_flag per
    // this project's async-callback convention (guards against dangling `this`
    // if the node is destroyed while the future is still outstanding).
    auto stop_flag = _stop_flag;
    auto scope = _async_scope;
    _peer2peer_replicator.advertise_progress(self_id, self_address, term, last_log_index)
        .thenTry([this, stop_flag, scope](auto try_result) {
            // The ticket is what makes this guard load-bearing rather than
            // advisory: while it is held, stop()'s drain cannot return, so
            // `this` cannot be destroyed underneath the body below.
            const auto drain_ticket = scope->enter();
            if (!drain_ticket || stop_flag->load(std::memory_order_acquire)) {
                return;
            }
            if (try_result.hasException()) {
                this->_logger.debug("Failed to advertise progress via peer2peer_replicator",
                                    {{"node_id", node_id_to_string(this->_node_id)}});
            }
        })
        // detach() rather than a bare discard: under stdexec_backend a
        // discarded Future never starts its composed continuation at all
        // (lazy senders) - this thenTry callback would silently never run.
        .detach();
}

template<raft_types Types>

auto node<Types>::maybe_catch_up_from_peer() -> void {
    log_index_type from_index;
    log_index_type to_index;
    std::chrono::milliseconds timeout;
    {
        std::lock_guard<std::mutex> lock(_mutex);
        // Requirement 4.3: a leader never triggers catch-up fetches for itself —
        // it is, by definition of _commit_index's quorum requirement, never the
        // node furthest behind.
        if (_state == kythira::server_state::leader) {
            return;
        }
        // Requirement 4.5: at most one outstanding peer-to-peer fetch at a time.
        if (_catch_up_in_flight) {
            return;
        }
        // Requirement 4.1/4.2: only a gap larger than catch_up_gap_threshold
        // is worth a peer fetch. A smaller one closes in a single leader
        // AppendEntries batch, and fetching it would add a second writer to
        // the log tail for no gain. No digest at all means no gap.
        auto last_index = get_last_log_index();
        auto highest_known = _peer2peer_replicator.highest_known_last_log_index();
        if (!highest_known.has_value() || *highest_known <= last_index ||
            static_cast<std::uint64_t>(*highest_known - last_index) <=
                _config.catch_up_gap_threshold()) {
            return;
        }
        from_index = last_index + 1;
        auto max_entries = static_cast<log_index_type>(_config.catch_up_fetch_max_entries());
        to_index = max_entries > 0 ? from_index + max_entries - 1 : from_index;
        // Never ask for more than anyone is known to hold.
        to_index = std::min(to_index, *highest_known);
        timeout = _config.catch_up_fetch_timeout();
        _catch_up_in_flight = true;
    }

    _metrics.set_metric_name("raft_peer_catch_up_attempt");
    _metrics.add_dimension("node_id", node_id_to_string(_node_id));
    _metrics.add_one();
    _metrics.emit();

    auto stop_flag = _stop_flag;
    auto scope = _async_scope;
    _peer2peer_replicator.find_catch_up_source(from_index, to_index, timeout)
        .thenTry([this, stop_flag, scope, from_index, to_index, timeout](auto try_result) {
            // The ticket is what makes this guard load-bearing rather than
            // advisory: while it is held, stop()'s drain cannot return, so
            // `this` cannot be destroyed underneath the body below.
            const auto drain_ticket = scope->enter();
            if (!drain_ticket || stop_flag->load(std::memory_order_acquire)) {
                return;
            }

            // Requirement 4.4/7.1: no source known (including always, for
            // no_op_peer2peer_replicator) — no-op this tick, re-evaluated next tick.
            if (try_result.hasException() || !try_result.value().has_value()) {
                std::lock_guard<std::mutex> lock(this->_mutex);
                this->_catch_up_in_flight = false;
                return;
            }

            auto source = try_result.value().value();

            if constexpr (!network_client_with_log_fetch<network_client_type, node_id_type>) {
                // Requirement 5.3: transport doesn't support fetch_log_entries —
                // peer-to-peer catch-up is unreachable regardless of
                // peer2peer_replicator_type configuration.
                std::lock_guard<std::mutex> lock(this->_mutex);
                this->_catch_up_in_flight = false;
            } else {
                fetch_log_entries_request_type request{._requester_id = this->_node_id,
                                                       ._from_index = from_index,
                                                       ._to_index = to_index};

                this->_logger.debug("Attempting peer-to-peer catch-up fetch",
                                    {{"node_id", node_id_to_string(this->_node_id)},
                                     {"source_peer", node_id_to_string(source.node_id)},
                                     {"from_index", std::to_string(from_index)},
                                     {"to_index", std::to_string(to_index)}});

                const auto& stop_flag2 = stop_flag;
                const auto& scope2 = scope;
                this->_network_client.send_fetch_log_entries(source.node_id, request, timeout)
                    .thenTry([this, stop_flag2, scope2, from_index, source](auto resp_try) {
                        // The ticket is what makes this guard load-bearing rather than
                        // advisory: while it is held, stop()'s drain cannot return, so
                        // `this` cannot be destroyed underneath the body below.
                        const auto drain_ticket = scope2->enter();
                        if (!drain_ticket || stop_flag2->load(std::memory_order_acquire)) {
                            return;
                        }
                        {
                            std::lock_guard<std::mutex> lock(this->_mutex);
                            this->_catch_up_in_flight = false;
                        }

                        // Requirement 7.1: RPC failure — logged, no-op this tick.
                        if (resp_try.hasException()) {
                            this->_logger.debug(
                                "Peer-to-peer catch-up fetch failed",
                                {{"node_id", node_id_to_string(this->_node_id)},
                                 {"source_peer", node_id_to_string(source.node_id)}});
                            return;
                        }

                        auto response = resp_try.value();
                        if (!response.available()) {
                            this->_logger.debug(
                                "Peer-to-peer catch-up source unavailable",
                                {{"node_id", node_id_to_string(this->_node_id)},
                                 {"source_peer", node_id_to_string(source.node_id)}});
                            return;
                        }

                        // Requirement 6.2: apply exactly as if this were an AppendEntries
                        // payload from prev_log_index = from_index - 1 — same
                        // consistency-check-and-truncate guarantees as leader-driven
                        // replication (Requirement 6.1). Never touches _commit_index,
                        // _known_leader, or the election timer (Requirement 6.3).
                        append_entries_response_type consistency_response;
                        log_index_type new_last_index{};
                        pending_barrier pending;
                        {
                            std::lock_guard<std::mutex> lock(this->_mutex);
                            consistency_response = this->append_entries_with_consistency_check(
                                from_index - 1, response.prev_log_term(), response.entries(),
                                pending);
                            if (consistency_response.success()) {
                                this->cover_held_entries_locked(
                                    pending,
                                    from_index - 1 +
                                        static_cast<log_index_type>(response.entries().size()));
                            }
                            new_last_index = this->get_last_log_index();
                        }

                        // The same barrier the leader-driven path takes, at
                        // this path's own response boundary: a peer-fetched
                        // entry is advertised through progress gossip, and an
                        // entry this node has not made durable is one it does
                        // not hold (Requirement 1.2).
                        if (consistency_response.success() && pending._any &&
                            !this->settle_barrier(pending)) {
                            this->_logger.debug(
                                "Peer-to-peer catch-up barrier failed",
                                {{"node_id", node_id_to_string(this->_node_id)},
                                 {"source_peer", node_id_to_string(source.node_id)}});
                            return;
                        }

                        if (consistency_response.success()) {
                            this->_metrics.set_metric_name("raft_peer_catch_up_success");
                            this->_metrics.add_dimension("node_id",
                                                         node_id_to_string(this->_node_id));
                            this->_metrics.add_dimension("source_peer",
                                                         node_id_to_string(source.node_id));
                            this->_metrics.add_one();
                            this->_metrics.emit();
                            this->_logger.debug(
                                "Peer-to-peer catch-up succeeded",
                                {{"node_id", node_id_to_string(this->_node_id)},
                                 {"source_peer", node_id_to_string(source.node_id)},
                                 {"last_log_index", std::to_string(new_last_index)}});
                        } else {
                            // Requirement 6.2/7.1: consistency check failed — the fetched
                            // batch was discarded entirely, treated as a failed catch-up
                            // attempt (design.md Property 3: never a safety issue).
                            this->_logger.debug(
                                "Peer-to-peer catch-up consistency check failed",
                                {{"node_id", node_id_to_string(this->_node_id)},
                                 {"source_peer", node_id_to_string(source.node_id)}});
                        }
                    })
                    // detach() rather than a bare discard - see
                    // advertise_progress()'s call above for why. This inner
                    // chain is its own independent sender graph (the outer
                    // thenTry's callback isn't itself Future-returning), so
                    // it needs its own explicit detach() too.
                    .detach();
            }
        })
        .detach();
}

template<raft_types Types>

auto node<Types>::advance_commit_index() -> void {
    // Only leaders can advance commit index based on replication
    if (_state != kythira::server_state::leader) {
        return;
    }

    // Find the highest log index that has been replicated to a majority
    // Start from current commit index and work forward
    auto last_log_idx = get_last_log_index();

    // Joint-consensus-aware quorum check.
    // During joint consensus, an entry must achieve majority in BOTH C_old and C_new.
    auto has_commit_quorum = [&](log_index_type n) -> bool {
        auto count_acks = [&](const std::vector<node_id_type>& node_set) -> std::size_t {
            std::size_t cnt = 0;
            for (const auto& nid : node_set) {
                if (nid == _node_id) {
                    // The leader's self-ack, and the one place
                    // `.kiro/specs/durable-append-barrier/` Requirement 1.1
                    // changes what a commit means: an entry the leader has
                    // written but not yet barriered is an entry the leader
                    // does not hold, and it must not be counted toward the
                    // quorum that commits it. For an engine with no barrier —
                    // and for `memory_persistence_engine`, whose barrier is a
                    // no-op — `_durable_log_index` tracks the last append, so
                    // this is unconditional again and nothing changes.
                    if (_durable_log_index >= n) {
                        cnt++;
                    }
                    continue;
                }
                if (auto it = _match_index.find(nid); it != _match_index.end() && it->second >= n) {
                    cnt++;
                }
            }
            return cnt;
        };
        if (_configuration.is_joint_consensus() && _configuration.old_nodes()) {
            const auto& c_old = *_configuration.old_nodes();
            const auto& c_new = _configuration.nodes();
            return count_acks(c_old) * 2 > c_old.size() && count_acks(c_new) * 2 > c_new.size();
        }
        const auto& s = _configuration.nodes();
        return count_acks(s) * 2 > s.size();
    };

    // Commit predicates (.kiro/specs/khold-block-service/ task 5). The
    // majority above uses the latest configuration, as Raft does; the data
    // clauses use the configuration in force at each index, because a
    // lagging marker relaxes the rule only from its own index on: entries
    // before it still need the member, and commit when the marker does.
    // That makes the data clauses non-monotone across a marker, so a failure
    // there skips to the next configuration entry instead of stopping.
    // Groups with no witness and no lagging member under `majority` skip all
    // of this and run the check they always ran.
    const bool data_rule = commit_rule_locked() == kythira::commit_rule::all_in_sync;
    std::vector<std::pair<log_index_type, cluster_configuration_type>> changes;
    std::optional<cluster_configuration_type> in_force;
    const bool need_data = data_rule || has_data_roles(_configuration);
    if (need_data) {
        for (auto it = _log.rbegin(); it != _log.rend() && it->index() > _commit_index; ++it) {
            if (it->type() == entry_type::configuration && it->index() <= last_log_idx) {
                changes.emplace_back(it->index(),
                                     deserialize_configuration<node_id_type>(it->command()));
            }
        }
        std::reverse(changes.begin(), changes.end());
        in_force = changes.empty() ? _configuration : configuration_at(_commit_index);
    }
    std::size_t next_change = 0;

    for (log_index_type n = _commit_index + 1; n <= last_log_idx; ++n) {
        bool data_ok = true;
        if (need_data) {
            while (next_change < changes.size() && changes[next_change].first <= n) {
                in_force = changes[next_change].second;
                ++next_change;
            }
            data_ok = data_clauses_hold(n, *in_force);
        }
        if (has_commit_quorum(n) && !data_ok) {
            // Only the data clauses failed. Under the same configuration
            // they fail for every later index too; the next configuration
            // entry may record the missing member as lagging.
            if (next_change < changes.size()) {
                n = changes[next_change].first - 1;
                continue;
            }
            break;
        }
        if (has_commit_quorum(n)) {
            // Raft safety requirement: only commit entries from current term directly
            // Entries from previous terms are committed indirectly
            auto entry_opt = get_log_entry(n);
            if (entry_opt.has_value() && entry_opt->term() == _current_term) {
                // Advance commit index
                auto old_commit_index = _commit_index;
                _commit_index = n;

                _logger.info("Advanced commit index",
                             {{"node_id", node_id_to_string(_node_id)},
                              {"old_commit_index", std::to_string(old_commit_index)},
                              {"new_commit_index", std::to_string(_commit_index)}});

                // Emit commit metric
                _metrics.set_metric_name("entries_committed");
                _metrics.add_dimension("node_id", node_id_to_string(_node_id));
                _metrics.add_count(_commit_index - old_commit_index);
                _metrics.emit();

                // Trigger state machine application
                // This will also notify the commit waiter for each applied entry
                apply_committed_entries();
            }
            // else: entry from a previous term — keep scanning; a current-term entry
            // at a higher index may still satisfy quorum and pull this one along.
        } else {
            // This entry hasn't been replicated to majority yet
            // No point checking higher indices
            break;
        }
    }

    // Check for slow or unresponsive followers
    for (const auto& [peer_id, match_idx] : _match_index) {
        // If a follower is significantly behind, mark it as potentially unresponsive
        if (_commit_index > match_idx + 100) {  // Arbitrary threshold
            if (_unresponsive_followers.find(peer_id) == _unresponsive_followers.end()) {
                _logger.warning("Follower is lagging significantly",
                                {{"node_id", node_id_to_string(_node_id)},
                                 {"follower_id", node_id_to_string(peer_id)},
                                 {"follower_match_index", std::to_string(match_idx)},
                                 {"commit_index", std::to_string(_commit_index)},
                                 {"lag", std::to_string(_commit_index - match_idx)}});

                _unresponsive_followers.insert(peer_id);
            }
        } else {
            // Follower has caught up, remove from unresponsive set
            _unresponsive_followers.erase(peer_id);
        }
    }
}

template<raft_types Types>

auto node<Types>::apply_committed_entries() -> void {
    // Detect lag condition
    auto lag = _commit_index - _last_applied;

    if (lag == 0) {
        // No entries to apply
        return;
    }

    // Log catchup status if lag is significant
    if (lag > 10) {
        _logger.info("Applied index catchup needed",
                     {{"node_id", node_id_to_string(_node_id)},
                      {"last_applied", std::to_string(_last_applied)},
                      {"commit_index", std::to_string(_commit_index)},
                      {"lag", std::to_string(lag)}});

        // Emit catchup lag metric
        _metrics.set_metric_name("applied_index_lag");
        _metrics.add_dimension("node_id", node_id_to_string(_node_id));
        _metrics.add_value(static_cast<double>(lag));
        _metrics.emit();
    }

    // Apply at most max_batch_size entries per call, so one call never holds
    // `_mutex` for an unbounded stretch; the rest is picked up by the next
    // AppendEntries or heartbeat. There is deliberately no sleep between
    // entries: every caller holds `_mutex`, so a pause here (it used to be
    // 10 ms per entry once the lag passed 50) stopped this node answering
    // AppendEntries and votes for about a second per batch. A follower that
    // fell behind then applied 100 entries a second, its leader's RPCs to it
    // timed out, and with one voter down that lost the group its quorum.
    constexpr log_index_type max_batch_size = 100;

    auto batch_size = std::min(lag, max_batch_size);
    auto entries_to_apply = batch_size;

    _logger.debug("Starting entry application",
                  {{"node_id", node_id_to_string(_node_id)},
                   {"entries_to_apply", std::to_string(entries_to_apply)},
                   {"total_lag", std::to_string(lag)}});

    auto catchup_start_time = std::chrono::steady_clock::now();
    log_index_type entries_applied_in_batch = 0;

    // A state machine that makes each entry durable before apply() returns
    // (kythira::batched_durability_state_machine) does it once for a run of
    // normal entries instead: one fsync where there were up to 100, all of
    // them under `_mutex`. Results wait in `deferred_results` until that
    // fsync, so no waiter hears of an entry the disk does not have yet.
    constexpr bool k_batched_durability =
        !k_persistent_state && kythira::batched_durability_state_machine<state_machine_type>;
    [[maybe_unused]] std::vector<std::pair<log_index_type, std::shared_ptr<std::vector<std::byte>>>>
        deferred_results;
    [[maybe_unused]] bool durability_deferred = false;
    bool durability_failed = false;
    // Ends a deferred run: makes it durable, then hands out its results.
    // False if that failed, in which case its waiters get the error.
    auto settle_deferred_results = [&]() -> bool {
        if constexpr (k_batched_durability) {
            if (!durability_deferred) {
                return true;
            }
            durability_deferred = false;
            try {
                _state_machine.end_deferred_durability();
            } catch (const std::exception& e) {
                durability_failed = true;
                _logger.error(
                    "Failed to make a run of applied entries durable",
                    {{"node_id", node_id_to_string(_node_id)},
                     {"first_index", deferred_results.empty()
                                         ? std::string{}
                                         : std::to_string(deferred_results.front().first)},
                     {"last_index", deferred_results.empty()
                                        ? std::string{}
                                        : std::to_string(deferred_results.back().first)},
                     {"error", e.what()}});
                auto exception_ptr = std::current_exception();
                for (const auto& pending : deferred_results) {
                    _commit_waiter.notify_committed_and_applied(
                        pending.first, [exception_ptr](log_index_type) -> std::vector<std::byte> {
                            std::rethrow_exception(exception_ptr);
                        });
                }
                deferred_results.clear();
                return false;
            }
            for (const auto& pending : deferred_results) {
                _commit_waiter.notify_committed_and_applied(
                    pending.first, [result = pending.second](log_index_type) { return *result; });
            }
            deferred_results.clear();
        }
        return true;
    };

    // Apply all entries from last_applied + 1 to commit_index (or batch limit)
    while (_last_applied < _commit_index && entries_applied_in_batch < entries_to_apply) {
        auto next_index = _last_applied + 1;

        // Get the log entry to apply
        auto entry_opt = get_log_entry(next_index);
        if (!entry_opt.has_value()) {
            _logger.error("Failed to get log entry for application",
                          {{"node_id", node_id_to_string(_node_id)},
                           {"entry_index", std::to_string(next_index)},
                           {"last_applied", std::to_string(_last_applied)},
                           {"commit_index", std::to_string(_commit_index)}});
            break;
        }

        auto& entry = entry_opt.value();

        // Administration, no-op and configuration entries below act on what
        // the entries before them applied (a split reads the state machine)
        // and notify their own waiters, so a deferred run ends first.
        if (entry.type() != entry_type::normal && !settle_deferred_results()) {
            break;
        }

        // Counts this entry toward the automatic-snapshot threshold on every
        // path below that moves _last_applied past it (applied, skipped,
        // admin, no-op or configuration). A halt or an exhausted retry leaves
        // _last_applied where it was, so nothing is counted for the entry.
        struct applied_bytes_counter {
            node& self;
            log_index_type index;
            std::size_t bytes;
            ~applied_bytes_counter() {
                if (self._last_applied >= index) {
                    self._bytes_applied_since_snapshot += bytes;
                }
            }
        } count_applied_bytes{*this, next_index, entry.command().size()};

        // Administration entries (multi-Raft, `.kiro/specs/multi-raft/` §5.1) are
        // NOT applied to the state machine either. They are routed to the
        // sharding host's handler, which runs here — inside the apply loop, on
        // EVERY replica, at the same index — because that is what makes split
        // and merge deterministic across replicas.
        if (is_admin_entry_type(entry.type())) {
            if (_admin_entry_handler) {
                try {
                    _admin_entry_handler(entry, next_index, _state_machine);
                } catch (const std::exception& e) {
                    // The entry is committed: it is in the log on a majority and
                    // every other replica will apply it. Refusing to advance
                    // last_applied here would stall this replica forever on an
                    // entry it can never skip, so the failure is recorded loudly
                    // and application continues.
                    _logger.error("Administration entry handler failed",
                                  {{"node_id", node_id_to_string(_node_id)},
                                   {"entry_index", std::to_string(next_index)},
                                   {"entry_type", std::to_string(static_cast<int>(entry.type()))},
                                   {"error", e.what()}});
                    _metrics.set_metric_name("admin_entry_handler_failed");
                    _metrics.add_dimension("node_id", node_id_to_string(_node_id));
                    _metrics.add_one();
                    _metrics.emit();
                }
            } else {
                // Silently discarding a split would leave this replica's shard
                // map and the rest of the cluster's permanently disagreeing.
                _logger.warning("Administration entry committed with no handler installed",
                                {{"node_id", node_id_to_string(_node_id)},
                                 {"entry_index", std::to_string(next_index)},
                                 {"entry_type", std::to_string(static_cast<int>(entry.type()))}});
            }
            _commit_waiter.notify_committed_and_applied(next_index);
            _last_applied = next_index;
            entries_applied_in_batch++;
            continue;
        }

        // No-op barrier entries (Raft §5.4.2) are NOT applied to the state machine; their
        // sole purpose is to occupy a slot in the leader's own term so that
        // advance_commit_index()'s "only commit entries from current term directly" rule
        // has something to commit, which then pulls commit_index forward past any entries
        // inherited from previous terms.
        if (entry.type() == entry_type::no_op) {
            _commit_waiter.notify_committed_and_applied(next_index);
            _last_applied = next_index;
            entries_applied_in_batch++;
            continue;
        }

        // Configuration entries are NOT applied to the state machine; they advance the
        // configuration change protocol instead.
        if (entry.type() == entry_type::configuration) {
            auto new_config = deserialize_configuration<node_id_type>(entry.command());
            adopt_replicated_placement(entry.command());
            // Req 12.4 — voters dropped by a committed joint configuration
            // (a remove_server()) leave the placement map on every replica.
            // Done at the joint commit because that is the only committed
            // entry that still names them, in old_nodes().
            if (new_config.is_joint_consensus() && new_config.old_nodes()) {
                for (const auto& old_id : *new_config.old_nodes()) {
                    bool still_member =
                        std::find(new_config.nodes().begin(), new_config.nodes().end(), old_id) !=
                            new_config.nodes().end() ||
                        std::find(new_config.learners().begin(), new_config.learners().end(),
                                  old_id) != new_config.learners().end();
                    if (!still_member) {
                        _placement_map.erase(old_id);
                    }
                }
            }
            // Two learner adds in flight append two plain entries back to
            // back. Committing the first must not roll _configuration back
            // to it, nor prune the second's learner from _next_index below:
            // nothing would ever re-add it, so the leader would stop
            // replicating to that learner for good.
            const bool superseded = has_later_configuration_entry(entry.index());
            if (!superseded) {
                _configuration = new_config;
                sync_peer2peer_membership();
            }
            _awaiting_admission = false;
            _config_synchronizer.notify_configuration_committed(new_config, entry.index());
            // add_learner()/remove_learner() register on _commit_waiter (not
            // _config_synchronizer, which only tracks the joint/final voting-set
            // phases) — this is a no-op when nothing is pending for this index.
            _commit_waiter.notify_committed_and_applied(next_index);
            _last_applied = next_index;
            entries_applied_in_batch++;

            _logger.info("Applied configuration entry",
                         {{"node_id", node_id_to_string(_node_id)},
                          {"entry_index", std::to_string(entry.index())},
                          {"is_joint", new_config.is_joint_consensus() ? "true" : "false"}});

            if (new_config.is_joint_consensus() && _state == kythira::server_state::leader) {
                // Leader immediately appends C_new to start the second phase.
                // Learners are preserved unchanged — the joint phase only affects the voting set.
                cluster_configuration_type c_new{new_config.nodes(), false, std::nullopt,
                                                 new_config.learners()};
                carry_witnesses(c_new, new_config);
                auto c_new_bytes = encode_configuration(c_new);
                log_entry_type c_new_entry{._term = _current_term,
                                           ._index = get_last_log_index() + 1,
                                           ._command = std::move(c_new_bytes),
                                           ._type = entry_type::configuration};
                append_log_entry(c_new_entry);
                // Requirement 1.3, as at the other five configuration sites.
                persist_and_barrier_locked(c_new_entry);
                _logger.info("Appended C_new entry after joint commit",
                             {{"node_id", node_id_to_string(_node_id)},
                              {"c_new_index", std::to_string(c_new_entry.index())}});
            }

            if (!new_config.is_joint_consensus() && !superseded) {
                // C_new (or a plain learner-only) commit: remove peers that are no
                // longer tracked at all — checked against BOTH the voting set and the
                // learner set, so add_learner()'s freshly-admitted learner (present only
                // in learners(), not nodes()) is not immediately erased here.
                for (auto it = _next_index.begin(); it != _next_index.end();) {
                    bool in_new =
                        std::find(new_config.nodes().begin(), new_config.nodes().end(),
                                  it->first) != new_config.nodes().end() ||
                        std::find(new_config.learners().begin(), new_config.learners().end(),
                                  it->first) != new_config.learners().end();
                    if (!in_new && it->first != _node_id) {
                        _match_index.erase(it->first);
                        it = _next_index.erase(it);
                    } else {
                        ++it;
                    }
                }
                // Leader self-removal: step down after C_new commits.
                bool self_in_new = std::find(new_config.nodes().begin(), new_config.nodes().end(),
                                             _node_id) != new_config.nodes().end();
                if (!self_in_new && _state == kythira::server_state::leader) {
                    _logger.info("Leader removed from C_new, stepping down",
                                 {{"node_id", node_id_to_string(_node_id)}});
                    become_follower(_current_term);
                }
            }
            continue;
        }

        _logger.debug("Applying log entry to state machine",
                      {{"node_id", node_id_to_string(_node_id)},
                       {"entry_index", std::to_string(entry.index())},
                       {"entry_term", std::to_string(entry.term())},
                       {"command_size", std::to_string(entry.command().size())}});

        auto start_time = std::chrono::steady_clock::now();

        if constexpr (k_batched_durability) {
            if (!durability_deferred) {
                _state_machine.begin_deferred_durability();
                durability_deferred = true;
            }
        }

        try {
            // Apply entry to state machine and capture the result
            auto result = _state_machine.apply(entry.command(), entry.index());

            // Update last_applied index after successful application
            _last_applied = next_index;
            entries_applied_in_batch++;

            auto end_time = std::chrono::steady_clock::now();
            auto duration =
                std::chrono::duration_cast<std::chrono::microseconds>(end_time - start_time);

            _logger.debug("Successfully applied log entry",
                          {{"node_id", node_id_to_string(_node_id)},
                           {"entry_index", std::to_string(entry.index())},
                           {"last_applied", std::to_string(_last_applied)},
                           {"application_time_us", std::to_string(duration.count())}});

            // Emit application metric
            _metrics.set_metric_name("entry_applied");
            _metrics.add_dimension("node_id", node_id_to_string(_node_id));
            _metrics.add_duration(duration);
            _metrics.emit();

            // Notify CommitWaiter that this entry has been committed and applied
            // This will fulfill any pending futures waiting for this entry
            // Use shared_ptr to allow the lambda to be called multiple times
            auto shared_result = std::make_shared<std::vector<std::byte>>(std::move(result));
            if constexpr (k_batched_durability) {
                deferred_results.emplace_back(next_index, std::move(shared_result));
            } else {
                _commit_waiter.notify_committed_and_applied(
                    next_index, [shared_result](log_index_type) { return *shared_result; });
            }

            // Emit commit-to-application latency metric
            _metrics.set_metric_name("commit_to_application_latency");
            _metrics.add_dimension("node_id", node_id_to_string(_node_id));
            _metrics.add_duration(duration);
            _metrics.emit();

        } catch (const std::exception& e) {
            _logger.error("Failed to apply log entry to state machine",
                          {{"node_id", node_id_to_string(_node_id)},
                           {"entry_index", std::to_string(entry.index())},
                           {"entry_term", std::to_string(entry.term())},
                           {"command_size", std::to_string(entry.command().size())},
                           {"error", e.what()},
                           {"error_type", typeid(e).name()}});

            // The entries before this one stand on their own: end their
            // run, so a retry below applies (and syncs) this one by itself.
            if (!settle_deferred_results()) {
                break;
            }

            // Emit application failure metric
            _metrics.set_metric_name("entry_application_failed");
            _metrics.add_dimension("node_id", node_id_to_string(_node_id));
            _metrics.add_dimension("entry_index", std::to_string(entry.index()));
            _metrics.add_dimension("error_type", typeid(e).name());
            _metrics.add_one();
            _metrics.emit();

            // Handle failure according to configured policy
            auto policy = _config.get_application_failure_policy();

            if (policy == application_failure_policy::halt) {
                // Halt: Stop applying further entries (safe default)
                _logger.warning("Halting entry application due to failure (policy: halt)",
                                {{"node_id", node_id_to_string(_node_id)},
                                 {"failed_entry_index", std::to_string(entry.index())},
                                 {"last_applied", std::to_string(_last_applied)}});

                // Propagate error to pending futures, unless the state
                // machine deferred the entry (apply_deferred.hpp): it is
                // committed and the heartbeat's retry will apply it, so
                // its client waits for that answer rather than being told
                // a write failed that then lands.
                if (dynamic_cast<const apply_deferred*>(&e) == nullptr) {
                    auto exception_ptr = std::current_exception();
                    _commit_waiter.notify_committed_and_applied(
                        next_index, [exception_ptr](log_index_type) -> std::vector<std::byte> {
                            std::rethrow_exception(exception_ptr);
                        });
                }

                // Stop applying further entries
                break;
            }
            if (policy == application_failure_policy::retry) {
                // Retry: Attempt to retry application with exponential backoff
                _logger.warning(
                    "Retrying entry application due to failure (policy: retry)",
                    {{"node_id", node_id_to_string(_node_id)},
                     {"failed_entry_index", std::to_string(entry.index())},
                     {"max_attempts", std::to_string(_config.application_retry_max_attempts())}});

                bool retry_succeeded = false;
                auto delay = _config.application_retry_initial_delay();

                for (std::size_t attempt = 1; attempt <= _config.application_retry_max_attempts();
                     ++attempt) {
                    _logger.debug("Retry attempt for failed entry",
                                  {{"node_id", node_id_to_string(_node_id)},
                                   {"entry_index", std::to_string(entry.index())},
                                   {"attempt", std::to_string(attempt)},
                                   {"delay_ms", std::to_string(delay.count())}});

                    // Wait before retrying
                    std::this_thread::sleep_for(delay);

                    try {
                        // Retry applying entry to state machine and capture the result
                        auto result = _state_machine.apply(entry.command(), entry.index());

                        // Update last_applied index after successful retry
                        _last_applied = next_index;
                        retry_succeeded = true;

                        _logger.info("Successfully applied entry after retry",
                                     {{"node_id", node_id_to_string(_node_id)},
                                      {"entry_index", std::to_string(entry.index())},
                                      {"attempt", std::to_string(attempt)}});

                        // Notify CommitWaiter of successful application
                        // Use shared_ptr to allow the lambda to be called multiple times
                        auto shared_result =
                            std::make_shared<std::vector<std::byte>>(std::move(result));
                        _commit_waiter.notify_committed_and_applied(
                            next_index, [shared_result](log_index_type) { return *shared_result; });

                        // Emit retry success metric
                        _metrics.set_metric_name("entry_application_retry_success");
                        _metrics.add_dimension("node_id", node_id_to_string(_node_id));
                        _metrics.add_dimension("entry_index", std::to_string(entry.index()));
                        _metrics.add_dimension("attempts", std::to_string(attempt));
                        _metrics.add_one();
                        _metrics.emit();

                        break;

                    } catch (const std::exception& retry_error) {
                        _logger.warning("Retry attempt failed",
                                        {{"node_id", node_id_to_string(_node_id)},
                                         {"entry_index", std::to_string(entry.index())},
                                         {"attempt", std::to_string(attempt)},
                                         {"error", retry_error.what()}});

                        // Calculate next delay with exponential backoff
                        delay = std::chrono::milliseconds(static_cast<long long>(
                            delay.count() * _config.application_retry_backoff_multiplier()));
                        delay = std::min(delay, _config.application_retry_max_delay());
                    }
                }

                if (!retry_succeeded) {
                    _logger.error(
                        "All retry attempts exhausted for entry application",
                        {{"node_id", node_id_to_string(_node_id)},
                         {"entry_index", std::to_string(entry.index())},
                         {"attempts", std::to_string(_config.application_retry_max_attempts())}});

                    // Propagate error to pending futures
                    auto exception_ptr = std::current_exception();
                    _commit_waiter.notify_committed_and_applied(
                        next_index, [exception_ptr](log_index_type) -> std::vector<std::byte> {
                            std::rethrow_exception(exception_ptr);
                        });

                    // Emit retry exhausted metric
                    _metrics.set_metric_name("entry_application_retry_exhausted");
                    _metrics.add_dimension("node_id", node_id_to_string(_node_id));
                    _metrics.add_dimension("entry_index", std::to_string(entry.index()));
                    _metrics.add_one();
                    _metrics.emit();

                    // Stop applying further entries after exhausting retries
                    break;
                }

            } else if (policy == application_failure_policy::skip) {
                // Skip: Skip failed entry and continue (dangerous!)
                _logger.warning("Skipping failed entry and continuing (policy: skip - DANGEROUS)",
                                {{"node_id", node_id_to_string(_node_id)},
                                 {"skipped_entry_index", std::to_string(entry.index())},
                                 {"last_applied", std::to_string(_last_applied)}});

                // Update last_applied to skip this entry
                _last_applied = next_index;

                // Propagate error to pending futures for this entry
                auto exception_ptr = std::current_exception();
                _commit_waiter.notify_committed_and_applied(
                    next_index, [exception_ptr](log_index_type) -> std::vector<std::byte> {
                        std::rethrow_exception(exception_ptr);
                    });

                // Emit skip metric
                _metrics.set_metric_name("entry_application_skipped");
                _metrics.add_dimension("node_id", node_id_to_string(_node_id));
                _metrics.add_dimension("entry_index", std::to_string(entry.index()));
                _metrics.add_one();
                _metrics.emit();

                // Continue to next entry (dangerous - can lead to inconsistency)
                continue;
            }
        }
    }

    // A run still open (the batch limit, or the commit index, ended it).
    settle_deferred_results();

    // Log catchup completion
    auto catchup_end_time = std::chrono::steady_clock::now();
    auto catchup_duration = std::chrono::duration_cast<std::chrono::milliseconds>(
        catchup_end_time - catchup_start_time);

    if (entries_applied_in_batch > 0) {
        auto remaining_lag = _commit_index - _last_applied;

        _logger.info("Applied index catchup batch completed",
                     {{"node_id", node_id_to_string(_node_id)},
                      {"entries_applied", std::to_string(entries_applied_in_batch)},
                      {"last_applied", std::to_string(_last_applied)},
                      {"commit_index", std::to_string(_commit_index)},
                      {"remaining_lag", std::to_string(remaining_lag)},
                      {"duration_ms", std::to_string(catchup_duration.count())}});

        // Emit catchup throughput metric
        _metrics.set_metric_name("catchup_throughput");
        _metrics.add_dimension("node_id", node_id_to_string(_node_id));
        _metrics.add_value(static_cast<double>(entries_applied_in_batch));
        _metrics.emit();

        // Emit catchup duration metric
        _metrics.set_metric_name("catchup_duration");
        _metrics.add_dimension("node_id", node_id_to_string(_node_id));
        _metrics.add_duration(catchup_duration);
        _metrics.emit();

        // Never compact the log over entries whose writes failed to sync:
        // the log is then their only copy. The next run that syncs covers
        // them again (a failed sync keeps them owed) and snapshots then.
        if (!durability_failed) {
            maybe_create_snapshot_automatically();
        }

        // Emit remaining lag metric
        if (remaining_lag > 0) {
            _metrics.set_metric_name("catchup_remaining_lag");
            _metrics.add_dimension("node_id", node_id_to_string(_node_id));
            _metrics.add_value(static_cast<double>(remaining_lag));
            _metrics.emit();
        }
    }
}

template<raft_types Types>

auto node<Types>::create_snapshot() -> void {
    std::lock_guard<std::mutex> lock(_mutex);
    create_snapshot_locked();
}

template<raft_types Types>

auto node<Types>::maybe_create_snapshot_automatically() -> void {
    if constexpr (k_persistent_state) {
        emit_persistent_apply_lag();
        if (!persistent_compaction_enabled()) {
            return;
        }
    }
    const auto threshold = _config.snapshot_threshold_bytes();
    if constexpr (!k_persistent_state &&
                  kythira::deferred_snapshot_state_machine<state_machine_type>) {
        advance_deferred_snapshot(_bytes_applied_since_snapshot >= threshold &&
                                  _last_applied > _snapshot_index);
        return;
    }
    if (_bytes_applied_since_snapshot < threshold || _last_applied <= _snapshot_index) {
        return;
    }

    _logger.info("Applied log reached the snapshot threshold, snapshotting",
                 {{"node_id", node_id_to_string(_node_id)},
                  {"bytes_applied_since_snapshot", std::to_string(_bytes_applied_since_snapshot)},
                  {"snapshot_threshold_bytes", std::to_string(threshold)},
                  {"last_applied", std::to_string(_last_applied)}});

    try {
        create_snapshot_locked();
    } catch (const std::exception& e) {
        // This runs inside AppendEntries handling, heartbeat checks and commit
        // advancement. Letting a failed save escape would fail those instead,
        // and the log is no worse off than before the attempt. The byte count
        // is left as it is, so the next applied batch tries again.
        _logger.error("Automatic snapshot failed", {{"node_id", node_id_to_string(_node_id)},
                                                    {"last_applied", std::to_string(_last_applied)},
                                                    {"error", e.what()}});
        _metrics.set_metric_name("raft_automatic_snapshot_failed");
        _metrics.add_dimension("node_id", node_id_to_string(_node_id));
        _metrics.add_one();
        _metrics.emit();
    }
}

template<raft_types Types>

auto node<Types>::create_snapshot_locked() -> void {
    if constexpr (k_persistent_state) {
        create_persistent_snapshot_locked();
        note_snapshot_time();
        return;
    }
    _logger.info("Creating snapshot from current state machine state",
                 {{"node_id", node_id_to_string(_node_id)},
                  {"last_applied", std::to_string(_last_applied)}});

    auto start_time = std::chrono::steady_clock::now();

    // Capture current state from state machine
    std::vector<std::byte> state;
    if constexpr (!k_persistent_state) {
        state = _state_machine.get_state();
    }

    _logger.debug("State machine state captured", {{"node_id", node_id_to_string(_node_id)},
                                                   {"state_size", std::to_string(state.size())}});

    // Get the term of the last applied entry
    term_id_type last_applied_term = term_id_type{0};
    if (_last_applied > 0) {
        if (const auto term = term_at(_last_applied)) {
            last_applied_term = *term;
        }
    }

    // Create snapshot with captured state
    snapshot_type snap{_last_applied, last_applied_term, _configuration, state};
    save_snapshot_and_compact(snap, start_time);
}

template<raft_types Types>

auto node<Types>::advance_deferred_snapshot(bool threshold_reached) -> void {
    if constexpr (!k_persistent_state &&
                  kythira::deferred_snapshot_state_machine<state_machine_type>) {
        // One that a newer snapshot (installed from the leader, or made on
        // request) has overtaken is no use.
        if (_deferred_snapshot && _deferred_snapshot->index <= _snapshot_index) {
            _deferred_snapshot.reset();
        }
        if (!_deferred_snapshot) {
            if (!threshold_reached) {
                return;
            }
            _logger.info(
                "Applied log reached the snapshot threshold, snapshotting once its "
                "writes are on disk",
                {{"node_id", node_id_to_string(_node_id)},
                 {"bytes_applied_since_snapshot", std::to_string(_bytes_applied_since_snapshot)},
                 {"snapshot_threshold_bytes", std::to_string(_config.snapshot_threshold_bytes())},
                 {"last_applied", std::to_string(_last_applied)}});
            term_id_type last_applied_term = term_id_type{0};
            if (const auto term = term_at(_last_applied)) {
                last_applied_term = *term;
            }
            // The mark is taken after the state, so it covers every write
            // the state can name.
            auto state = _state_machine.snapshot_state_unsynced();
            const auto mark = _state_machine.snapshot_sync_mark();
            _deferred_snapshot =
                deferred_snapshot{_last_applied,  last_applied_term,
                                  _configuration, std::move(state),
                                  mark,           std::chrono::steady_clock::now()};
            // Bytes applied from here on count toward the next snapshot.
            _bytes_applied_since_snapshot = 0;
        }
        if (!_state_machine.snapshot_synced(_deferred_snapshot->sync_mark)) {
            return;  // the next apply or tick looks again
        }
        auto pending = std::move(*_deferred_snapshot);
        _deferred_snapshot.reset();
        _logger.info("Creating snapshot from state captured before its writes were synced",
                     {{"node_id", node_id_to_string(_node_id)},
                      {"last_included_index", std::to_string(pending.index)},
                      {"sync_wait_ms",
                       std::to_string(std::chrono::duration_cast<std::chrono::milliseconds>(
                                          std::chrono::steady_clock::now() - pending.captured_at)
                                          .count())}});
        snapshot_type snap{pending.index, pending.term, std::move(pending.configuration),
                           std::move(pending.state)};
        save_snapshot_and_compact(snap, std::chrono::steady_clock::now());
    } else {
        (void)threshold_reached;
    }
}

template<raft_types Types>

auto node<Types>::drive_deferred_snapshot_on_tick() -> void {
    if constexpr (!k_persistent_state &&
                  kythira::deferred_snapshot_state_machine<state_machine_type>) {
        if (!_deferred_snapshot) {
            return;
        }
        try {
            advance_deferred_snapshot(false);
        } catch (const std::exception& e) {
            // A tick must not fail over a snapshot save, and the log is no
            // worse off than before. The captured state is dropped, so the
            // next apply that reaches the threshold captures another.
            _logger.error("Automatic snapshot failed",
                          {{"node_id", node_id_to_string(_node_id)},
                           {"last_applied", std::to_string(_last_applied)},
                           {"error", e.what()}});
            _metrics.set_metric_name("raft_automatic_snapshot_failed");
            _metrics.add_dimension("node_id", node_id_to_string(_node_id));
            _metrics.add_one();
            _metrics.emit();
        }
    }
}

template<raft_types Types>

auto node<Types>::save_snapshot_and_compact(const snapshot_type& snap,
                                            std::chrono::steady_clock::time_point start_time)
    -> void {
    const auto& state = snap.state_machine_state();

    // Persist snapshot to storage
    _persistence.save_snapshot(snap);
    if (snap.last_included_index() == _last_applied) {
        // A deferred snapshot saved later than it was captured restarted the
        // count at the capture; what was applied since still counts.
        _bytes_applied_since_snapshot = 0;
    }

    auto end_time = std::chrono::steady_clock::now();
    auto duration = std::chrono::duration_cast<std::chrono::milliseconds>(end_time - start_time);

    _logger.info("Snapshot created successfully",
                 {{"node_id", node_id_to_string(_node_id)},
                  {"last_included_index", std::to_string(snap.last_included_index())},
                  {"last_included_term", std::to_string(snap.last_included_term())},
                  {"state_size", std::to_string(state.size())},
                  {"duration_ms", std::to_string(duration.count())}});

    // Emit metrics for snapshot creation
    _metrics.set_metric_name("raft_snapshot_created");
    _metrics.add_dimension("node_id", node_id_to_string(_node_id));
    _metrics.add_value(static_cast<double>(state.size()));
    _metrics.emit();

    _metrics.set_metric_name("raft_snapshot_creation_duration");
    _metrics.add_dimension("node_id", node_id_to_string(_node_id));
    _metrics.add_duration(duration);
    _metrics.emit();

    // Trigger log compaction after successful snapshot creation
    compact_log();
    note_snapshot_time();
}

template<raft_types Types>

auto node<Types>::create_snapshot(const std::vector<std::byte>& state_machine_state) -> void {
    std::lock_guard<std::mutex> lock(_mutex);
    if constexpr (k_persistent_state) {
        // A persistent group's state never moves as bytes; saving some would
        // make the next restart refuse the store.
        throw std::logic_error(
            "create_snapshot(state): not available for a persistent state "
            "machine; use create_snapshot()");
    }

    _logger.info("Creating snapshot with provided state",
                 {{"node_id", node_id_to_string(_node_id)},
                  {"last_applied", std::to_string(_last_applied)},
                  {"state_size", std::to_string(state_machine_state.size())}});

    auto start_time = std::chrono::steady_clock::now();

    // Get the term of the last applied entry
    term_id_type last_applied_term = term_id_type{0};
    if (_last_applied > 0) {
        if (const auto term = term_at(_last_applied)) {
            last_applied_term = *term;
        }
    }

    // Create snapshot with provided state
    snapshot_type snap{_last_applied, last_applied_term, _configuration, state_machine_state};

    // Persist snapshot to storage
    _persistence.save_snapshot(snap);

    auto end_time = std::chrono::steady_clock::now();
    auto duration = std::chrono::duration_cast<std::chrono::milliseconds>(end_time - start_time);

    _logger.info("Snapshot created successfully",
                 {{"node_id", node_id_to_string(_node_id)},
                  {"last_included_index", std::to_string(snap.last_included_index())},
                  {"last_included_term", std::to_string(snap.last_included_term())},
                  {"snapshot_size", std::to_string(state_machine_state.size())},
                  {"duration_ms", std::to_string(duration.count())}});

    _metrics.set_metric_name("raft_snapshot_created");
    _metrics.add_dimension("node_id", node_id_to_string(_node_id));
    _metrics.add_value(static_cast<double>(state_machine_state.size()));
    _metrics.emit();

    _metrics.set_metric_name("raft_snapshot_creation_duration");
    _metrics.add_dimension("node_id", node_id_to_string(_node_id));
    _metrics.add_duration(std::chrono::duration_cast<std::chrono::nanoseconds>(duration));
    _metrics.emit();

    // Trigger log compaction after snapshot creation
    compact_log();
}

template<raft_types Types>

auto node<Types>::compact_log() -> void {
    // Load the most recent snapshot to determine compaction point
    auto snapshot_opt = _persistence.load_snapshot();
    if (!snapshot_opt.has_value()) {
        _logger.debug("No snapshot available for log compaction",
                      {{"node_id", node_id_to_string(_node_id)}});
        return;
    }

    auto& snap = snapshot_opt.value();
    auto last_included_index = snap.last_included_index();
    if (last_included_index >= _snapshot_index) {
        _snapshot_index = last_included_index;
        _snapshot_term = snap.last_included_term();
        // Compaction may remove the log's configuration entries; the snapshot
        // carries the configuration they set.
        _boot_configuration = snap.configuration();
    }

    _logger.info("Compacting log", {{"node_id", node_id_to_string(_node_id)},
                                    {"last_included_index", std::to_string(last_included_index)},
                                    {"current_log_size", std::to_string(_log.size())}});

    if (_log.empty()) {
        _logger.debug("Log already empty, no compaction needed",
                      {{"node_id", node_id_to_string(_node_id)}});
        return;
    }

    auto first_log_index = _log.front().index();

    // Check if we have entries to compact
    if (last_included_index < first_log_index) {
        _logger.debug("Snapshot index is before log start, no compaction needed",
                      {{"node_id", node_id_to_string(_node_id)},
                       {"last_included_index", std::to_string(last_included_index)},
                       {"first_log_index", std::to_string(first_log_index)}});
        return;
    }

    // Calculate how many entries to remove
    std::size_t entries_to_remove = 0;
    for (const auto& entry : _log) {
        if (entry.index() <= last_included_index) {
            entries_to_remove++;
        } else {
            break;
        }
    }

    if (entries_to_remove == 0) {
        _logger.debug("No entries to compact", {{"node_id", node_id_to_string(_node_id)}});
        return;
    }

    auto old_log_size = _log.size();

    // Remove entries up to and including last_included_index
    _log.erase(_log.begin(), _log.begin() + entries_to_remove);

    // Delete entries from persistence
    _persistence.delete_log_entries_before(last_included_index + 1);
    // An engine discards the sequences of entries it compacts away unflushed;
    // the snapshot covers them, so no barrier may name one again.
    _undurable_seqs.erase(_undurable_seqs.begin(),
                          _undurable_seqs.upper_bound(last_included_index));

    auto new_log_size = _log.size();
    auto entries_removed = old_log_size - new_log_size;

    _logger.info("Log compaction completed",
                 {{"node_id", node_id_to_string(_node_id)},
                  {"entries_removed", std::to_string(entries_removed)},
                  {"old_log_size", std::to_string(old_log_size)},
                  {"new_log_size", std::to_string(new_log_size)},
                  {"last_included_index", std::to_string(last_included_index)}});

    _metrics.set_metric_name("raft_log_compacted");
    _metrics.add_dimension("node_id", node_id_to_string(_node_id));
    _metrics.add_count(entries_removed);
    _metrics.emit();

    _metrics.set_metric_name("raft_log_size_after_compaction");
    _metrics.add_dimension("node_id", node_id_to_string(_node_id));
    _metrics.add_value(static_cast<double>(new_log_size));
    _metrics.emit();
}

template<raft_types Types>
auto node<Types>::persistent_snapshot_marker() -> const std::vector<std::byte>& {
    return kythira::persistent_snapshot_marker();
}

template<raft_types Types> auto node<Types>::persistent_compaction_enabled() const -> bool {
    if constexpr (requires { _config.persistent_log_compaction(); }) {
        return _config.persistent_log_compaction();
    } else {
        return true;
    }
}

template<raft_types Types>
auto node<Types>::configuration_at(log_index_type index) const -> cluster_configuration_type {
    bool later_change = false;
    for (auto it = _log.rbegin(); it != _log.rend(); ++it) {
        if (it->type() != entry_type::configuration) {
            continue;
        }
        if (it->index() <= index) {
            return deserialize_configuration<node_id_type>(it->command());
        }
        later_change = true;
    }
    // No change at or below `index` in the log. With none above it either,
    // the configuration in force now was in force then. Otherwise it is the
    // one the log started from, when the node knows it.
    if (!later_change || _boot_configuration.nodes().empty()) {
        return _configuration;
    }
    return _boot_configuration;
}

template<raft_types Types> auto node<Types>::emit_persistent_apply_lag() -> void {
    if constexpr (k_persistent_state) {
        const auto durable = _state_machine.durable_applied_index();
        const auto lag = _last_applied > durable ? _last_applied - durable : log_index_type{0};
        _metrics.set_metric_name("raft_persistent_apply_lag");
        _metrics.add_dimension("node_id", node_id_to_string(_node_id));
        _metrics.add_value(static_cast<double>(lag));
        _metrics.emit();
    }
}

template<raft_types Types> auto node<Types>::create_persistent_snapshot_locked() -> void {
    if constexpr (k_persistent_state) {
        if (!persistent_compaction_enabled()) {
            _logger.debug("Persistent group keeps its log; snapshot skipped",
                          {{"node_id", node_id_to_string(_node_id)}});
            return;
        }

        // Requirement 3.3: an engine far behind on durability can be asked
        // to catch up first, so compaction is not held back indefinitely.
        if constexpr (requires { _state_machine.sync_durable(); }) {
            std::size_t bound = 0;
            if constexpr (requires { _config.persistent_sync_lag_entries(); }) {
                bound = _config.persistent_sync_lag_entries();
            }
            const auto durable = _state_machine.durable_applied_index();
            if (bound != 0 && _last_applied > durable &&
                static_cast<std::size_t>(_last_applied - durable) > bound) {
                // persistent-state-machine Requirement 9.2: a crash here has
                // applied batches the engine has not made durable.
                fiu_do_on("raft/persistent/before_sync",
                          throw std::runtime_error("chaos: crash before engine sync"););
                _state_machine.sync_durable();
            }
        }

        // Requirement 3.1: never past what the engine could still lose. A
        // power cut loses applied batches above the durable index, and the
        // node replays them from the log, so the log must still hold them.
        const auto durable = std::min(_state_machine.durable_applied_index(), _last_applied);
        if (durable <= _snapshot_index) {
            _logger.debug("Durable applied index has not passed the snapshot; nothing to compact",
                          {{"node_id", node_id_to_string(_node_id)},
                           {"durable_applied_index", std::to_string(durable)},
                           {"snapshot_index", std::to_string(_snapshot_index)}});
            return;
        }
        const auto term = term_at(durable);
        if (!term.has_value()) {
            // Only reachable if the log no longer holds the entry, which
            // compaction itself never allows; leave the log as it is.
            _logger.warning("No term for the durable applied index; compaction skipped",
                            {{"node_id", node_id_to_string(_node_id)},
                             {"durable_applied_index", std::to_string(durable)}});
            return;
        }

        // Requirement 3.2: metadata only. The configuration is the one in
        // force at the snapshot point; later configuration entries stay in
        // the log.
        snapshot_type snap{durable, *term, configuration_at(durable), persistent_snapshot_marker()};
        _persistence.save_snapshot(snap);
        // Requirement 9.2: a crash here has saved the snapshot point but
        // kept the log entries below it.
        fiu_do_on("raft/persistent/before_compact",
                  throw std::runtime_error("chaos: crash between snapshot and compaction"););
        _bytes_applied_since_snapshot = 0;

        _logger.info("Persistent snapshot metadata saved",
                     {{"node_id", node_id_to_string(_node_id)},
                      {"last_included_index", std::to_string(durable)},
                      {"last_applied", std::to_string(_last_applied)}});
        _metrics.set_metric_name("raft_snapshot_created");
        _metrics.add_dimension("node_id", node_id_to_string(_node_id));
        _metrics.add_dimension("kind", "persistent");
        _metrics.add_value(0.0);
        _metrics.emit();

        compact_log();
    }
}

template<raft_types Types>

auto node<Types>::install_snapshot(const snapshot_type& snap) -> void {
    auto start_time = std::chrono::steady_clock::now();

    _logger.info("Installing snapshot to state machine",
                 {{"node_id", node_id_to_string(_node_id)},
                  {"last_included_index", std::to_string(snap.last_included_index())},
                  {"last_included_term", std::to_string(snap.last_included_term())},
                  {"snapshot_size", std::to_string(snap.state_machine_state().size())}});

    try {
        // Restore state machine from snapshot. A persistent group's state
        // machine has already ingested the staged files
        // (handle_format1_install_snapshot_locked); its snapshot is the
        // metadata marker.
        if constexpr (k_persistent_state) {
            if (snap.state_machine_state() != persistent_snapshot_marker()) {
                throw std::logic_error(
                    "install_snapshot: a persistent group cannot install a "
                    "byte-buffer snapshot");
            }
        } else {
            _state_machine.restore_from_snapshot(snap.state_machine_state(),
                                                 snap.last_included_index());
        }

        // Restore cluster configuration from the snapshot
        _configuration = snap.configuration();
        _boot_configuration = _configuration;
        _awaiting_admission = false;
        sync_peer2peer_membership();

        // Update last_applied to snapshot's last_included_index
        _last_applied = snap.last_included_index();
        _snapshot_index = snap.last_included_index();
        _snapshot_term = snap.last_included_term();
        // Everything applied so far is inside the installed snapshot.
        _bytes_applied_since_snapshot = 0;

        // Update commit_index if snapshot index is higher
        if (snap.last_included_index() > _commit_index) {
            _commit_index = snap.last_included_index();

            _logger.debug("Updated commit_index from snapshot",
                          {{"node_id", node_id_to_string(_node_id)},
                           {"new_commit_index", std::to_string(_commit_index)}});
        }

        // Truncate log based on snapshot's last_included_index
        // Remove all entries up to and including the snapshot's last_included_index
        // Compared by each entry's own index, not by vector position: the
        // log need not start at index 1 (an earlier snapshot/compaction may
        // already have dropped a prefix), and position-based erasure then
        // removed entries the snapshot does not cover.
        if (!_log.empty() && snap.last_included_index() > 0) {
            auto covered_end = std::find_if(_log.begin(), _log.end(), [&](const auto& e) {
                return e.index() > snap.last_included_index();
            });
            auto entries_to_remove =
                static_cast<std::size_t>(std::distance(_log.begin(), covered_end));

            if (entries_to_remove > 0) {
                _log.erase(_log.begin(), covered_end);

                _logger.debug("Truncated log after snapshot installation",
                              {{"node_id", node_id_to_string(_node_id)},
                               {"entries_removed", std::to_string(entries_to_remove)},
                               {"remaining_entries", std::to_string(_log.size())}});
            }
        }

        auto end_time = std::chrono::steady_clock::now();
        auto duration =
            std::chrono::duration_cast<std::chrono::milliseconds>(end_time - start_time);

        _logger.info("Successfully installed snapshot to state machine",
                     {{"node_id", node_id_to_string(_node_id)},
                      {"last_applied", std::to_string(_last_applied)},
                      {"commit_index", std::to_string(_commit_index)},
                      {"remaining_log_entries", std::to_string(_log.size())},
                      {"duration_ms", std::to_string(duration.count())}});

        // Emit metrics for snapshot installation
        _metrics.set_metric_name("raft_snapshot_installation_duration");
        _metrics.add_dimension("node_id", node_id_to_string(_node_id));
        _metrics.add_duration(std::chrono::duration_cast<std::chrono::nanoseconds>(duration));
        _metrics.emit();

        _metrics.set_metric_name("raft_snapshot_installation_success");
        _metrics.add_dimension("node_id", node_id_to_string(_node_id));
        _metrics.add_dimension("snapshot_size", std::to_string(snap.state_machine_state().size()));
        _metrics.add_one();
        _metrics.emit();

    } catch (const std::exception& e) {
        _logger.error("Failed to install snapshot to state machine",
                      {{"node_id", node_id_to_string(_node_id)},
                       {"error", e.what()},
                       {"last_included_index", std::to_string(snap.last_included_index())}});

        _metrics.set_metric_name("raft_snapshot_installation_failure");
        _metrics.add_dimension("node_id", node_id_to_string(_node_id));
        _metrics.add_dimension("error_type", "state_machine_error");
        _metrics.add_one();
        _metrics.emit();

        // Re-throw the exception to propagate the error
        throw;
    }
}

// ============================================================================
// Bootstrap helpers
// ============================================================================

template<raft_types Types> auto node<Types>::is_fresh_node() -> bool {
    return _current_term == 0 && !_voted_for.has_value() &&
           _persistence.get_last_log_index() == 0 && !_persistence.load_snapshot().has_value();
}

template<raft_types Types>
auto node<Types>::bootstrap_retry_interval() const -> std::chrono::milliseconds {
    if constexpr (requires(const configuration_type& c) {
                      { c.bootstrap_retry_interval() } -> std::same_as<std::chrono::milliseconds>;
                  }) {
        return _config.bootstrap_retry_interval();
    } else {
        return std::chrono::milliseconds{5000};
    }
}

template<raft_types Types>
auto node<Types>::bootstrap_peer_find_timeout() const -> std::chrono::milliseconds {
    if constexpr (requires(const configuration_type& c) {
                      {
                          c.bootstrap_peer_find_timeout()
                      } -> std::same_as<std::chrono::milliseconds>;
                  }) {
        return _config.bootstrap_peer_find_timeout();
    } else {
        return std::chrono::milliseconds{2000};
    }
}

template<raft_types Types>
auto node<Types>::handle_cluster_join(const cluster_join_request_type& req)
    -> cluster_join_response_type {
    bool is_leader_now = false;
    bool defer = false;
    // Whether the joining id is already in the configuration, and if so
    // whether as a voter (of either half of a joint configuration) rather
    // than only as a learner.  Only meaningful when is_leader_now.
    bool present = false;
    bool voting_member = false;
    std::optional<peer_info<node_id_type, address_type>> redirect;

    {
        std::lock_guard<std::mutex> lock(_mutex);
        is_leader_now = (_state == kythira::server_state::leader);
        if (!is_leader_now && _known_leader.has_value()) {
            redirect = peer_info<node_id_type, address_type>{
                *_known_leader, address_type{node_id_to_string(*_known_leader)}};
        }
        // A node this leader is provisioning can start and send its join
        // before provision_node() returns, i.e. before its placement and the
        // voter it replaces are recorded (run_quorum_assessment records both
        // only once the call completes). add_learner() would then refuse it
        // for capacity, and since that refusal happens after this handler has
        // already answered "accepted", the joiner would wait forever as a
        // node nobody replicates to. Under rootless Podman a container starts
        // fast enough to hit this every time. While any provision is in
        // flight, answer a join that add_learner() would refuse with "not
        // accepted" instead: the joiner retries after its bootstrap interval,
        // by which time the record exists.
        if (is_leader_now) {
            const auto id = req.joining_node_id();
            voting_member =
                _membership.is_node_in_configuration(id, _configuration) || is_voting_member(id);
            present = voting_member || is_configuration_member(id);
            if (present && !voting_member) {
                // A learner re-joining from empty storage (see below): it is
                // rebound to the address it now advertises, so forget the
                // progress the previous incarnation made.  Replication then
                // finds its real log from scratch, and promote_to_voter()'s
                // catch-up check cannot pass on the old node's _match_index.
                _next_index[id] = get_last_log_index() + 1;
                _match_index[id] = 0;
            }
            bool provisioning = std::any_of(_pending_provisions.begin(), _pending_provisions.end(),
                                            [](const auto& kv) { return kv.second > 0; });
            defer = !present && provisioning && !group_has_admission_capacity(placement_of(id)) &&
                    !voter_replaced_by(id);
        }
    }

    if (defer) {
        _logger.info("Deferring ClusterJoin until the in-flight provision is recorded",
                     {{"node_id", node_id_to_string(_node_id)},
                      {"joining_node", node_id_to_string(req.joining_node_id())}});
        return cluster_join_response_type{false, std::nullopt};
    }

    if (is_leader_now) {
        // The joining node is not in any transport's static peer table, so its
        // advertised address is the only way this leader can replicate to it.
        bool has_address = true;
        if constexpr (requires { req.joining_address().empty(); }) {
            has_address = !req.joining_address().empty();
        }
        if (voting_member) {
            // Never rebind a voter's address from a ClusterJoin.  Only a
            // fresh node (empty storage) sends one, so a join under a
            // voter's id is either a duplicate of a join this leader already
            // admitted (same node, same address: rebinding would change
            // nothing) or a different, empty node claiming that id: a quorum
            // manager that reused a vanished node's id, or a voter that lost
            // its disk.  Rebinding for the latter would make this leader
            // replicate to the empty node while still counting the old
            // node's _match_index towards commit, and would let the empty
            // node vote under the voter's id: both break Raft safety.  A
            // voter whose address legitimately changed while keeping its
            // state is a restarting node: it never sends ClusterJoin and is
            // re-routed by peer discovery (run_reconnect) instead; one that
            // lost its state must be removed and re-added as a new node.
            // The reply stays "accepted", as before, so a duplicate join
            // completes; add_learner() below refuses the id either way.
            //
            // A learner is rebound (its progress was reset above): it
            // neither votes nor counts towards commit, and a provisioned
            // learner that restarts empty, possibly at a new address and
            // possibly after the leader that admitted it stepped down, has
            // no other way to tell the current leader where it is.
            _logger.warning(
                "ClusterJoin from a voter already in the configuration; "
                "keeping its current address",
                {{"node_id", node_id_to_string(_node_id)},
                 {"joining_node", node_id_to_string(req.joining_node_id())}});
        } else if (has_address) {
            update_peer_addresses({{req.joining_node_id(), req.joining_address()}});
        }

        // Fire-and-forget: add_learner() acquires its own lock, so call it after
        // releasing ours. The joining node is admitted as a learner (non-voting) —
        // it replicates and catches up before an operator or the leader's automatic
        // quorum-maintenance policy promotes it via promote_to_voter(). This avoids
        // the availability gap of a brand-new, empty node counting toward quorum
        // before it has replicated anything (.kiro/specs/non-voting-nodes/).
        // We discard the future's *result* (the log-append side-effect
        // already occurred) but still detach() it: under stdexec_backend
        // an actually-discarded Future never starts its composed
        // continuation chain at all (lazy senders) - detach() runs it to
        // completion in the background instead. Folly/boost are eager and
        // don't need this, but detach() is a portable no-op there too.
        add_learner(req.joining_node_id()).detach();
        return cluster_join_response_type{true, std::nullopt};
    }

    return cluster_join_response_type{false, redirect};
}

template<raft_types Types>
auto node<Types>::handle_cluster_leave(const cluster_leave_request_type& req)
    -> cluster_leave_response_type {
    bool is_leader_now = false;
    std::optional<peer_info<node_id_type, address_type>> redirect;

    {
        std::lock_guard<std::mutex> lock(_mutex);
        is_leader_now = (_state == kythira::server_state::leader);
        if (!is_leader_now && _known_leader.has_value()) {
            redirect = peer_info<node_id_type, address_type>{
                *_known_leader, address_type{node_id_to_string(*_known_leader)}};
        }
    }

    if (is_leader_now) {
        // Fire-and-forget: remove_server() acquires its own lock. detach()
        // rather than a bare discard - see handle_cluster_join()'s
        // add_learner() call above for why.
        remove_server(req.leaving_node_id()).detach();
        return cluster_leave_response_type{true, std::nullopt};
    }

    return cluster_leave_response_type{false, redirect};
}

template<raft_types Types> auto node<Types>::mark_awaiting_admission() -> void {
    std::lock_guard<std::mutex> lock(_mutex);
    _awaiting_admission = true;
}

template<raft_types Types> auto node<Types>::run_bootstrap() -> void {
    while (!_stop_requested.load(std::memory_order_acquire)) {
        auto peers = _peer_discovery.find_peers(bootstrap_peer_find_timeout()).get();

        if (peers.empty()) {
            // No peers → found a single-node cluster (existing behaviour)
            _logger.info("Bootstrap: no peers found, founding single-node cluster",
                         {{"node_id", node_id_to_string(_node_id)}});
            return;
        }

        _logger.info("Bootstrap: attempting to join cluster",
                     {{"node_id", node_id_to_string(_node_id)},
                      {"peer_count", std::to_string(peers.size())}});

        if constexpr (network_client_with_cluster_join<network_client_type, node_id_type>) {
            bool joined = false;
            auto timeout = bootstrap_peer_find_timeout();

            for (const auto& peer : peers) {
                if (_stop_requested.load(std::memory_order_acquire)) {
                    return;
                }

                auto try_join = [&](const address_type& addr) -> bool {
                    try {
                        cluster_join_request_type req;
                        req.node_id = _node_id;
                        req.contact_address = _self_address;

                        auto resp =
                            _network_client.send_cluster_join_request(addr, req, timeout).get();

                        if (resp.is_accepted()) {
                            _logger.info("Bootstrap: join accepted",
                                         {{"node_id", node_id_to_string(_node_id)},
                                          {"via", std::string(addr)}});
                            mark_awaiting_admission();
                            return true;
                        }

                        // Redirect: try the leader directly, once
                        if (resp.redirect_peer().has_value()) {
                            const auto& redir = *resp.redirect_peer();
                            _logger.debug("Bootstrap: redirected to leader",
                                          {{"node_id", node_id_to_string(_node_id)},
                                           {"leader", std::string(redir.address)}});
                            try {
                                auto resp2 =
                                    _network_client
                                        .send_cluster_join_request(redir.address, req, timeout)
                                        .get();
                                if (resp2.is_accepted()) {
                                    _logger.info("Bootstrap: join accepted via redirect",
                                                 {{"node_id", node_id_to_string(_node_id)}});
                                    mark_awaiting_admission();
                                    return true;
                                }
                            } catch (...) {
                                // redirect target unreachable
                            }
                        }
                    } catch (...) {
                        // peer unreachable
                    }
                    return false;
                };

                joined = try_join(peer.address);
                if (joined) {
                    return;
                }
            }
        }

        // All peers exhausted — wait and retry
        _logger.debug("Bootstrap: all peers exhausted, waiting before retry",
                      {{"node_id", node_id_to_string(_node_id)}});

        auto deadline = std::chrono::steady_clock::now() + bootstrap_retry_interval();
        while (std::chrono::steady_clock::now() < deadline) {
            if (_stop_requested.load(std::memory_order_acquire)) {
                return;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds{50});
        }
    }
}

template<raft_types Types>
auto node<Types>::leave_cluster(std::chrono::milliseconds timeout) -> void {
    if constexpr (!network_client_with_cluster_leave<network_client_type, node_id_type>) {
        return;
    } else {
        std::optional<address_type> leader_addr;
        {
            std::lock_guard<std::mutex> lock(_mutex);
            if (_known_leader.has_value()) {
                leader_addr = address_type{node_id_to_string(*_known_leader)};
            }
        }

        if (!leader_addr.has_value()) {
            _logger.warning("leave_cluster: no known leader, cannot send ClusterLeave",
                            {{"node_id", node_id_to_string(_node_id)}});
            return;
        }

        cluster_leave_request_type req;
        req.node_id = _node_id;

        try {
            auto resp =
                _network_client.send_cluster_leave_request(*leader_addr, req, timeout).get();

            if (resp.is_accepted()) {
                _logger.info("leave_cluster: accepted by leader",
                             {{"node_id", node_id_to_string(_node_id)}});
                return;
            }

            // Leader redirected us — try again with the real leader
            if (resp.redirect_peer().has_value()) {
                const auto& redir = *resp.redirect_peer();
                _logger.debug("leave_cluster: redirected to leader",
                              {{"node_id", node_id_to_string(_node_id)},
                               {"leader", std::string(redir.address)}});
                auto resp2 =
                    _network_client.send_cluster_leave_request(redir.address, req, timeout).get();
                if (resp2.is_accepted()) {
                    _logger.info("leave_cluster: accepted via redirect",
                                 {{"node_id", node_id_to_string(_node_id)}});
                }
            }
        } catch (const std::exception& e) {
            _logger.warning("leave_cluster: RPC failed",
                            {{"node_id", node_id_to_string(_node_id)}, {"error", e.what()}});
        }
    }
}

template<raft_types Types>
auto node<Types>::update_peer_addresses(
    const std::vector<peer_info<node_id_type, address_type>>& peers) -> void {
    if constexpr (requires(network_client_type& c, node_id_type id, address_type a) {
                      { c.update_peer_address(id, a) } -> std::same_as<void>;
                  }) {
        for (const auto& p : peers) {
            _network_client.update_peer_address(p.node_id, p.address);
        }
    }
}

template<raft_types Types> auto node<Types>::run_reconnect() -> void {
    // Restarting-node reconnection loop.  Waits for the first peer contact; if
    // no contact arrives within isolation_timeout, calls find_peers() and updates
    // the routing table, then sleeps and repeats.  Exits on peer contact or stop().

    auto isolation_timeout = std::chrono::milliseconds{_config.election_timeout_max().count() * 2};

    while (!_stop_requested.load(std::memory_order_acquire)) {
        // Wait for peer contact or timeout
        {
            std::unique_lock<std::mutex> lk(_reconnect_cv_mutex);
            if (_reconnect_cv.wait_for(lk, isolation_timeout, [this] {
                    return _known_leader.has_value() ||
                           _stop_requested.load(std::memory_order_acquire);
                })) {
                // Woken by peer contact or stop
                return;
            }
        }

        if (_stop_requested.load(std::memory_order_acquire)) {
            return;
        }

        // Timeout elapsed without peer contact — try peer discovery
        try {
            auto peers = _peer_discovery.find_peers(bootstrap_peer_find_timeout()).get();
            if (!peers.empty()) {
                _logger.info("Reconnect: updating peer addresses from discovery",
                             {{"node_id", node_id_to_string(_node_id)},
                              {"peer_count", std::to_string(peers.size())}});
                update_peer_addresses(peers);
            }
        } catch (...) {
            // ignore discovery errors; retry on next cycle
        }

        // Sleep before next check (honour stop signal promptly)
        auto deadline = std::chrono::steady_clock::now() + bootstrap_retry_interval();
        while (std::chrono::steady_clock::now() < deadline) {
            if (_stop_requested.load(std::memory_order_acquire)) {
                return;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds{50});
        }
    }
}

}  // namespace kythira