// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file types.hpp
/// @brief Core types, concepts, and default implementations for the Kythira Raft library.

#include <concepts/future.hpp>
#include <raft/composite_node_id.hpp>
#include <raft/snapshot_pacer.hpp>
#include <raft/metrics.hpp>
#include <raft/peer_discovery.hpp>
#include <raft/peer2peer_replication.hpp>
#include <concepts>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <string>
#include <string_view>
#include <vector>
#include <optional>
#include <variant>
#include <cstddef>
#include <ranges>
#include <chrono>
#include <ostream>

// Forward declarations for kythira future types
namespace kythira {
template<typename T> class Future;
template<typename T> class Promise;
template<typename T> class Try;
}

namespace kythira {

/// @brief Concept for a term number: a monotonically increasing unsigned integer.
template<typename T>
concept term_id = std::unsigned_integral<T>;

/// @brief Concept for a log index: a 1-based, monotonically increasing unsigned integer.
template<typename T>
concept log_index = std::unsigned_integral<T>;

// Forward declaration of test state machine (after log_index concept is defined)
template<typename LogIndex>
requires log_index<LogIndex>
class test_key_value_state_machine;

/// @brief Consensus role of a Raft server.
enum class server_state : std::uint8_t {
    follower,   ///< Passive replication target; converts to candidate on election timeout.
    candidate,  ///< Soliciting votes to become leader.
    leader,     ///< Drives replication; sends periodic heartbeats.
};

/// @brief Stream insertion operator for `server_state`.
inline auto operator<<(std::ostream& os, server_state state) -> std::ostream& {
    switch (state) {
        case server_state::follower:
            return os << "follower";
        case server_state::candidate:
            return os << "candidate";
        case server_state::leader:
            return os << "leader";
        default:
            return os << "unknown";
    }
}

/// @brief Discriminant distinguishing normal state-machine entries from configuration
/// and sharding-administration entries.
///
/// Values 3-7 are the multi-Raft admin entries (`.kiro/specs/multi-raft/`
/// design §5.1). Like `no_op`, and unlike `normal`, they are **never** passed
/// to `state_machine.apply()`: `node<Types>` routes them to the admin-entry
/// handler the sharding host installs. That is what keeps every line of split
/// and merge logic out of the consensus core.
enum class entry_type : std::uint8_t {
    normal = 0,          ///< Application command to be applied to the state machine.
    configuration = 1,   ///< Joint-consensus or final cluster-configuration record.
    no_op = 2,           ///< Leadership-change barrier entry (Raft §5.4.2); never applied
                         ///< to the state machine, exists only to let a new leader commit
                         ///< something in its own term so commit_index can advance past
                         ///< entries inherited from previous terms.
    split = 3,           ///< Shard split, carrying fully derived child descriptors.
    merge_prepare = 4,   ///< Source shard freezes for a merge into a named target.
    merge_commit = 5,    ///< Target shard absorbs the source's state and range.
    merge_rollback = 6,  ///< Source shard resumes after an abandoned merge.
    merge_abandoned = 7  ///< Target shard records, in its own log, that it will not commit.
};

/// @brief Whether an entry type is one of the multi-Raft administration entries.
///
/// Kept next to the enum rather than in the sharding headers so that
/// `node<Types>`'s apply loop can ask the question without depending on
/// anything above it.
[[nodiscard]] constexpr auto is_admin_entry_type(entry_type t) -> bool {
    return t == entry_type::split || t == entry_type::merge_prepare ||
           t == entry_type::merge_commit || t == entry_type::merge_rollback ||
           t == entry_type::merge_abandoned;
}

/// @brief Concept for a log entry: carries term, index, command bytes, and entry type.
/// @tparam T        Concrete log-entry type.
/// @tparam TermId   Must satisfy `term_id`.
/// @tparam LogIndex Must satisfy `log_index`.
template<typename T, typename TermId, typename LogIndex>
concept log_entry_type = requires(const T& entry) {
    requires term_id<TermId>;
    requires log_index<LogIndex>;
    { entry.term() } -> std::same_as<TermId>;
    { entry.index() } -> std::same_as<LogIndex>;
    { entry.command() } -> std::same_as<const std::vector<std::byte>&>;
    { entry.type() } -> std::same_as<entry_type>;
};

/// @brief Default log-entry implementation.
/// @tparam TermId   Term number type; defaults to `uint64_t`.
/// @tparam LogIndex Log index type; defaults to `uint64_t`.
template<typename TermId = std::uint64_t, typename LogIndex = std::uint64_t>
requires term_id<TermId> && log_index<LogIndex>
struct log_entry {
    TermId _term;
    LogIndex _index;
    std::vector<std::byte> _command;
    entry_type _type = entry_type::normal;

    [[nodiscard]] auto term() const -> TermId { return _term; }
    [[nodiscard]] auto index() const -> LogIndex { return _index; }
    [[nodiscard]] auto command() const -> const std::vector<std::byte>& { return _command; }
    [[nodiscard]] auto type() const -> entry_type { return _type; }
};

/// @brief Concept for a cluster configuration: a set of node IDs optionally in joint consensus.
/// @tparam T      Concrete configuration type.
/// @tparam NodeId Must satisfy `node_id`.
template<typename T, typename NodeId>
concept cluster_configuration_type = requires(const T& config) {
    requires node_id<NodeId>;
    { config.nodes() } -> std::same_as<const std::vector<NodeId>&>;
    { config.is_joint_consensus() } -> std::convertible_to<bool>;
    { config.old_nodes() } -> std::same_as<const std::optional<std::vector<NodeId>>&>;
    { config.learners() } -> std::same_as<const std::vector<NodeId>&>;
};

/// @brief Default cluster-configuration implementation.
///
/// During a membership change, `_is_joint_consensus` is `true` and `_old_nodes`
/// holds the previous node set so that a majority of both old and new configurations
/// is required for a quorum.
///
/// `_learners` holds non-voting members ("learners" in Raft literature, per Ongaro's
/// thesis §4.2.1): nodes that replicate the log and apply committed entries but are
/// never counted toward quorum or election majority, and never grant or request votes.
/// Learner membership changes are always plain (non-joint) configuration entries —
/// they never affect `_is_joint_consensus`, since they don't change the voting set.
///
/// @tparam NodeId Node identifier type; defaults to `uint64_t`.
template<typename NodeId = std::uint64_t>
requires node_id<NodeId>
struct cluster_configuration {
    std::vector<NodeId> _nodes;
    bool _is_joint_consensus;
    std::optional<std::vector<NodeId>> _old_nodes;
    std::vector<NodeId> _learners;
    /// Voters that are witnesses (`.kiro/specs/khold-block-service/` task 4):
    /// each is also listed in `_nodes` or, during joint consensus, in
    /// `_old_nodes`, and votes and counts toward quorum like any voter. A
    /// witness never campaigns and never leads, and a leader whose engine
    /// can describe an entry (an `append_sink_persistence`) sends it
    /// descriptors rather than payloads. Empty unless a witness was added.
    std::vector<NodeId> _witnesses{};
    /// Data voters the leader has recorded as lagging
    /// (`.kiro/specs/khold-block-service/` task 5): under
    /// `commit_rule::all_in_sync` an entry commits without them. A lagging
    /// marker is a plain configuration entry, like a learner add, so it
    /// takes effect for entries from its own index on, reverts if the
    /// entry is truncated and is carried by snapshots. Empty unless a
    /// member is lagging.
    std::vector<NodeId> _lagging{};

    [[nodiscard]] auto nodes() const -> const std::vector<NodeId>& { return _nodes; }
    [[nodiscard]] auto is_joint_consensus() const -> bool { return _is_joint_consensus; }
    [[nodiscard]] auto old_nodes() const -> const std::optional<std::vector<NodeId>>& {
        return _old_nodes;
    }
    [[nodiscard]] auto learners() const -> const std::vector<NodeId>& { return _learners; }
    [[nodiscard]] auto witnesses() const -> const std::vector<NodeId>& { return _witnesses; }
    [[nodiscard]] auto lagging() const -> const std::vector<NodeId>& { return _lagging; }
};

/// @brief Concept for a Raft snapshot: captures state-machine state and the log prefix it replaces.
/// @tparam T        Concrete snapshot type.
/// @tparam NodeId   Must satisfy `node_id`.
/// @tparam TermId   Must satisfy `term_id`.
/// @tparam LogIndex Must satisfy `log_index`.
template<typename T, typename NodeId, typename TermId, typename LogIndex>
concept snapshot_type = requires(const T& snap) {
    requires node_id<NodeId>;
    requires term_id<TermId>;
    requires log_index<LogIndex>;
    { snap.last_included_index() } -> std::same_as<LogIndex>;
    { snap.last_included_term() } -> std::same_as<TermId>;
    { snap.configuration() } -> std::same_as<const cluster_configuration<NodeId>&>;
    { snap.state_machine_state() } -> std::same_as<const std::vector<std::byte>&>;
};

/// @brief Concept for an application state machine.
///
/// Implementations must be deterministic: given the same sequence of commands
/// starting from the same snapshot, every node must produce identical state.
///
/// @tparam SM       Concrete state machine type.
/// @tparam LogIndex Must satisfy `log_index`.
template<typename SM, typename LogIndex>
concept state_machine = requires(SM& sm, const SM& const_sm, const std::vector<std::byte>& command,
                                 const std::vector<std::byte>& snapshot_data, LogIndex index) {
    requires log_index<LogIndex>;

    /// Apply a committed log entry. Returns the result bytes (may be empty).
    { sm.apply(command, index) } -> std::same_as<std::vector<std::byte>>;

    /// Serialize the full state machine state for snapshotting.
    { const_sm.get_state() } -> std::same_as<std::vector<std::byte>>;

    /// Replace the current state with a previously serialized snapshot.
    { sm.restore_from_snapshot(snapshot_data, index) } -> std::same_as<void>;
};

/// @brief A `state_machine` whose snapshot may only be saved once writes it
/// deferred have reached the disk, and that lets the node wait for that
/// without blocking.
///
/// The disk-backed cache (`cache_kv_state_machine`) applies chunk writes
/// with deferred durability: a background thread fsyncs them, and until it
/// has, only the Raft log could rewrite a chunk a crash lost. So the log
/// must not be compacted past a write that is not yet on disk. Its plain
/// `get_state()` waits for the fsync, which under the node mutex held up
/// heartbeats for as long as the disk took (about 2 s on a busy CI disk,
/// enough to lose the leadership). With these members the node captures
/// the state and a sync mark at once, keeps applying, and saves the
/// snapshot when the mark has been reached.
///
/// - `snapshot_state_unsynced()`: the state, as `get_state()` would give it,
///   without waiting for anything.
/// - `snapshot_sync_mark()`: a mark covering every write deferred so far;
///   asks the writer to sync them soon.
/// - `snapshot_synced(mark)`: whether every write the mark covers is on
///   disk. Throws if syncing failed.
template<typename SM>
concept deferred_snapshot_state_machine = requires(SM& sm, const SM& const_sm, std::uint64_t mark) {
    { const_sm.snapshot_state_unsynced() } -> std::same_as<std::vector<std::byte>>;
    { sm.snapshot_sync_mark() } -> std::same_as<std::uint64_t>;
    { const_sm.snapshot_synced(mark) } -> std::same_as<bool>;
};

/// @brief The part of `persistent_state_machine` (persistent_state_machine.hpp)
/// that `raft_types` can check from here: commands apply, and the state
/// reports its applied and durable applied indices instead of moving as a
/// buffer. `node<Types>` asserts the full concept.
template<typename SM, typename LogIndex>
concept persistent_state_machine_shape =
    requires(SM& sm, const SM& const_sm, const std::vector<std::byte>& command, LogIndex index) {
        requires log_index<LogIndex>;
        { sm.apply(command, index) } -> std::same_as<std::vector<std::byte>>;
        { const_sm.applied_index() } -> std::same_as<LogIndex>;
        { const_sm.durable_applied_index() } -> std::same_as<LogIndex>;
    };

/// @brief A `state_machine` that makes each applied entry durable itself
/// (an fsync before `apply()` returns) and can share that work across a
/// batch of entries instead.
///
/// The Kinesis stream state machine fsyncs the record segments an append
/// wrote before `apply()` returns, so a result the node hands back is never
/// ahead of the disk. `node` applies committed entries under its mutex, up
/// to 100 at a time, so a follower catching up after a restart paid one
/// fsync per entry with the mutex held: on a busy CI disk (a few hundred
/// milliseconds an fsync) that kept the node from ticking, voting or
/// answering AppendEntries for 30 to 50 s and cost its groups their
/// leaders. With these members the node applies a run of entries, makes
/// them durable once, and only then hands their results to the waiters.
///
/// - `begin_deferred_durability()`: until the matching end, `apply()` may
///   leave its writes not yet durable.
/// - `end_deferred_durability()`: makes every write applied since the begin
///   durable, and leaves deferred mode. Throws if that fails; the results
///   of the entries it covered must then not be handed out as successes.
template<typename SM>
concept batched_durability_state_machine = requires(SM& sm) {
    { sm.begin_deferred_durability() } -> std::same_as<void>;
    { sm.end_deferred_durability() } -> std::same_as<void>;
};

/// @brief Default snapshot implementation.
/// @tparam NodeId   Node identifier type; defaults to `uint64_t`.
/// @tparam TermId   Term number type; defaults to `uint64_t`.
/// @tparam LogIndex Log index type; defaults to `uint64_t`.
template<typename NodeId = std::uint64_t, typename TermId = std::uint64_t,
         typename LogIndex = std::uint64_t>
requires node_id<NodeId> && term_id<TermId> && log_index<LogIndex>
struct snapshot {
    LogIndex _last_included_index;
    TermId _last_included_term;
    cluster_configuration<NodeId> _configuration;
    std::vector<std::byte> _state_machine_state;

    [[nodiscard]] auto last_included_index() const -> LogIndex { return _last_included_index; }
    [[nodiscard]] auto last_included_term() const -> TermId { return _last_included_term; }
    [[nodiscard]] auto configuration() const -> const cluster_configuration<NodeId>& {
        return _configuration;
    }
    [[nodiscard]] auto state_machine_state() const -> const std::vector<std::byte>& {
        return _state_machine_state;
    }
};

/// @brief Concept for a RequestVote RPC request message.
template<typename T, typename NodeId, typename TermId, typename LogIndex>
concept request_vote_request_type = requires(const T& req) {
    requires node_id<NodeId>;
    requires term_id<TermId>;
    requires log_index<LogIndex>;
    { req.term() } -> std::same_as<TermId>;
    { req.candidate_id() } -> std::same_as<NodeId>;
    { req.last_log_index() } -> std::same_as<LogIndex>;
    { req.last_log_term() } -> std::same_as<TermId>;
};

/// @brief Concept for a RequestVote RPC response message.
template<typename T, typename TermId>
concept request_vote_response_type = requires(const T& resp) {
    requires term_id<TermId>;
    { resp.term() } -> std::same_as<TermId>;
    { resp.vote_granted() } -> std::convertible_to<bool>;
};

/// @brief Concept for a RequestPreVote RPC request message
/// (`.kiro/specs/raft-pre-vote/` — optional, see `network_client_with_pre_vote`
/// in `network.hpp`). Same shape as `request_vote_request_type`: a pre-vote
/// candidate advertises the term it *would* use (current_term + 1) and its
/// log position, without actually incrementing its own term yet.
template<typename T, typename NodeId, typename TermId, typename LogIndex>
concept request_pre_vote_request_type = requires(const T& req) {
    requires node_id<NodeId>;
    requires term_id<TermId>;
    requires log_index<LogIndex>;
    { req.term() } -> std::same_as<TermId>;
    { req.candidate_id() } -> std::same_as<NodeId>;
    { req.last_log_index() } -> std::same_as<LogIndex>;
    { req.last_log_term() } -> std::same_as<TermId>;
};

/// @brief Concept for a RequestPreVote RPC response message.
template<typename T, typename TermId>
concept request_pre_vote_response_type = requires(const T& resp) {
    requires term_id<TermId>;
    { resp.term() } -> std::same_as<TermId>;
    { resp.vote_granted() } -> std::convertible_to<bool>;
};

/// @brief Concept for a TimeoutNow RPC request message.
///
/// Raft leadership transfer, Ongaro's dissertation §3.10. The RPC is optional
/// (see `network_client_with_timeout_now` in `network.hpp`) and carries almost
/// nothing, because almost nothing needs deciding at the receiver: the leader
/// has already established, from its own `match_index`, that the target's log
/// is current. What the target needs is permission to campaign *now* rather
/// than after an election timeout, and the term it was given that permission
/// in — so that a TimeoutNow from a deposed leader is ignored rather than
/// obeyed.
template<typename T, typename NodeId, typename TermId, typename LogIndex>
concept timeout_now_request_type = requires(const T& req) {
    requires node_id<NodeId>;
    requires term_id<TermId>;
    requires log_index<LogIndex>;
    { req.term() } -> std::same_as<TermId>;
    { req.leader_id() } -> std::same_as<NodeId>;
    { req.last_log_index() } -> std::same_as<LogIndex>;
};

/// @brief Concept for a TimeoutNow RPC response message.
///
/// `success()` reports only whether the target *began* campaigning. It cannot
/// report whether the target won, and it deliberately does not try: the
/// election is asynchronous and its outcome reaches the old leader as an
/// ordinary term bump. A transfer that is accepted but lost leaves the cluster
/// exactly where it started, which is why the operation is safe to retry.
template<typename T, typename TermId>
concept timeout_now_response_type = requires(const T& resp) {
    requires term_id<TermId>;
    { resp.term() } -> std::same_as<TermId>;
    { resp.success() } -> std::convertible_to<bool>;
};

/// @brief Concept for an AppendEntries RPC request message.
template<typename T, typename NodeId, typename TermId, typename LogIndex, typename LogEntry>
concept append_entries_request_type = requires(const T& req) {
    requires node_id<NodeId>;
    requires term_id<TermId>;
    requires log_index<LogIndex>;
    requires log_entry_type<LogEntry, TermId, LogIndex>;
    { req.term() } -> std::same_as<TermId>;
    { req.leader_id() } -> std::same_as<NodeId>;
    { req.prev_log_index() } -> std::same_as<LogIndex>;
    { req.prev_log_term() } -> std::same_as<TermId>;
    { req.entries() } -> std::same_as<const std::vector<LogEntry>&>;
    { req.leader_commit() } -> std::same_as<LogIndex>;
};

/// @brief Concept for an AppendEntries RPC response message.
template<typename T, typename TermId, typename LogIndex>
concept append_entries_response_type = requires(const T& resp) {
    requires term_id<TermId>;
    requires log_index<LogIndex>;
    { resp.term() } -> std::same_as<TermId>;
    { resp.success() } -> std::convertible_to<bool>;
    { resp.conflict_index() } -> std::same_as<std::optional<LogIndex>>;
    { resp.conflict_term() } -> std::same_as<std::optional<TermId>>;
};

/// @brief Concept for an InstallSnapshot RPC request message.
template<typename T, typename NodeId, typename TermId, typename LogIndex>
concept install_snapshot_request_type = requires(const T& req) {
    requires node_id<NodeId>;
    requires term_id<TermId>;
    requires log_index<LogIndex>;
    { req.term() } -> std::same_as<TermId>;
    { req.leader_id() } -> std::same_as<NodeId>;
    { req.last_included_index() } -> std::same_as<LogIndex>;
    { req.last_included_term() } -> std::same_as<TermId>;
    { req.offset() } -> std::same_as<std::size_t>;
    { req.data() } -> std::same_as<const std::vector<std::byte>&>;
    { req.done() } -> std::convertible_to<bool>;
};

/// @brief Concept for an InstallSnapshot RPC response message.
template<typename T, typename TermId>
concept install_snapshot_response_type = requires(const T& resp) {
    requires term_id<TermId>;
    { resp.term() } -> std::same_as<TermId>;
};

/// @page multiraft_group_id The `_group_id` field on every RPC struct
///
/// Each RPC request and response carries a `GroupId _group_id` and a
/// `group_id()` accessor so that one transport can serve many Raft groups in
/// one process (`.kiro/specs/multi-raft/` design §2.2). The transport
/// demultiplexer dispatches on it; nothing inside `node<Types>` reads it.
///
/// Two decisions are load-bearing and neither is reversible cheaply:
///
/// - **The field is appended at the end of the aggregate, never prepended.**
///   These structs are initialised with designated initialisers throughout
///   `raft.hpp`, the transports and the test suite; a field at the front would
///   break every one of those call sites at once, and a positional aggregate
///   initialiser would silently mean something different.
/// - **Backward compatibility is by default value, not by a format version.**
///   A default-constructed group id means "the single group". Old recorded
///   payloads decode to it, proto3 decodes an absent scalar to it, and the
///   JSON/CBOR/Ion decoders yield it for a missing key — so no coordinated
///   upgrade of five serializers and two .proto files was needed.
///
/// `GroupId` is a trailing template parameter defaulting to `std::uint64_t` on
/// every one of these structs, so `request_vote_request<>` and friends keep
/// naming exactly the type they named before.

/// @brief Request for the peer-to-peer `fetch_log_entries` RPC
/// (`.kiro/specs/peer2peer-log-replication/`).
///
/// Requests entries `[from_index, to_index]` from a peer believed, via
/// gossiped progress digests, to already hold them — never sent to or by the
/// leader-only replication path.
/// @tparam NodeId   Node identifier type; defaults to `uint64_t`.
/// @tparam TermId   Term number type; defaults to `uint64_t`.
/// @tparam LogIndex Log index type; defaults to `uint64_t`.
template<typename NodeId = std::uint64_t, typename TermId = std::uint64_t,
         typename LogIndex = std::uint64_t, typename GroupId = std::uint64_t>
requires node_id<NodeId> && term_id<TermId> && log_index<LogIndex>
struct fetch_log_entries_request {
    NodeId _requester_id;
    LogIndex _from_index;
    LogIndex _to_index;

    GroupId _group_id{};  ///< Multi-Raft group selector; see @ref multiraft_group_id.

    [[nodiscard]] auto requester_id() const -> NodeId { return _requester_id; }
    [[nodiscard]] auto from_index() const -> LogIndex { return _from_index; }
    [[nodiscard]] auto to_index() const -> LogIndex { return _to_index; }
    [[nodiscard]] auto group_id() const -> GroupId { return _group_id; }
};

/// @brief Response to a `fetch_log_entries_request`.
///
/// Shaped like `append_entries_request` minus the leader-only fields
/// (`leader_id`/`leader_commit`) — the responder is never treated as a
/// leader; the requester applies `entries` via the same
/// consistency-check-and-truncate logic used for `AppendEntries`, with
/// `prev_log_index = from_index - 1` and `prev_log_term = prev_log_term()`.
/// @tparam NodeId   Node identifier type; defaults to `uint64_t`.
/// @tparam TermId   Term number type; defaults to `uint64_t`.
/// @tparam LogIndex Log index type; defaults to `uint64_t`.
/// @tparam LogEntry Log-entry type; defaults to `log_entry<TermId, LogIndex>`.
template<typename NodeId = std::uint64_t, typename TermId = std::uint64_t,
         typename LogIndex = std::uint64_t, typename LogEntry = log_entry<TermId, LogIndex>,
         typename GroupId = std::uint64_t>
requires node_id<NodeId> && term_id<TermId> && log_index<LogIndex> &&
         log_entry_type<LogEntry, TermId, LogIndex>
struct fetch_log_entries_response {
    NodeId _responder_id{};
    bool _available;
    TermId _prev_log_term;
    std::vector<LogEntry> _entries;

    GroupId _group_id{};  ///< Multi-Raft group selector; see @ref multiraft_group_id.

    [[nodiscard]] auto responder_id() const -> NodeId { return _responder_id; }
    [[nodiscard]] auto available() const -> bool { return _available; }
    [[nodiscard]] auto prev_log_term() const -> TermId { return _prev_log_term; }
    [[nodiscard]] auto entries() const -> const std::vector<LogEntry>& { return _entries; }
    [[nodiscard]] auto group_id() const -> GroupId { return _group_id; }
};

/// @brief Default RequestVote request.
/// @tparam NodeId   Node identifier type; defaults to `uint64_t`.
/// @tparam TermId   Term number type; defaults to `uint64_t`.
/// @tparam LogIndex Log index type; defaults to `uint64_t`.
template<typename NodeId = std::uint64_t, typename TermId = std::uint64_t,
         typename LogIndex = std::uint64_t, typename GroupId = std::uint64_t>
requires node_id<NodeId> && term_id<TermId> && log_index<LogIndex>
struct request_vote_request {
    TermId _term;
    NodeId _candidate_id;
    LogIndex _last_log_index;
    TermId _last_log_term;

    GroupId _group_id{};               ///< Multi-Raft group selector; see @ref multiraft_group_id.
    bool _leadership_transfer{false};  ///< See leadership_transfer().

    [[nodiscard]] auto term() const -> TermId { return _term; }
    [[nodiscard]] auto candidate_id() const -> NodeId { return _candidate_id; }
    [[nodiscard]] auto last_log_index() const -> LogIndex { return _last_log_index; }
    [[nodiscard]] auto last_log_term() const -> TermId { return _last_log_term; }
    [[nodiscard]] auto group_id() const -> GroupId { return _group_id; }
    /// True when the candidate campaigns on a TimeoutNow its leader sent
    /// (leadership transfer). Voters holding a read-lease promise to that
    /// leader grant such a vote anyway: the leader gave its lease up when
    /// it began the transfer. Encoded only when set, so peers that predate
    /// it read false.
    [[nodiscard]] auto leadership_transfer() const -> bool { return _leadership_transfer; }
};

/// @brief Default RequestVote response.
/// @tparam TermId Term number type; defaults to `uint64_t`.
template<typename TermId = std::uint64_t, typename GroupId = std::uint64_t>
requires term_id<TermId>
struct request_vote_response {
    TermId _term;
    bool _vote_granted;

    GroupId _group_id{};  ///< Multi-Raft group selector; see @ref multiraft_group_id.

    [[nodiscard]] auto term() const -> TermId { return _term; }
    [[nodiscard]] auto vote_granted() const -> bool { return _vote_granted; }
    [[nodiscard]] auto group_id() const -> GroupId { return _group_id; }
};

/// @brief Default RequestPreVote request. Same shape as `request_vote_request`
/// — `term()` here is the term the candidate *would* use, not its actual
/// current term.
/// @tparam NodeId   Node identifier type; defaults to `uint64_t`.
/// @tparam TermId   Term number type; defaults to `uint64_t`.
/// @tparam LogIndex Log index type; defaults to `uint64_t`.
template<typename NodeId = std::uint64_t, typename TermId = std::uint64_t,
         typename LogIndex = std::uint64_t, typename GroupId = std::uint64_t>
requires node_id<NodeId> && term_id<TermId> && log_index<LogIndex>
struct request_pre_vote_request {
    TermId _term;
    NodeId _candidate_id;
    LogIndex _last_log_index;
    TermId _last_log_term;

    GroupId _group_id{};  ///< Multi-Raft group selector; see @ref multiraft_group_id.

    [[nodiscard]] auto term() const -> TermId { return _term; }
    [[nodiscard]] auto candidate_id() const -> NodeId { return _candidate_id; }
    [[nodiscard]] auto last_log_index() const -> LogIndex { return _last_log_index; }
    [[nodiscard]] auto last_log_term() const -> TermId { return _last_log_term; }
    [[nodiscard]] auto group_id() const -> GroupId { return _group_id; }
};

/// @brief Default RequestPreVote response.
/// @tparam TermId Term number type; defaults to `uint64_t`.
template<typename TermId = std::uint64_t, typename GroupId = std::uint64_t>
requires term_id<TermId>
struct request_pre_vote_response {
    TermId _term;
    bool _vote_granted;

    GroupId _group_id{};  ///< Multi-Raft group selector; see @ref multiraft_group_id.

    [[nodiscard]] auto term() const -> TermId { return _term; }
    [[nodiscard]] auto vote_granted() const -> bool { return _vote_granted; }
    [[nodiscard]] auto group_id() const -> GroupId { return _group_id; }
};

/// @brief Default TimeoutNow request (leadership transfer, dissertation §3.10).
/// @tparam NodeId   Node identifier type; defaults to `uint64_t`.
/// @tparam TermId   Term number type; defaults to `uint64_t`.
/// @tparam LogIndex Log index type; defaults to `uint64_t`.
template<typename NodeId = std::uint64_t, typename TermId = std::uint64_t,
         typename LogIndex = std::uint64_t, typename GroupId = std::uint64_t>
requires node_id<NodeId> && term_id<TermId> && log_index<LogIndex>
struct timeout_now_request {
    TermId _term;
    NodeId _leader_id;
    /// The leader's last log index at the moment it sent this. The target
    /// re-checks it against its own log: the leader's `match_index` is a belief
    /// formed from acknowledgements, and a target that campaigns with a shorter
    /// log than it was believed to have would lose the election it was told to
    /// win, costing the cluster a term for nothing.
    LogIndex _last_log_index;

    GroupId _group_id{};  ///< Multi-Raft group selector; see @ref multiraft_group_id.

    [[nodiscard]] auto term() const -> TermId { return _term; }
    [[nodiscard]] auto leader_id() const -> NodeId { return _leader_id; }
    [[nodiscard]] auto last_log_index() const -> LogIndex { return _last_log_index; }
    [[nodiscard]] auto group_id() const -> GroupId { return _group_id; }
};

/// @brief Default TimeoutNow response.
/// @tparam TermId Term number type; defaults to `uint64_t`.
template<typename TermId = std::uint64_t, typename GroupId = std::uint64_t>
requires term_id<TermId>
struct timeout_now_response {
    TermId _term;
    bool _success;

    GroupId _group_id{};  ///< Multi-Raft group selector; see @ref multiraft_group_id.

    [[nodiscard]] auto term() const -> TermId { return _term; }
    [[nodiscard]] auto success() const -> bool { return _success; }
    [[nodiscard]] auto group_id() const -> GroupId { return _group_id; }
};

/// @brief Default AppendEntries request.
/// @tparam NodeId   Node identifier type; defaults to `uint64_t`.
/// @tparam TermId   Term number type; defaults to `uint64_t`.
/// @tparam LogIndex Log index type; defaults to `uint64_t`.
/// @tparam LogEntry Log-entry type; defaults to `log_entry<TermId, LogIndex>`.
template<typename NodeId = std::uint64_t, typename TermId = std::uint64_t,
         typename LogIndex = std::uint64_t, typename LogEntry = log_entry<TermId, LogIndex>,
         typename GroupId = std::uint64_t>
requires node_id<NodeId> && term_id<TermId> && log_index<LogIndex> &&
         log_entry_type<LogEntry, TermId, LogIndex>
struct append_entries_request {
    TermId _term;
    NodeId _leader_id;
    LogIndex _prev_log_index;
    TermId _prev_log_term;
    std::vector<LogEntry> _entries;
    LogIndex _leader_commit;

    GroupId _group_id{};  ///< Multi-Raft group selector; see @ref multiraft_group_id.

    [[nodiscard]] auto term() const -> TermId { return _term; }
    [[nodiscard]] auto leader_id() const -> NodeId { return _leader_id; }
    [[nodiscard]] auto prev_log_index() const -> LogIndex { return _prev_log_index; }
    [[nodiscard]] auto prev_log_term() const -> TermId { return _prev_log_term; }
    [[nodiscard]] auto entries() const -> const std::vector<LogEntry>& { return _entries; }
    [[nodiscard]] auto leader_commit() const -> LogIndex { return _leader_commit; }
    [[nodiscard]] auto group_id() const -> GroupId { return _group_id; }
};

/// @brief Default AppendEntries response.
/// @tparam TermId   Term number type; defaults to `uint64_t`.
/// @tparam LogIndex Log index type; defaults to `uint64_t`.
template<typename TermId = std::uint64_t, typename LogIndex = std::uint64_t,
         typename GroupId = std::uint64_t>
requires term_id<TermId> && log_index<LogIndex>
struct append_entries_response {
    TermId _term;
    bool _success;
    std::optional<LogIndex> _conflict_index;
    std::optional<TermId> _conflict_term;

    GroupId _group_id{};  ///< Multi-Raft group selector; see @ref multiraft_group_id.

    [[nodiscard]] auto term() const -> TermId { return _term; }
    [[nodiscard]] auto success() const -> bool { return _success; }
    [[nodiscard]] auto conflict_index() const -> std::optional<LogIndex> { return _conflict_index; }
    [[nodiscard]] auto conflict_term() const -> std::optional<TermId> { return _conflict_term; }
    [[nodiscard]] auto group_id() const -> GroupId { return _group_id; }
};

/// @page append_entries_batches Batched AppendEntries
///
/// `.kiro/specs/multi-raft-message-batching/`. A multi-Raft host that leads
/// many groups whose replicas sit on the same peers sends each peer one
/// AppendEntries per group per heartbeat. A batch carries several groups'
/// AppendEntries to one destination in one request, and its response carries
/// their answers in the same order. Members are the group-stamped requests
/// exactly as they would travel alone, so a member's encoding inside a batch
/// is its encoding on its own (Requirement 5.1).

/// @brief Why the receiving host could not produce a batch member's response.
///
/// A member error never fails the rest of the batch (Requirement 2.3). The
/// sending side turns it back into what the member would have seen sent
/// alone: an `unknown_group` member gets the same refusal the receiver's
/// demultiplexer builds for a lone message to a group it does not hold, and a
/// `handler_failed` member fails its future with `network_exception`, as a
/// lone message whose handler threw fails with the transport's error.
struct batch_member_error {
    enum class kind_type : std::uint8_t {
        unknown_group = 0,
        handler_failed = 1,
    };

    kind_type _kind{kind_type::handler_failed};
    std::string _message{};

    [[nodiscard]] auto kind() const -> kind_type { return _kind; }
    [[nodiscard]] auto message() const -> const std::string& { return _message; }

    friend auto operator==(const batch_member_error&, const batch_member_error&) -> bool = default;
};

/// @brief Several groups' AppendEntries for one destination node.
/// @tparam Request The group-stamped AppendEntries request type.
template<typename Request = append_entries_request<>> struct append_entries_batch_request {
    using member_type = Request;

    std::vector<Request> _members{};

    [[nodiscard]] auto members() const -> const std::vector<Request>& { return _members; }
};

/// @brief The answers to an `append_entries_batch_request`, one per member, in
///        the request's order.
/// @tparam Response The AppendEntries response type.
template<typename Response = append_entries_response<>> struct append_entries_batch_response {
    using member_type = std::variant<Response, batch_member_error>;

    std::vector<member_type> _members{};

    [[nodiscard]] auto members() const -> const std::vector<member_type>& { return _members; }
};

/// @page install_snapshot_formats InstallSnapshot formats
///
/// `.kiro/specs/file-install-snapshot/` Requirement 1. Format 0 is the
/// original transfer: `data` chunks of one opaque state buffer, `offset` an
/// offset into it. Format 1 carries a checkpoint of a persistent state
/// machine as a set of files: the first chunk carries the encoded
/// `snapshot_manifest` (persistent_state_machine.hpp), `offset` is a stream
/// offset over the manifest's files in order, and a chunk may span files.
///
/// The new fields are additive and every serializer writes them only when
/// they differ from their defaults, so a format-0 message encodes exactly as
/// it did before they existed and an older receiver still reads it.

/// The format of an InstallSnapshot transfer (see @ref install_snapshot_formats).
namespace install_snapshot_format {
inline constexpr std::uint32_t byte_buffer = 0;
inline constexpr std::uint32_t file_set = 1;
}  // namespace install_snapshot_format

/// Largest manifest a decoder accepts on a format-1 first chunk
/// (file-install-snapshot Requirement 1.5). `snapshot_manifest` encodes to
/// at most this many bytes.
inline constexpr std::size_t k_max_install_snapshot_manifest_bytes = 1024 * 1024;

/// Why a follower refused an InstallSnapshot chunk (file-install-snapshot
/// design "Reject reasons"). The first four existed before only as metric
/// dimensions. Decoders keep a code they do not know as its raw value, so a
/// newer follower's reason reaches an older leader as "some rejection".
enum class install_snapshot_reject_reason : std::uint8_t {
    stale_term = 1,
    stale_snapshot = 2,
    offset_mismatch = 3,
    missing_first_chunk = 4,
    format_mismatch = 5,
    manifest_invalid = 6,
    disk_space = 7,
    checksum = 8,
    io_error = 9,
};

[[nodiscard]] constexpr auto to_string(install_snapshot_reject_reason r) noexcept
    -> std::string_view {
    switch (r) {
        case install_snapshot_reject_reason::stale_term:
            return "stale_term";
        case install_snapshot_reject_reason::stale_snapshot:
            return "stale_snapshot";
        case install_snapshot_reject_reason::offset_mismatch:
            return "offset_mismatch";
        case install_snapshot_reject_reason::missing_first_chunk:
            return "missing_first_chunk";
        case install_snapshot_reject_reason::format_mismatch:
            return "format_mismatch";
        case install_snapshot_reject_reason::manifest_invalid:
            return "manifest_invalid";
        case install_snapshot_reject_reason::disk_space:
            return "disk_space";
        case install_snapshot_reject_reason::checksum:
            return "checksum";
        case install_snapshot_reject_reason::io_error:
            return "io_error";
    }
    return "unknown";
}

/// @brief Default InstallSnapshot request.
/// @tparam NodeId   Node identifier type; defaults to `uint64_t`.
/// @tparam TermId   Term number type; defaults to `uint64_t`.
/// @tparam LogIndex Log index type; defaults to `uint64_t`.
template<typename NodeId = std::uint64_t, typename TermId = std::uint64_t,
         typename LogIndex = std::uint64_t, typename GroupId = std::uint64_t>
requires node_id<NodeId> && term_id<TermId> && log_index<LogIndex>
struct install_snapshot_request {
    TermId _term;
    NodeId _leader_id;
    LogIndex _last_included_index;
    TermId _last_included_term;
    std::size_t _offset;
    std::vector<std::byte> _data;
    bool _done;

    GroupId _group_id{};  ///< Multi-Raft group selector; see @ref multiraft_group_id.

    /// Transfer format; see @ref install_snapshot_formats. Kept after
    /// `_group_id` so positional initializers written before it still mean
    /// the same fields.
    std::uint32_t _format{install_snapshot_format::byte_buffer};
    /// The encoded `snapshot_manifest`, on the first chunk of a format-1
    /// transfer only; empty otherwise.
    std::vector<std::byte> _manifest{};

    [[nodiscard]] auto term() const -> TermId { return _term; }
    [[nodiscard]] auto leader_id() const -> NodeId { return _leader_id; }
    [[nodiscard]] auto last_included_index() const -> LogIndex { return _last_included_index; }
    [[nodiscard]] auto last_included_term() const -> TermId { return _last_included_term; }
    [[nodiscard]] auto offset() const -> std::size_t { return _offset; }
    [[nodiscard]] auto data() const -> const std::vector<std::byte>& { return _data; }
    [[nodiscard]] auto done() const -> bool { return _done; }
    [[nodiscard]] auto group_id() const -> GroupId { return _group_id; }
    [[nodiscard]] auto format() const -> std::uint32_t { return _format; }
    [[nodiscard]] auto manifest() const -> const std::vector<std::byte>& { return _manifest; }
};

/// @brief Default InstallSnapshot response.
/// @tparam TermId Term number type; defaults to `uint64_t`.
template<typename TermId = std::uint64_t, typename GroupId = std::uint64_t>
requires term_id<TermId>
struct install_snapshot_response {
    TermId _term;

    GroupId _group_id{};  ///< Multi-Raft group selector; see @ref multiraft_group_id.

    /// The follower's contiguous written prefix of this transfer, so a
    /// leader can resume rather than restart (file-install-snapshot
    /// Requirement 6). Absent from followers that do not report it.
    std::optional<std::uint64_t> _bytes_received{};
    /// Set when the follower refused the chunk.
    std::optional<install_snapshot_reject_reason> _reject_reason{};

    [[nodiscard]] auto term() const -> TermId { return _term; }
    [[nodiscard]] auto group_id() const -> GroupId { return _group_id; }
    [[nodiscard]] auto bytes_received() const -> std::optional<std::uint64_t> {
        return _bytes_received;
    }
    [[nodiscard]] auto reject_reason() const -> std::optional<install_snapshot_reject_reason> {
        return _reject_reason;
    }
};

/// @brief Concept constraining the serialized-data container to a `std::byte` range.
template<typename T>
concept serialized_data =
    std::ranges::range<T> && std::same_as<std::ranges::range_value_t<T>, std::byte>;

/// @brief Concept for an RPC serializer.
/// @tparam S    Serializer type.
/// @tparam Data Must satisfy `serialized_data`.
///
/// `media_type()` is the negotiation-facing identifier: the exact token that
/// goes on the wire as an HTTP `Content-Type`/`Accept` value, and that maps to
/// a CoAP Content-Format. It is deliberately *not* `name()`, which stays a
/// free-form human-oriented label used by metrics — the two have different
/// audiences and different stability requirements, and conflating them would
/// make a metrics label rename a wire-protocol change.
template<typename S, typename Data>
concept rpc_serializer = requires(const S& s) {
    requires serialized_data<Data>;
    typename S;
    { s.media_type() } -> std::convertible_to<std::string>;
};

/// @brief Concept for a set of serializers a transport can negotiate between.
/// @tparam R    Registry type.
/// @tparam Data Must satisfy `serialized_data`.
///
/// A registry, rather than transports holding a serializer directly, is what
/// lets a transport speak more than one encoding without every transport
/// growing its own dispatch. `single_serializer_registry<S>` keeps the existing
/// one-serializer configuration expressible with identical wire behaviour, so
/// this is an additive change rather than a migration.
///
/// `select_output_media_type` returns `std::optional` rather than throwing:
/// negotiation failure is an ordinary, expected outcome that a server answers
/// with 406/4.06, and it sits on the per-request path where an exception would
/// be the wrong cost and the wrong shape.
template<typename R, typename Data>
concept serializer_registry =
    requires(const R& r, const std::string& media_type, const std::vector<std::string>& accepted) {
        requires serialized_data<Data>;
        /// Media type used when a peer expresses no preference.
        { r.default_media_type() } -> std::convertible_to<std::string>;
        /// All supported media types, most-preferred first.
        { r.preferred_media_types() } -> std::same_as<std::vector<std::string>>;
        { r.supports(media_type) } -> std::same_as<bool>;
        /// Best match for `accepted`, or `nullopt` when none overlaps.
        { r.select_output_media_type(accepted) } -> std::same_as<std::optional<std::string>>;
    };

/// @brief Per-operation retry policy with exponential back-off and jitter.
struct retry_policy_config {
    std::chrono::milliseconds initial_delay{100};  ///< Delay before the first retry.
    std::chrono::milliseconds max_delay{5000};     ///< Maximum delay between retries.
    double backoff_multiplier{2.0};                ///< Multiplier applied after each attempt.
    double jitter_factor{0.1};    ///< Fraction of the delay added as random jitter.
    std::size_t max_attempts{5};  ///< Total number of attempts (including the first).

    /// @brief Returns `true` when all fields are in valid ranges.
    [[nodiscard]] auto is_valid() const -> bool {
        return initial_delay > std::chrono::milliseconds{0} && max_delay >= initial_delay &&
               backoff_multiplier > 1.0 && jitter_factor >= 0.0 && jitter_factor <= 1.0 &&
               max_attempts > 0;
    }
};

/// @brief Configuration for the adaptive RPC timeout mechanism.
struct adaptive_timeout_config {
    bool enabled{false};                           ///< Enable adaptive timeout adjustment.
    std::chrono::milliseconds min_timeout{50};     ///< Floor for the adaptive timeout.
    std::chrono::milliseconds max_timeout{10000};  ///< Ceiling for the adaptive timeout.
    double adaptation_factor{1.2};                 ///< Growth factor when timeout is exceeded.
    std::size_t sample_window_size{10};            ///< Number of samples used for adaptation.

    /// @brief Returns `true` when all fields are in valid ranges.
    [[nodiscard]] auto is_valid() const -> bool {
        return min_timeout > std::chrono::milliseconds{0} && max_timeout >= min_timeout &&
               adaptation_factor > 1.0 && sample_window_size > 0;
    }
};

/// @brief Concept for a Raft node configuration object.
///
/// Provides all timing, retry, snapshot, and quorum-management parameters
/// consumed by `node<Types>`.
template<typename T>
concept raft_configuration_type = requires(const T& config) {
    { config.election_timeout_min() } -> std::same_as<std::chrono::milliseconds>;
    { config.election_timeout_max() } -> std::same_as<std::chrono::milliseconds>;
    { config.heartbeat_interval() } -> std::same_as<std::chrono::milliseconds>;
    { config.rpc_timeout() } -> std::same_as<std::chrono::milliseconds>;
    { config.append_entries_timeout() } -> std::same_as<std::chrono::milliseconds>;
    { config.request_vote_timeout() } -> std::same_as<std::chrono::milliseconds>;
    { config.install_snapshot_timeout() } -> std::same_as<std::chrono::milliseconds>;
    { config.max_entries_per_append() } -> std::same_as<std::size_t>;
    { config.snapshot_threshold_bytes() } -> std::same_as<std::size_t>;
    { config.snapshot_chunk_size() } -> std::same_as<std::size_t>;
    { config.heartbeat_retry_policy() } -> std::same_as<const retry_policy_config&>;
    { config.append_entries_retry_policy() } -> std::same_as<const retry_policy_config&>;
    { config.request_vote_retry_policy() } -> std::same_as<const retry_policy_config&>;
    { config.install_snapshot_retry_policy() } -> std::same_as<const retry_policy_config&>;
    { config.get_adaptive_timeout_config() } -> std::same_as<const adaptive_timeout_config&>;
    { config.validate() } -> std::same_as<bool>;
    { config.get_validation_errors() } -> std::same_as<std::vector<std::string>>;
    { config.quorum_check_interval() } -> std::same_as<std::chrono::milliseconds>;
    { config.quorum_heartbeat_failure_threshold() } -> std::same_as<std::size_t>;
    { config.quorum_peer_dead_after() } -> std::same_as<std::chrono::milliseconds>;
};

/// @brief Policy applied when the state machine's `apply()` call throws.
enum class application_failure_policy : std::uint8_t {
    halt,   ///< Stop applying further entries (safe default).
    retry,  ///< Retry application with exponential back-off.
    skip    ///< Skip the failed entry and continue — risks inconsistency.
};

/// @brief A group's commit predicate (`.kiro/specs/khold-block-service/`
/// task 5, Requirement 7). Every rule also needs the entry on at least one
/// data voter (a voter that is not a witness), which a group without
/// witnesses always meets.
enum class commit_rule : std::uint8_t {
    /// A majority of voters (of each side, while joint): Raft's rule.
    majority,
    /// A majority, and every data voter the configuration in force at the
    /// entry does not record as lagging. A data follower that misses the
    /// member deadline is recorded lagging through a committed
    /// configuration entry, and recorded in sync again once it catches up.
    all_in_sync
};

/// @brief Default Raft node configuration with conservative production-ready defaults.
struct raft_configuration {
    // ── Timing ────────────────────────────────────────────────────────────────
    std::chrono::milliseconds _election_timeout_min{150};  ///< Minimum randomised election timeout.
    std::chrono::milliseconds _election_timeout_max{300};  ///< Maximum randomised election timeout.
    std::chrono::milliseconds _heartbeat_interval{50};     ///< Leader heartbeat cadence.
    std::chrono::milliseconds _rpc_timeout{100};           ///< Default RPC deadline.

    // ── Per-RPC timeouts ──────────────────────────────────────────────────────
    std::chrono::milliseconds _append_entries_timeout{5000};     ///< AppendEntries RPC deadline.
    std::chrono::milliseconds _request_vote_timeout{2000};       ///< RequestVote RPC deadline.
    std::chrono::milliseconds _install_snapshot_timeout{30000};  ///< InstallSnapshot RPC deadline.

    // ── Log and snapshot ──────────────────────────────────────────────────────
    std::size_t _max_entries_per_append{100};  ///< Maximum entries in one AppendEntries RPC.
    /// Soft cap on the command bytes in one AppendEntries RPC; 0 means no
    /// cap. The leader stops adding entries once the next would take the
    /// batch over it, but always sends at least one, so an entry larger
    /// than the cap still goes, alone. Without it a batch of large entries
    /// (the disk-backed cache's 4 MiB chunks) can exceed what the
    /// receiving transport accepts, and the follower refuses every retry
    /// of the same batch: the log never commits. The default sits well
    /// under the HTTP transports' 10 MB request limit, base64 included.
    std::size_t _max_append_bytes{4 * 1024 * 1024};
    /// Entry-carrying AppendEntries the leader keeps in flight to one
    /// follower at once (pipelined replication). 1, the default, is the
    /// classic one-batch-per-round-trip behaviour: a deep queue of writes
    /// waits a whole round trip for each batch. Above 1 the leader sends
    /// the next batch, built from where the previous one ends, without
    /// waiting for its reply, up to this many outstanding, but only behind
    /// a full batch (one that reached max_entries_per_append() or
    /// max_append_bytes()): a backlog smaller than one batch still waits
    /// for the reply and goes as one batch, so small writes keep
    /// coalescing. A window much deeper than what the follower can
    /// absorb in one RPC timeout only queues requests there until they
    /// time out and are retried (khold's loopback bench: 2 to 4 gained a
    /// quarter on deep 1 MiB writes, 8 lost more than half). A batch that
    /// fails or is rejected out of order drops the ones after it, and the
    /// leader resends from the last acknowledged index, so a transport
    /// that reorders requests costs resends, never correctness.
    std::size_t _max_appends_in_flight{1};
    /// Command bytes applied since the last snapshot at which the node
    /// snapshots its state machine and compacts the log on its own. Every
    /// replica, leader or follower, counts and snapshots independently.
    std::size_t _snapshot_threshold_bytes{10'000'000};
    std::size_t _snapshot_chunk_size{1'000'000};  ///< Chunk size for InstallSnapshot transfers.
    /// Persistent state machines only (`.kiro/specs/persistent-state-machine/`):
    /// whether the node compacts its log, through the state machine's durable
    /// applied index. On by default: a follower that falls behind a compacted
    /// log catches up through a format-1 snapshot
    /// (`.kiro/specs/file-install-snapshot/` Requirement 7.1). Off keeps the
    /// whole log, which is logged once at start.
    bool _persistent_log_compaction{true};
    /// The group's commit predicate. `majority` (the default) is Raft's
    /// rule, so a group that sets nothing behaves as before.
    kythira::commit_rule _commit_rule{kythira::commit_rule::majority};
    /// Under `commit_rule::all_in_sync`: how long the leader waits for a
    /// data follower to acknowledge an entry before recording it lagging.
    std::chrono::milliseconds _member_deadline{1000};
    /// Leader leases for reads (.kiro/specs/khold-block-service/
    /// Requirement 8). Off by default: read_state() then always confirms
    /// leadership with a heartbeat round (ReadIndex). On, a leader whose
    /// heartbeats a quorum acknowledged within the lease serves reads
    /// without that round, and every voter refuses RequestVote (not only
    /// pre-votes) within election_timeout_min of hearing from a leader, or
    /// of starting, unless the candidate campaigns on a TimeoutNow. Every
    /// voter of a group must use the same setting, election_timeout_min
    /// and clock_drift_bound: a leader's lease is only as long as the
    /// shortest hold among the voters it counts on.
    bool _read_lease{false};
    /// How far monotonic clocks on two servers may run apart over one
    /// election_timeout_min. The lease is election_timeout_min minus
    /// this, measured from when the acknowledged heartbeats were sent.
    std::chrono::milliseconds _clock_drift_bound{100};
    /// Persistent state machines only: when compaction finds the durable
    /// applied index more than this many entries behind the applied index,
    /// it asks the state machine to sync first, if it can
    /// (`sync_durable()`). 0 never syncs (Requirement 3.3). The default, 1,
    /// syncs at nearly every compaction, which runs once per
    /// `_snapshot_threshold_bytes` applied: an engine that only makes writes
    /// durable when asked (RocksDB with an unsynced WAL) would otherwise
    /// never let the log compact at all.
    std::size_t _persistent_sync_lag_entries{1};
    /// Persistent state machines only (`.kiro/specs/file-install-snapshot/`
    /// Requirement 3): where a follower stages the files of an incoming
    /// snapshot before the state machine ingests them. It should be on the
    /// same filesystem as the engine's data, so ingest can link instead of
    /// copy. Each group needs its own; empty refuses every format-1 transfer
    /// with `io_error`. The node owns the `kythira-staging-*` entries in it
    /// and deletes them at start (Requirement 3.5).
    std::filesystem::path _snapshot_staging_directory{};
    /// Free space a follower requires beyond a snapshot's size before it
    /// stages one (Requirement 3.1).
    std::uint64_t _snapshot_disk_margin_bytes{64ULL * 1024 * 1024};
    /// How long a leader keeps a format-1 checkpoint that no transfer is
    /// reading, so a failed transfer can start again from the same files
    /// (file-install-snapshot Requirement 5.3). A newer checkpoint replaces
    /// an unused older one at once.
    std::chrono::milliseconds _snapshot_checkpoint_max_unused_age{std::chrono::minutes{10}};
    /// Paces InstallSnapshot bytes a leader sends (format 1), shared by every
    /// group that holds the same pointer; `multi_raft` copies one
    /// configuration into every group, so one pacer is node-wide
    /// (file-install-snapshot Requirement 6.3). Null is unlimited.
    std::shared_ptr<kythira::snapshot_pacer> _snapshot_pacer{};

    // ── Retry policies ────────────────────────────────────────────────────────
    retry_policy_config _heartbeat_retry_policy{.initial_delay = std::chrono::milliseconds{50},
                                                .max_delay = std::chrono::milliseconds{1000},
                                                .backoff_multiplier = 1.5,
                                                .jitter_factor = 0.1,
                                                .max_attempts = 3};

    retry_policy_config _append_entries_retry_policy{
        .initial_delay = std::chrono::milliseconds{100},
        .max_delay = std::chrono::milliseconds{5000},
        .backoff_multiplier = 2.0,
        .jitter_factor = 0.1,
        .max_attempts = 5};

    retry_policy_config _request_vote_retry_policy{.initial_delay = std::chrono::milliseconds{100},
                                                   .max_delay = std::chrono::milliseconds{2000},
                                                   .backoff_multiplier = 2.0,
                                                   .jitter_factor = 0.1,
                                                   .max_attempts = 3};

    retry_policy_config _install_snapshot_retry_policy{
        .initial_delay = std::chrono::milliseconds{500},
        .max_delay = std::chrono::milliseconds{30000},
        .backoff_multiplier = 2.0,
        .jitter_factor = 0.1,
        .max_attempts = 10};

    adaptive_timeout_config _adaptive_timeout_config{
        .enabled = false,
        .min_timeout = std::chrono::milliseconds{50},
        .max_timeout = std::chrono::milliseconds{10000},
        .adaptation_factor = 1.2,
        .sample_window_size = 10};

    // ── Bootstrap timing ──────────────────────────────────────────────────────
    std::chrono::milliseconds _bootstrap_retry_interval{5000};  ///< Peer-find retry cadence.
    std::chrono::milliseconds _bootstrap_peer_find_timeout{
        2000};  ///< Per-attempt peer-find deadline.

    // ── Quorum management ─────────────────────────────────────────────────────
    /// How often the leader proactively calls `assess_quorum`.
    std::chrono::milliseconds _quorum_check_interval{30000};
    /// Consecutive heartbeat failures to a single peer that triggers an immediate
    /// out-of-cycle `assess_quorum` call.
    std::size_t _quorum_heartbeat_failure_threshold{3};
    /// How long a voter may go without a successful RPC response before the
    /// leader counts it unreachable even though the quorum manager reports its
    /// VM or container as running: a crashed, hung or isolated kythira process
    /// is not live. Zero disables the rule, leaving the quorum manager's
    /// infrastructure view as the only signal.
    std::chrono::milliseconds _quorum_peer_dead_after{30000};

    // ── Peer-to-peer catch-up (.kiro/specs/peer2peer-log-replication/) ───────────
    /// Cadence at which a node advertises its own progress digest via
    /// `peer2peer_replicator_type::advertise_progress` — coarser than
    /// `_heartbeat_interval` since progress digests are advisory, not
    /// correctness-critical.
    std::chrono::milliseconds _progress_gossip_interval{500};
    /// Catch-up gap (highest known `last_log_index` across all progress digests
    /// minus this node's own `get_last_log_index()`) that triggers a
    /// `find_catch_up_source` lookup.
    std::uint64_t _catch_up_gap_threshold{50};
    /// Maximum number of entries requested by a single `fetch_log_entries` call.
    std::uint64_t _catch_up_fetch_max_entries{500};
    /// Deadline for a single `fetch_log_entries` RPC.
    std::chrono::milliseconds _catch_up_fetch_timeout{5000};

    // ── Application-failure policy ────────────────────────────────────────────
    application_failure_policy _application_failure_policy{application_failure_policy::halt};
    std::size_t _application_retry_max_attempts{3};
    std::chrono::milliseconds _application_retry_initial_delay{100};
    std::chrono::milliseconds _application_retry_max_delay{5000};
    double _application_retry_backoff_multiplier{2.0};

    [[nodiscard]] auto bootstrap_retry_interval() const -> std::chrono::milliseconds {
        return _bootstrap_retry_interval;
    }
    [[nodiscard]] auto bootstrap_peer_find_timeout() const -> std::chrono::milliseconds {
        return _bootstrap_peer_find_timeout;
    }
    [[nodiscard]] auto quorum_check_interval() const -> std::chrono::milliseconds {
        return _quorum_check_interval;
    }
    [[nodiscard]] auto quorum_heartbeat_failure_threshold() const -> std::size_t {
        return _quorum_heartbeat_failure_threshold;
    }
    [[nodiscard]] auto quorum_peer_dead_after() const -> std::chrono::milliseconds {
        return _quorum_peer_dead_after;
    }
    [[nodiscard]] auto progress_gossip_interval() const -> std::chrono::milliseconds {
        return _progress_gossip_interval;
    }
    [[nodiscard]] auto catch_up_gap_threshold() const -> std::uint64_t {
        return _catch_up_gap_threshold;
    }
    [[nodiscard]] auto catch_up_fetch_max_entries() const -> std::uint64_t {
        return _catch_up_fetch_max_entries;
    }
    [[nodiscard]] auto catch_up_fetch_timeout() const -> std::chrono::milliseconds {
        return _catch_up_fetch_timeout;
    }

    [[nodiscard]] auto election_timeout_min() const -> std::chrono::milliseconds {
        return _election_timeout_min;
    }
    [[nodiscard]] auto election_timeout_max() const -> std::chrono::milliseconds {
        return _election_timeout_max;
    }
    [[nodiscard]] auto heartbeat_interval() const -> std::chrono::milliseconds {
        return _heartbeat_interval;
    }
    [[nodiscard]] auto rpc_timeout() const -> std::chrono::milliseconds { return _rpc_timeout; }
    [[nodiscard]] auto append_entries_timeout() const -> std::chrono::milliseconds {
        return _append_entries_timeout;
    }
    [[nodiscard]] auto request_vote_timeout() const -> std::chrono::milliseconds {
        return _request_vote_timeout;
    }
    [[nodiscard]] auto install_snapshot_timeout() const -> std::chrono::milliseconds {
        return _install_snapshot_timeout;
    }
    [[nodiscard]] auto max_entries_per_append() const -> std::size_t {
        return _max_entries_per_append;
    }
    [[nodiscard]] auto max_append_bytes() const -> std::size_t { return _max_append_bytes; }
    [[nodiscard]] auto max_appends_in_flight() const -> std::size_t {
        return _max_appends_in_flight;
    }
    [[nodiscard]] auto snapshot_threshold_bytes() const -> std::size_t {
        return _snapshot_threshold_bytes;
    }
    [[nodiscard]] auto snapshot_chunk_size() const -> std::size_t { return _snapshot_chunk_size; }
    [[nodiscard]] auto persistent_log_compaction() const -> bool {
        return _persistent_log_compaction;
    }
    [[nodiscard]] auto commit_rule() const -> kythira::commit_rule { return _commit_rule; }
    [[nodiscard]] auto member_deadline() const -> std::chrono::milliseconds {
        return _member_deadline;
    }
    [[nodiscard]] auto read_lease() const -> bool { return _read_lease; }
    [[nodiscard]] auto clock_drift_bound() const -> std::chrono::milliseconds {
        return _clock_drift_bound;
    }
    [[nodiscard]] auto persistent_sync_lag_entries() const -> std::size_t {
        return _persistent_sync_lag_entries;
    }
    [[nodiscard]] auto snapshot_staging_directory() const -> const std::filesystem::path& {
        return _snapshot_staging_directory;
    }
    [[nodiscard]] auto snapshot_disk_margin_bytes() const -> std::uint64_t {
        return _snapshot_disk_margin_bytes;
    }
    [[nodiscard]] auto snapshot_checkpoint_max_unused_age() const -> std::chrono::milliseconds {
        return _snapshot_checkpoint_max_unused_age;
    }
    [[nodiscard]] auto install_snapshot_pacer() const
        -> const std::shared_ptr<kythira::snapshot_pacer>& {
        return _snapshot_pacer;
    }
    [[nodiscard]] auto heartbeat_retry_policy() const -> const retry_policy_config& {
        return _heartbeat_retry_policy;
    }
    [[nodiscard]] auto append_entries_retry_policy() const -> const retry_policy_config& {
        return _append_entries_retry_policy;
    }
    [[nodiscard]] auto request_vote_retry_policy() const -> const retry_policy_config& {
        return _request_vote_retry_policy;
    }
    [[nodiscard]] auto install_snapshot_retry_policy() const -> const retry_policy_config& {
        return _install_snapshot_retry_policy;
    }
    [[nodiscard]] auto get_adaptive_timeout_config() const -> const adaptive_timeout_config& {
        return _adaptive_timeout_config;
    }
    [[nodiscard]] auto get_application_failure_policy() const -> application_failure_policy {
        return _application_failure_policy;
    }
    [[nodiscard]] auto application_retry_max_attempts() const -> std::size_t {
        return _application_retry_max_attempts;
    }
    [[nodiscard]] auto application_retry_initial_delay() const -> std::chrono::milliseconds {
        return _application_retry_initial_delay;
    }
    [[nodiscard]] auto application_retry_max_delay() const -> std::chrono::milliseconds {
        return _application_retry_max_delay;
    }
    [[nodiscard]] auto application_retry_backoff_multiplier() const -> double {
        return _application_retry_backoff_multiplier;
    }

    /// @brief Returns `true` iff `get_validation_errors()` is empty.
    [[nodiscard]] auto validate() const -> bool { return get_validation_errors().empty(); }

    /// @brief Returns a list of human-readable configuration constraint violations.
    [[nodiscard]] auto get_validation_errors() const -> std::vector<std::string> {
        std::vector<std::string> errors;

        if (_election_timeout_min <= std::chrono::milliseconds{0}) {
            errors.emplace_back("election_timeout_min must be positive");
        }

        if (_election_timeout_max <= _election_timeout_min) {
            errors.emplace_back("election_timeout_max must be greater than election_timeout_min");
        }

        if (_heartbeat_interval <= std::chrono::milliseconds{0}) {
            errors.emplace_back("heartbeat_interval must be positive");
        }

        if (_heartbeat_interval > _election_timeout_min / 3) {
            errors.emplace_back(
                "heartbeat_interval should be less than or equal to election_timeout_min/3 to "
                "prevent false timeouts");
        }

        if (_rpc_timeout <= std::chrono::milliseconds{0}) {
            errors.emplace_back("rpc_timeout must be positive");
        }

        if (_append_entries_timeout <= std::chrono::milliseconds{0}) {
            errors.emplace_back("append_entries_timeout must be positive");
        }

        if (_request_vote_timeout <= std::chrono::milliseconds{0}) {
            errors.emplace_back("request_vote_timeout must be positive");
        }

        if (_install_snapshot_timeout <= std::chrono::milliseconds{0}) {
            errors.emplace_back("install_snapshot_timeout must be positive");
        }

        if (!_heartbeat_retry_policy.is_valid()) {
            errors.emplace_back("heartbeat_retry_policy is invalid");
        }

        if (!_append_entries_retry_policy.is_valid()) {
            errors.emplace_back("append_entries_retry_policy is invalid");
        }

        if (!_request_vote_retry_policy.is_valid()) {
            errors.emplace_back("request_vote_retry_policy is invalid");
        }

        if (!_install_snapshot_retry_policy.is_valid()) {
            errors.emplace_back("install_snapshot_retry_policy is invalid");
        }

        if (!_adaptive_timeout_config.is_valid()) {
            errors.emplace_back("adaptive_timeout_config is invalid");
        }

        if (_max_entries_per_append == 0) {
            errors.emplace_back("max_entries_per_append must be positive");
        }

        if (_max_appends_in_flight == 0) {
            errors.emplace_back("max_appends_in_flight must be positive");
        }

        if (_snapshot_threshold_bytes == 0) {
            errors.emplace_back("snapshot_threshold_bytes must be positive");
        }

        if (_snapshot_chunk_size == 0) {
            errors.emplace_back("snapshot_chunk_size must be positive");
        }

        if (_snapshot_chunk_size > _snapshot_threshold_bytes) {
            errors.emplace_back("snapshot_chunk_size should not exceed snapshot_threshold_bytes");
        }

        if (_quorum_check_interval <= std::chrono::milliseconds{0}) {
            errors.emplace_back("quorum_check_interval must be positive");
        }

        if (_quorum_heartbeat_failure_threshold < 1) {
            errors.emplace_back("quorum_heartbeat_failure_threshold must be >= 1");
        }

        if (_quorum_peer_dead_after < std::chrono::milliseconds{0}) {
            errors.emplace_back("quorum_peer_dead_after must not be negative");
        }

        if (_member_deadline <= std::chrono::milliseconds{0}) {
            errors.emplace_back("member_deadline must be positive");
        }

        if (_clock_drift_bound < std::chrono::milliseconds{0}) {
            errors.emplace_back("clock_drift_bound must not be negative");
        }

        if (_read_lease && _clock_drift_bound + _heartbeat_interval >= _election_timeout_min) {
            errors.emplace_back(
                "read_lease needs clock_drift_bound + heartbeat_interval below "
                "election_timeout_min, or the lease lapses between heartbeats");
        }

        return errors;
    }
};

// ============================================================================
// Bootstrap message types
// ============================================================================

/// @brief Sent by a new node to an existing cluster member to request admission.
/// @tparam NodeId  Joining node's identifier type; defaults to `uint64_t`.
/// @tparam Address Network address type; defaults to `std::string`.
template<typename NodeId = std::uint64_t, typename Address = std::string>
struct cluster_join_request {
    NodeId node_id;           ///< Identifier the joining node will use.
    Address contact_address;  ///< Address at which the joining node is reachable.

    [[nodiscard]] auto joining_node_id() const -> NodeId { return node_id; }
    [[nodiscard]] auto joining_address() const -> const Address& { return contact_address; }
};

/// @brief Response to a `cluster_join_request`.
/// @tparam NodeId  Node identifier type; defaults to `uint64_t`.
/// @tparam Address Network address type; defaults to `std::string`.
template<typename NodeId = std::uint64_t, typename Address = std::string>
struct cluster_join_response {
    bool accepted{false};  ///< `true` if the leader accepted the join.
    std::optional<peer_info<NodeId, Address>>
        redirect;  ///< Redirect hint when the recipient is not the leader.

    [[nodiscard]] auto is_accepted() const -> bool { return accepted; }
    [[nodiscard]] auto redirect_peer() const -> const std::optional<peer_info<NodeId, Address>>& {
        return redirect;
    }
};

/// @brief Sent by a departing node (or an admin) to the leader to initiate removal.
/// @tparam NodeId  Leaving node's identifier type; defaults to `uint64_t`.
/// @tparam Address Network address type; defaults to `std::string`.
template<typename NodeId = std::uint64_t, typename Address = std::string>
struct cluster_leave_request {
    NodeId node_id;  ///< Identifier of the node that wants to leave.

    [[nodiscard]] auto leaving_node_id() const -> NodeId { return node_id; }
};

/// @brief Response to a `cluster_leave_request`.
/// @tparam NodeId  Node identifier type; defaults to `uint64_t`.
/// @tparam Address Network address type; defaults to `std::string`.
template<typename NodeId = std::uint64_t, typename Address = std::string>
struct cluster_leave_response {
    bool accepted{false};  ///< `true` if the leader accepted the leave.
    std::optional<peer_info<NodeId, Address>>
        redirect;  ///< Redirect hint when the recipient is not the leader.

    [[nodiscard]] auto is_accepted() const -> bool { return accepted; }
    [[nodiscard]] auto redirect_peer() const -> const std::optional<peer_info<NodeId, Address>>& {
        return redirect;
    }
};

// ============================================================================
// Bootstrap type-detection helpers (preserves backwards compat with old test
// types that lack address_type / peer_discovery_type members)
// ============================================================================

template<typename T, typename NodeId>
concept _has_bootstrap_types = requires {
    typename T::address_type;
    typename T::peer_discovery_type;
};

template<typename T, typename NodeId, bool = _has_bootstrap_types<T, NodeId>>
struct _bootstrap_type_traits {
    using address_type = std::string;
    using peer_discovery_type = no_op_peer_discovery<NodeId, std::string>;
    using cluster_join_request_type = cluster_join_request<NodeId, std::string>;
    using cluster_join_response_type = cluster_join_response<NodeId, std::string>;
    using cluster_leave_request_type = cluster_leave_request<NodeId, std::string>;
    using cluster_leave_response_type = cluster_leave_response<NodeId, std::string>;
};

template<typename T, typename NodeId> struct _bootstrap_type_traits<T, NodeId, true> {
    using address_type = typename T::address_type;
    using peer_discovery_type = typename T::peer_discovery_type;
    using cluster_join_request_type = cluster_join_request<NodeId, typename T::address_type>;
    using cluster_join_response_type = cluster_join_response<NodeId, typename T::address_type>;
    using cluster_leave_request_type = cluster_leave_request<NodeId, typename T::address_type>;
    using cluster_leave_response_type = cluster_leave_response<NodeId, typename T::address_type>;
};

// ============================================================================
// Peer-to-peer replicator type-detection helpers
// (.kiro/specs/peer2peer-log-replication/, Requirement 2.1) — mirrors
// _bootstrap_type_traits/_has_bootstrap_types: Types bundles that don't
// declare peer2peer_replicator_type fall back to no_op_peer2peer_replicator
// transparently, so this extension is purely additive.
// ============================================================================

template<typename T>
concept _has_peer2peer_replicator_type = requires { typename T::peer2peer_replicator_type; };

// Primary: no peer2peer_replicator_type declared → fall back to no_op
template<typename T, typename NodeId, typename Address, typename LogIndex,
         bool = _has_peer2peer_replicator_type<T>>
struct _peer2peer_replicator_type_traits {
    using peer2peer_replicator_type = no_op_peer2peer_replicator<NodeId, Address, LogIndex>;
};

// Specialisation: peer2peer_replicator_type is present → use it
template<typename T, typename NodeId, typename Address, typename LogIndex>
struct _peer2peer_replicator_type_traits<T, NodeId, Address, LogIndex, true> {
    using peer2peer_replicator_type = typename T::peer2peer_replicator_type;
};

// ============================================================================
// Transport types concept
// ============================================================================

/// @brief Concept for a unified transport-types bundle used by HTTP and CoAP transports.
///
/// `serializer_registry_type` is what the transports negotiate through;
/// `serializer_type` is retained alongside it as the *default* serializer's
/// type. Both, rather than the registry alone, because every transport still
/// opens with `using serializer_type = typename Types::serializer_type;` and
/// uses it throughout — replacing it would turn an additive change into a
/// migration through five transports for no benefit. A conforming bundle is
/// expected to keep the two consistent (the registry's default *is*
/// `serializer_type`), which `single_serializer_registry<S>` makes automatic
/// for the one-serializer case.
///
/// Note this is not `raft_types`, whose own `serializer_type` is the
/// node-internal one for log entries and snapshots. That bundle negotiates with
/// nobody and deliberately has no registry.
template<typename T>
concept transport_types =
    requires {
        typename T::serializer_type;
        typename T::serializer_registry_type;
        typename T::metrics_type;
        typename T::executor_type;
    } && kythira::rpc_serializer<typename T::serializer_type, std::vector<std::byte>> &&
    kythira::serializer_registry<typename T::serializer_registry_type, std::vector<std::byte>> &&
    kythira::metrics<typename T::metrics_type> &&
    requires {
        typename T::template future_template<kythira::request_vote_response<>>;
        typename T::template future_template<kythira::append_entries_response<>>;
        typename T::template future_template<kythira::install_snapshot_response<>>;
    } &&
    future<typename T::template future_template<kythira::request_vote_response<>>,
           kythira::request_vote_response<>> &&
    future<typename T::template future_template<kythira::append_entries_response<>>,
           kythira::append_entries_response<>> &&
    future<typename T::template future_template<kythira::install_snapshot_response<>>,
           kythira::install_snapshot_response<>>;

// ============================================================================
// Unified types template parameter system
// ============================================================================

// Forward declarations for default implementations
template<typename Data>
requires std::ranges::range<Data> && std::same_as<std::ranges::range_value_t<Data>, std::byte>
class json_rpc_serializer;

// `NodeId`: see include/raft/simulator_network.hpp.
template<typename FutureType, typename Serializer, typename Data, typename NodeId = std::uint64_t>
requires kythira::rpc_serializer<Serializer, Data>
class simulator_network_client;

template<typename FutureType, typename Serializer, typename Data, typename NodeId = std::uint64_t>
requires kythira::rpc_serializer<Serializer, Data>
class simulator_network_server;

template<typename NodeId, typename TermId, typename LogIndex>
requires node_id<NodeId> && term_id<TermId> && log_index<LogIndex>
class memory_persistence_engine;

class console_logger;
class noop_metrics;

template<typename NodeId>
requires node_id<NodeId>
class default_membership_manager;

/// @brief Concept that validates a complete set of Raft type parameters.
///
/// A type bundle `T` satisfies `raft_types` when it exposes every required nested
/// type alias and each alias satisfies the corresponding concept.  Pass a bundle
/// as the `Types` parameter of `node<Types>` to customise the Raft implementation.
template<typename T>
concept raft_types = requires {
    typename T::future_type;
    typename T::promise_type;
    typename T::try_type;

    typename T::network_client_type;
    typename T::network_server_type;
    typename T::persistence_engine_type;
    typename T::logger_type;
    typename T::metrics_type;
    typename T::membership_manager_type;
    typename T::state_machine_type;

    typename T::node_id_type;
    typename T::term_id_type;
    typename T::log_index_type;

    typename T::serializer_type;
    typename T::serialized_data_type;

    typename T::configuration_type;

    requires node_id<typename T::node_id_type>;
    requires term_id<typename T::term_id_type>;
    requires log_index<typename T::log_index_type>;
    requires serialized_data<typename T::serialized_data_type>;
    requires rpc_serializer<typename T::serializer_type, typename T::serialized_data_type>;
    requires raft_configuration_type<typename T::configuration_type>;
    // Either today's byte-buffer state machine, or one shaped like a
    // persistent state machine (persistent-state-machine Requirement 1.4).
    // The full `persistent_state_machine` concept lives in
    // persistent_state_machine.hpp, which includes this header, so this only
    // checks the shape; `node<Types>` asserts the full concept.
    requires state_machine<typename T::state_machine_type, typename T::log_index_type> ||
                 persistent_state_machine_shape<typename T::state_machine_type,
                                                typename T::log_index_type>;
};

/// @brief Ready-to-use type bundle suitable for simulator-based testing.
///
/// Uses `kythira::Future` / `kythira::Promise` backed by Folly, an in-memory
/// persistence engine, `console_logger`, `noop_metrics`, and the default
/// simulator network stack.
struct default_raft_types {
    using future_type = kythira::Future<std::vector<std::byte>>;
    using promise_type = kythira::Promise<std::vector<std::byte>>;
    using try_type = kythira::Try<std::vector<std::byte>>;

    using node_id_type = std::uint64_t;
    using term_id_type = std::uint64_t;
    using log_index_type = std::uint64_t;
    /// Multi-Raft group selector. A bundle that never shards leaves every
    /// message's `_group_id` at zero and behaves exactly as before.
    using group_id_type = std::uint64_t;

    using serialized_data_type = std::vector<std::byte>;
    using serializer_type = json_rpc_serializer<serialized_data_type>;

    class network_client_type;
    class network_server_type;

    using persistence_engine_type =
        memory_persistence_engine<node_id_type, term_id_type, log_index_type>;
    using logger_type = console_logger;
    using metrics_type = noop_metrics;
    using membership_manager_type = default_membership_manager<node_id_type>;
    using state_machine_type = test_key_value_state_machine<log_index_type>;

    using configuration_type = raft_configuration;

    using log_entry_type = log_entry<term_id_type, log_index_type>;
    using cluster_configuration_type = cluster_configuration<node_id_type>;
    using snapshot_type = snapshot<node_id_type, term_id_type, log_index_type>;

    using address_type = std::string;
    using peer_discovery_type = no_op_peer_discovery<node_id_type, address_type>;
    using cluster_join_request_type = cluster_join_request<node_id_type, address_type>;
    using cluster_join_response_type = cluster_join_response<node_id_type, address_type>;
    using cluster_leave_request_type = cluster_leave_request<node_id_type, address_type>;
    using cluster_leave_response_type = cluster_leave_response<node_id_type, address_type>;

    using request_vote_request_type =
        request_vote_request<node_id_type, term_id_type, log_index_type, group_id_type>;
    using request_vote_response_type = request_vote_response<term_id_type, group_id_type>;
    using append_entries_request_type =
        append_entries_request<node_id_type, term_id_type, log_index_type, log_entry_type,
                               group_id_type>;
    using append_entries_response_type =
        append_entries_response<term_id_type, log_index_type, group_id_type>;
    using install_snapshot_request_type =
        install_snapshot_request<node_id_type, term_id_type, log_index_type, group_id_type>;
    using install_snapshot_response_type = install_snapshot_response<term_id_type, group_id_type>;
};

/// @brief The node id type a Raft RPC message type is instantiated with: its
/// first template argument when that is a node id, else `std::uint64_t`.
///
/// The serializers' generic `deserialize<T>()` uses it to decode a
/// `request_vote_request<std::string>` (or any other `NodeId`) as readily as
/// the numeric default, which the CoAP transport, decoding through
/// `deserialize<Request>()`, needs for textual node ids
/// (.kiro/specs/cloud-composite-node-ids/, Requirement 9.2). For a message
/// that carries no node id, such as `request_vote_response<>`, the result is
/// never used.
template<typename T> struct rpc_message_node_id {
    using type = std::uint64_t;
};
template<template<typename...> class Message, typename First, typename... Rest>
requires node_id<First>
struct rpc_message_node_id<Message<First, Rest...>> {
    using type = First;
};
/// A batch is named by its members' node id type.
template<typename Request> struct rpc_message_node_id<append_entries_batch_request<Request>> {
    using type = typename rpc_message_node_id<Request>::type;
};
template<typename T> using rpc_message_node_id_t = typename rpc_message_node_id<T>::type;

}  // namespace kythira
