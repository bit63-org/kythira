// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file multi_raft.hpp
/// @brief `multi_raft<Types, Key, GroupId>` — the host that owns many
///        `node<Types>` instances, demultiplexes one transport across them,
///        and drives them all from one batched tick.
///
/// Declarations only; definitions are in `multi_raft_impl.hpp`, following
/// `raft.hpp`'s own split. Include `multi_raft_impl.hpp` to use the class.
///
/// See `.kiro/specs/multi-raft/` design §4.
///
/// ### Why this is a layer above `node<Types>` and not a rewrite of it
///
/// Two properties of the existing code make the layering work with almost no
/// surgery on the consensus core:
///
/// 1. **`node<Types>` is externally ticked.** It has no timer thread of its
///    own — `check_election_timeout()`, `check_heartbeat_timeout()` and
///    `replicate_to_followers()` are called from outside (see
///    `cmd/chaos_node/main.cpp:125`). A multi-group host is therefore just a
///    better caller, which is exactly the shape TiKV's batched ready loop
///    wants.
/// 2. **Every dependency is a concept.** A *group-scoped view* of a transport
///    satisfies `network_client` / `network_server` (see
///    `group_transport.hpp`), so the consensus core cannot tell it is not
///    alone in the process.

#include <raft/group_storage.hpp>
#include <raft/group_transport.hpp>
#include <raft/shard_commands.hpp>
#include <raft/split_merge_policy.hpp>
#include <raft/splittable_state_machine.hpp>
#include <raft/raft.hpp>
#include <raft/shard_exceptions.hpp>
#include <raft/shard_map.hpp>
#include <raft/append_entries_batcher.hpp>
#include <raft/latency_digest.hpp>
#include <raft/load_buckets.hpp>
#include <raft/load_split_sampler.hpp>
#include <raft/shard_placement_driver.hpp>
#include <raft/shard_types.hpp>
#include <raft/striped_executor.hpp>
#include <raft/raft_timestamp_oracle.hpp>
#include <raft/txn_state_machine.hpp>

#include <array>
#include <atomic>
#include <condition_variable>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <initializer_list>
#include <map>
#include <memory>
#include <mutex>
#include <deque>
#include <optional>
#include <random>
#include <shared_mutex>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_map>
#include <vector>

namespace kythira {

// ─────────────────────────────────────────────────────────────────────────────
// Per-group type bundle
// ─────────────────────────────────────────────────────────────────────────────

/// @brief `Types`, with the transport slots replaced by group-scoped views.
///
/// Inheriting and shadowing rather than restating the bundle: a `Types` bundle
/// carries a dozen aliases and a future one may carry more, and a hand-copied
/// list would silently drop whichever alias was added last.
///
/// @tparam Types   The host's own type bundle.
/// @tparam GroupId Must satisfy `raft_group_id`.
/// @tparam Demux   The `multi_group_network_server` instantiation this host owns.
template<typename Types, typename GroupId, typename Demux> struct group_scoped_types : Types {
    using network_client_type = group_scoped_client<
        typename Types::network_client_type, GroupId,
        group_rpc_messages<typename Types::node_id_type, typename Types::term_id_type,
                           typename Types::log_index_type, typename Types::log_entry_type,
                           GroupId>>;
    using network_server_type = group_scoped_server<Demux>;

    /// @brief Every group's `node` sees the no-op manager, whatever the host's
    ///        bundle names (`.kiro/specs/elastic-shard-capacity/` design §6.1).
    ///
    /// Two reasons, either sufficient on its own:
    ///
    /// 1. `create_group_impl` builds each group's `node_config` without a
    ///    `.quorum_manager`, so the member is default-constructed — and no real
    ///    provider manager is default-constructible (each takes a validated
    ///    config, e.g. `aws_ec2_quorum_manager`'s explicit constructor). Without
    ///    this shadow a bundle naming one makes `multi_raft` ill-formed.
    /// 2. A machine is a host-scope resource. A thousand groups in one process
    ///    must not each hold a provisioning authority that sees only its own
    ///    membership; capacity is provisioned by `elastic_capacity_controller`,
    ///    once, for the whole cluster.
    ///
    /// The address parameter goes through the same traits helper `node_config`
    /// uses, never `Types::address_type`: a bundle is not required to declare
    /// one, and assuming it would reintroduce a requirement this alias removes.
    using quorum_manager_type = no_op_quorum_manager<
        typename Types::node_id_type,
        typename _bootstrap_type_traits<Types, typename Types::node_id_type>::address_type,
        std::string>;
};

// ─────────────────────────────────────────────────────────────────────────────
// Tick and hibernation
// ─────────────────────────────────────────────────────────────────────────────

/// @brief What one `tick()` did, for Requirement 5.7.
///
/// Per-phase durations rather than one total: the four phases fail in
/// different ways — a slow persist phase is a storage problem, a slow send
/// phase is a network problem — and one number cannot distinguish them.
struct tick_report {
    std::size_t _ready_count{0};        ///< Groups driven this tick.
    std::size_t _hibernating_count{0};  ///< Groups skipped because they are hibernating.
    std::size_t _total_count{0};        ///< Groups in the registry.

    std::chrono::nanoseconds _persist_duration{};
    std::chrono::nanoseconds _send_duration{};
    std::chrono::nanoseconds _apply_duration{};
    std::chrono::nanoseconds _policy_duration{};

    /// @brief Time since the previous `tick()` started; zero on the first.
    /// Not part of `total_duration()`: it is the caller's time, not the tick's.
    std::chrono::nanoseconds _gap_since_last_tick{};

    /// @brief Whether the policy phase ran this tick (it runs on its own interval).
    bool _policy_ran{false};

    /// @brief Batched AppendEntries sent while this tick ran, and the members
    /// they carried (`.kiro/specs/multi-raft-message-batching/` Requirement
    /// 6.1). Zero when batching is off. Counts the batcher's off-tick flushes
    /// that happened to land inside the tick as well as the tick's own.
    std::uint64_t _batches_sent{0};
    std::uint64_t _batched_members{0};

    [[nodiscard]] auto total_duration() const -> std::chrono::nanoseconds {
        return _persist_duration + _send_duration + _apply_duration + _policy_duration;
    }
};

/// @brief When groups are allowed to hibernate.
enum class hibernation_mode : std::uint8_t {
    /// @brief Never. Every group is ticked every tick.
    off = 0,
    /// @brief Always, once a group qualifies.
    on = 1,
    /// @brief Only once the registry exceeds `_hibernation_group_threshold`.
    ///
    /// The default. Below the threshold the heartbeat traffic hibernation
    /// saves is not worth its cost in tooling confusion — TiKV RFC 0082 is
    /// candid that hibernation "is not always working as expected" under
    /// random access, so it is a knob here rather than an always-on behaviour.
    auto_above_group_count = 2,
};

// `tick_batch_controller` used to live here: a caller-supplied
// `{begin, commit, abort}` triple that `tick()` wrapped around its persist
// phase, so that one durability barrier would span every ready group.
//
// **It was removed by `.kiro/specs/durable-append-barrier/` task 7, and the
// reason is worth keeping.** It could not do what its name said, for a reason
// that had nothing to do with how it was written. A batch is a property of one
// *thread's* sequence of writes, and `tick()` runs on the host's driver
// thread — while a proposal appends on the client's thread and a follower
// appends on its transport's handler thread. A batch opened on one thread
// cannot capture writes made on another except by accident of timing, and the
// accident was measured: with a controller supplied exactly as this comment
// used to describe, a barrier covered **19.9% and 24.5%** of appended entries
// in two independent runs (`.kiro/specs/multi-raft-performance/` task 19).
//
// It was also unsafe rather than merely incomplete. An append arriving on an
// RPC thread while the tick held a batch open was silently buffered into that
// batch and became durable only when the tick committed — after
// `handle_append_entries` had already returned success.
//
// The barrier now lives where the node **advertises** an append: before a
// leader counts an entry toward `match_index`, and before a follower returns
// success. Those are response boundaries rather than append sites, which is
// what makes group commit possible — several appends can pile up between the
// write and the response, and one `fsync` serves all of them. See
// `node::settle_barrier` and `file_persistence_engine::barrier_through`.
//
// `batched_persistence_engine` (include/raft/group_storage.hpp) stays. The
// group-commit writer still needs "flush these bytes, then one barrier" from
// an engine, which is what `commit_batch()` already is. What changed is who
// calls it and when.

// ─────────────────────────────────────────────────────────────────────────────
// Partitioning
// ─────────────────────────────────────────────────────────────────────────────

/// @brief Extracts the routing key from a serialised command.
///
/// One function, deliberately. Kythira never parses a command — the
/// application already has a parser and hands over just the routing key. For a
/// state machine whose commands carry several keys, `key_of` returns the
/// *routing* key and the state machine owns the rest, with `can_split_at`
/// (design §6.4) as the tool that keeps a multi-key command's keys inside one
/// shard.
template<typename P, typename Key>
concept partitioner = requires(const P& p, const std::vector<std::byte>& command) {
    { p.key_of(command) } -> std::same_as<Key>;
};

/// @brief Type-erases a `partitioner` for storage in `multi_raft_config`.
///
/// The concept is the contract an application implements; this is how the host
/// holds one without becoming a template over it. Keeping both means an
/// application's partitioner is concept-checked at the call site rather than
/// silently accepted as any old callable.
template<typename Key, partitioner<Key> P>
[[nodiscard]] auto make_partitioner(P p) -> std::function<Key(const std::vector<std::byte>&)> {
    return [p = std::move(p)](const std::vector<std::byte>& command) { return p.key_of(command); };
}

// ─────────────────────────────────────────────────────────────────────────────
// The signal surface (design §6.2, §6.6)
// ─────────────────────────────────────────────────────────────────────────────

/// @brief Which channel asked for an operation.
///
/// Precedence is `admin` ▸ `placement_driver` ▸ `policy`, and a loser is logged
/// with `preempted_by` rather than silently dropped — an operator debugging
/// "why didn't my policy fire" needs to see that the placement driver outranked
/// it (Requirement 17.6).
enum class signal_channel : std::uint8_t {
    admin = 0,
    placement_driver = 1,
    policy = 2,
};

/// @brief Whether `a` takes precedence over `b` (Requirement 17.2).
///
/// The enumerators are declared highest first, so precedence is their order.
/// Strict: a channel never outranks itself, and two proposals from the same
/// channel are decided by the state gate, not by precedence.
[[nodiscard]] constexpr auto outranks(signal_channel a, signal_channel b) -> bool {
    return static_cast<std::uint8_t>(a) < static_cast<std::uint8_t>(b);
}

/// @brief The channel a committed split entry came from, recovered from its
///        reason.
///
/// The entry carries the reason and not the channel, and every replica needs
/// the channel: a follower that later becomes leader inherits the arbiter's
/// view of who holds the shard, and it can only learn that from the log.
[[nodiscard]] constexpr auto channel_of(split_reason r) -> signal_channel {
    switch (r) {
        case split_reason::admin:
        case split_reason::pre_split:
            return signal_channel::admin;
        case split_reason::placement_driver:
            return signal_channel::placement_driver;
        default:
            return signal_channel::policy;
    }
}

/// @brief The channel a committed merge entry came from. See the split form.
[[nodiscard]] constexpr auto channel_of(merge_reason r) -> signal_channel {
    switch (r) {
        case merge_reason::admin:
            return signal_channel::admin;
        case merge_reason::placement_driver:
            return signal_channel::placement_driver;
        default:
            return signal_channel::policy;
    }
}

inline auto to_string(signal_channel c) -> std::string {
    switch (c) {
        case signal_channel::admin:
            return "admin";
        case signal_channel::placement_driver:
            return "placement_driver";
        case signal_channel::policy:
            return "policy";
        default:
            return "unknown";
    }
}

/// @brief Why the arbiter refused an operation.
///
/// A named gate rather than a bool, because thresholds are untunable without
/// it: an operator who cannot see `split.rejected{gate=cooldown}` will conclude
/// the feature is broken.
enum class arbiter_gate : std::uint8_t {
    admitted = 0,
    state = 1,               ///< The shard is not `stable` (or `frozen` and this is not admin).
    cooldown = 2,            ///< Inside `split_merge_interval` of the last operation.
    concurrency_limit = 3,   ///< `max_concurrent_split_merge` already in flight.
    globally_disabled = 4,   ///< The kill switch is off.
    epoch = 5,               ///< The epoch moved since the decision was computed.
    no_valid_split_key = 6,  ///< Every candidate was vetoed and none was suggested.
    alignment_required = 7,  ///< A merge whose replica sets are not colocated.
    pd_unavailable = 8,      ///< The shard-id authority could not be reached.
    not_leader = 9,          ///< This replica does not lead the shard.
    preempted = 10,          ///< A higher-precedence channel holds the shard.
    /// @brief The proposal named more keys than `batch_split_limit` allows.
    ///
    /// The only gate that **truncates rather than refuses**. A composition
    /// (design §6.1.3) unions its members' split keys, so it can exceed a limit
    /// every member respected individually — and the right answer there is
    /// fewer children, not no split. It is still counted and logged, because
    /// truncation overrides a decision a policy actually made, and a silent
    /// override is the kind of thing that is discovered during an incident.
    split_keys_truncated = 11,
    /// @brief The host's `capacity_probe` says a split's children would not fit.
    ///
    /// Splits only: a merge reduces consumption and is never refused for it.
    /// Evaluated for every channel — admin included — because a machine that
    /// cannot write a child's snapshot cannot write it for an administrator
    /// either (`.kiro/specs/elastic-shard-capacity/` Requirement 6). Off unless
    /// `multi_raft_config::split_capacity_floor_bytes` is set.
    capacity = 12,
};

inline auto to_string(arbiter_gate g) -> std::string {
    switch (g) {
        case arbiter_gate::admitted:
            return "admitted";
        case arbiter_gate::state:
            return "state";
        case arbiter_gate::cooldown:
            return "cooldown";
        case arbiter_gate::concurrency_limit:
            return "concurrency_limit";
        case arbiter_gate::globally_disabled:
            return "globally_disabled";
        case arbiter_gate::epoch:
            return "epoch";
        case arbiter_gate::no_valid_split_key:
            return "no_valid_split_key";
        case arbiter_gate::alignment_required:
            return "alignment_required";
        case arbiter_gate::pd_unavailable:
            return "pd_unavailable";
        case arbiter_gate::not_leader:
            return "not_leader";
        case arbiter_gate::preempted:
            return "preempted_by";
        case arbiter_gate::split_keys_truncated:
            return "split_keys_truncated";
        case arbiter_gate::capacity:
            return "capacity";
        default:
            return "unknown";
    }
}

/// @brief Operator control over one split (design §6.2).
struct split_options {
    /// @brief Resolve on apply, not merely on commit.
    ///
    /// Default true. Resolving on commit would return success before the
    /// children exist, and an operator scripting a pre-split followed by a bulk
    /// load would race their own split. Commit is not the interesting event
    /// here; apply is.
    bool _wait_for_apply{true};

    /// Ask the placement driver to spread the new leaders. Not optional for a
    /// load split: children whose leaders both land on the machine that was
    /// already hot have accomplished nothing.
    bool _scatter_children{false};

    /// @brief Skip `split_merge_interval`. Off, and it exists.
    ///
    /// The cooldown guards against *automatic* oscillation. An operator who has
    /// diagnosed a hot shard should not have to wait an hour or edit config —
    /// but they should have to say so.
    bool _override_cooldown{false};

    /// @brief Fall back to the state machine's suggestion when a named key is
    /// vetoed, rather than failing.
    ///
    /// On by default: an operator naming a forbidden key gets a nearby valid
    /// one and a log line, unless they explicitly ask for the strict behaviour.
    bool _allow_state_machine_veto{true};

    signal_channel _channel{signal_channel::admin};
    split_reason _reason{split_reason::admin};

    /// @brief Which policy decided, for the `policy` metric dimension.
    ///
    /// `reason` alone stops identifying the decider once policies compose:
    /// two members can both return `size`. Borrowed pointer with the same
    /// lifetime rule as `split_decision::_policy` — static storage.
    const char* _policy{nullptr};
};

/// @brief Operator control over one merge (design §6.2).
struct merge_options {
    bool _wait_for_apply{true};

    /// @brief Let the placement driver colocate the replicas first, then retry.
    ///
    /// **Off by default.** Colocating replicas moves data. An operator asking
    /// for a merge should not silently trigger replica movement across the
    /// cluster; they should be told alignment is needed and opt in.
    ///
    /// With it on, a merge refused only for alignment is not failed: the host
    /// passes both descriptors to `multi_raft_config::request_merge_alignment`,
    /// whose driver answers with ordinary add/remove-replica operators on its
    /// next heartbeats, and re-checks colocation on every tick. The merge is
    /// proposed as soon as the replica sets line up, and fails with
    /// `shard_alignment_required_exception` if they have not within
    /// `_align_timeout`. Any other precondition failure fails immediately —
    /// alignment cannot make two shards adjacent.
    bool _auto_align{false};

    /// @brief How long `_auto_align` waits for colocation before giving up.
    std::chrono::milliseconds _align_timeout{std::chrono::minutes{5}};

    signal_channel _channel{signal_channel::admin};
    merge_reason _reason{merge_reason::admin};

    /// @brief Which policy decided. See `split_options::_policy`.
    const char* _policy{nullptr};
};

/// @brief What the arbiter decided, and why.
template<raft_group_id GroupId> struct arbiter_decision {
    bool _admitted{false};
    arbiter_gate _gate{arbiter_gate::admitted};
    signal_channel _channel{signal_channel::policy};
    /// Set when `_gate == preempted`: the higher-precedence channel that holds
    /// the shard, which is what the loser is logged and counted against.
    std::optional<signal_channel> _preempted_by{};

    [[nodiscard]] explicit operator bool() const { return _admitted; }
};

/// @brief A role or membership change on one group, for `set_report_listener`.
///
/// Mirrors MicroRaft's `RaftNodeReportListener`: an operator watching a
/// thousand groups needs the transitions pushed at them, not polled for.
template<raft_group_id GroupId, typename NodeId> struct group_report {
    GroupId _group_id{};
    server_state _role{server_state::follower};
    std::uint64_t _term{0};
    std::uint64_t _commit_index{0};
    std::vector<NodeId> _voters{};
    shard_operation_state _operation{shard_operation_state::stable};
};

// ─────────────────────────────────────────────────────────────────────────────
// Configuration
// ─────────────────────────────────────────────────────────────────────────────

/// @brief Named-parameter aggregate for `multi_raft`, mirroring `node_config`.
///
/// The per-group components arrive as **factories** rather than as values,
/// because a group's store is scoped by its construction argument (a data
/// directory, an object-key prefix) and there is no way to derive one engine
/// per group from a single prototype. The same shape is used for the state
/// machine, the membership manager and the logger so that a caller can give
/// each group its own configured instance where it matters.
template<raft_types Types, shard_key Key, raft_group_id GroupId = std::uint64_t>
struct multi_raft_config {
    using node_id_type = typename Types::node_id_type;
    using descriptor_type = shard_descriptor<GroupId, Key, node_id_type>;

    // ── required ─────────────────────────────────────────────────────────────

    /// This node's identifier, shared by every group's replica.
    node_id_type node_id{};
    /// The one shared client. Its connection pool is reused across every group.
    typename Types::network_client_type network_client;
    /// The one shared server, moved into the demultiplexer.
    typename Types::network_server_type network_server;
    /// Builds a store for one group, scoped so no two groups collide. See
    /// `group_data_dir()` / `group_key_prefix()`.
    std::function<typename Types::persistence_engine_type(const GroupId&)> store_factory;
    /// The host's own logger, for host-level messages only.
    ///
    /// Groups do **not** share it: each gets one from `logger_factory`, or a
    /// default-constructed one. `console_logger` is move-only and several
    /// metrics backends own a connection two groups must not share, so copying
    /// a prototype per group is not available even where it would be wanted.
    typename Types::logger_type logger{};
    /// The host's own metrics sink; see `logger`.
    typename Types::metrics_type metrics{};

    // ── optional ─────────────────────────────────────────────────────────────

    std::function<typename Types::state_machine_type(const GroupId&)> state_machine_factory{};
    /// Persistent state machines only (.kiro/specs/persistent-state-machine/):
    /// the node's one engine. The host opens every group's state machine on
    /// that group's shard range of it, after `state_machine_factory` builds it,
    /// and hands split children and merge survivors their ranges in it with
    /// no copies (Requirement 6). Required when the state machine is
    /// persistent; unused otherwise.
    std::shared_ptr<
        persistent_engine_of_t<typename Types::state_machine_type, typename Types::log_index_type>>
        state_engine{};
    std::function<typename Types::membership_manager_type(const GroupId&)> membership_factory{};
    std::function<typename Types::logger_type(const GroupId&)> logger_factory{};
    std::function<typename Types::metrics_type(const GroupId&)> metrics_factory{};

    /// Raft timing and policy, copied into every group.
    typename Types::configuration_type config{};

    /// Serial-executor stripes. `0` means `striped_serial_executor::default_stripe_count()`.
    /// Never one thread per group — that is the implementation that stops
    /// working at a few hundred groups.
    std::size_t executor_stripes{0};

    hibernation_mode hibernation{hibernation_mode::auto_above_group_count};
    std::size_t hibernation_group_threshold{64};
    /// Idle time before a group may hibernate. Defaults to
    /// `10 * config.heartbeat_interval()`.
    std::optional<std::chrono::milliseconds> hibernate_after{};
    /// Longest a group sleeps before the host wakes it to check that its
    /// leader is still alive. Defaults to `10 * hibernate_after`.
    ///
    /// A hibernating follower is not ticked, so its election timer cannot
    /// fire, and a dead leader sends nothing that would wake it. This check is
    /// what keeps that group from staying leaderless until a client happens to
    /// address it. A hibernating leader wakes after this interval and sends a
    /// round of heartbeats. A hibernating follower wakes one maximum election
    /// timeout later, so a live leader's heartbeat always reaches it first. A
    /// follower that wakes and still hears nothing campaigns as usual. The
    /// leader-failure bound under hibernation is therefore this interval, plus
    /// one maximum election timeout, plus an election.
    std::optional<std::chrono::milliseconds> hibernation_check_interval{};

    /// How often the policy phase runs. Policy evaluation is far coarser than
    /// the tick and running it every tick would dominate the loop.
    std::chrono::milliseconds policy_interval{std::chrono::seconds{10}};

    /// @brief Channel (c′): the load-based split sampler (design §6.3).
    ///
    /// Off by default. When off, its cost is one predictably-taken branch per
    /// routed request (Requirement 9.7) — `observe()` returns on a state check
    /// before touching anything else, and the host never takes the sampler
    /// lock at all.
    load_split_sampler_config load_split{};

    /// @brief Batched AppendEntries (`.kiro/specs/multi-raft-message-batching/`).
    ///
    /// Off by default. When on, and only when the shared client and server
    /// both speak the batch RPC, each destination's AppendEntries from every
    /// group are coalesced and flushed at the end of the send phase, after at
    /// most `_max_delay` for sends outside it, or as soon as a queue is full.
    /// On any other transport this field changes nothing.
    batching_config batching{};

    /// @brief Sub-shard load buckets, TiKV RFC 0082 (design §6.3.1,
    ///        `.kiro/specs/multi-raft-load-buckets/`).
    ///
    /// Off by default, and one predictable branch per routed request when off
    /// (Requirement 1.2). On, each leader keeps per-range read/write load for
    /// the shards it leads, in `shard_stats::_buckets`, and the default
    /// policy can aim a load split at a bucket boundary. The knobs:
    ///
    /// | knob | default | meaning |
    /// |---|---|---|
    /// | `_target_buckets` | 16 | buckets per shard, clamped to [2, 256] |
    /// | `_refresh_interval` | 60 s | how often a leader re-cuts boundaries |
    /// | `_window_slots` | 6 | slots in the sliding window, the filling one included |
    /// | `_slot_duration` | 10 s | so rates cover the last 50-60 s |
    /// | `_reservoir_size` | 1024 | routed keys kept for traffic-derived cuts |
    /// | `_reservoir_stride` | 16 | feed the reservoir 1 keyed request in N |
    /// | `_report_top_buckets` | 4 | buckets per shard in a driver report |
    ///
    /// **With the load split.** Buckets add no thresholds of their own: the
    /// bucket split uses the policy's `_load_split_*` knobs, waits for the
    /// window to span `_load_split_duration`, and declines on the one-sided
    /// rule, narrowing `load_split` (the sampler) to the hottest bucket
    /// instead. The sampler's hot key keeps priority and its back-off holds
    /// bucket proposals too. Turn both on for the faster aim; buckets alone
    /// still report where load sits but never split by themselves unless the
    /// policy's `_load_split_enabled` is set.
    ///
    /// The constructor clamps the counts and refuses an enabled config with a
    /// non-positive duration; see `normalized(bucket_config)`.
    bucket_config buckets{};

    /// @brief Sub-windows in each group's latency digest (design §6.1.4).
    ///
    /// The digests rotate on the policy tick, so the percentiles a policy reads
    /// cover the last `latency_window_count * policy_interval` and nothing
    /// older. Higher is smoother and slower to react; lower is twitchier and
    /// decays faster. One degenerates to "everything since the last policy
    /// tick", which is legitimate but coarse.
    std::size_t latency_window_count{latency_digest::k_default_windows};

    /// Where the host's own durable state lives (shard map, tombstones).
    /// Empty means the host keeps them in memory only.
    std::filesystem::path host_data_dir{};

    /// How long a tombstone is kept before garbage collection.
    std::chrono::milliseconds tombstone_horizon{std::chrono::hours{24}};

    /// Extracts a command's routing key. Optional: a caller that always names
    /// the key explicitly needs none, but without it the cross-shard admission
    /// check cannot run and a mis-routed command would be applied silently.
    std::function<Key(const std::vector<std::byte>&)> partitioner{};

    /// Where a key sits in the shard map, when that is not the key itself.
    /// Empty (the default) routes every key by its own value. A key space
    /// that routes by something derived from the key (the Redis slot key
    /// space: `u16 BE slot || key`) names it here: every key the host is
    /// handed (`submit_command`, transaction keys, the partitioner's key,
    /// `resolve`) is looked up and range-checked at this position, while the
    /// state machine, the transaction layer and every caller keep using the
    /// key itself. Shard ranges, split keys and `resolve_position` are in
    /// position space. Must be a pure function of the key, the same on every
    /// node, and must not change while the host runs.
    std::function<Key(const Key&)> routing_key{};

    /// How many times a routed request re-resolves before giving up.
    ///
    /// Each retry follows a *specific* repair — a refreshed routing row, a
    /// finished merge — so the bound is small on purpose. Exceeding it
    /// surfaces the last real error rather than a generic timeout, because
    /// "epoch mismatch five times" and "timed out" call for different actions.
    std::size_t max_route_retries{5};

    /// Backoff between routing retries.
    std::chrono::milliseconds route_retry_backoff{std::chrono::milliseconds{5}};

    // ── split (design §5.3) ──────────────────────────────────────────────────

    /// @brief Allocates `n` cluster-unique group ids for a split's children.
    ///
    /// Returning fewer than `n` (including none) means the authority is
    /// unavailable, and the split is **abandoned** rather than queued. This is
    /// not optional and not local: every replica must derive identical group
    /// ids, and only a cluster-scope authority can guarantee uniqueness.
    /// Inventing ids locally is how two different shards in two partitions end
    /// up with the same group id — TiKV makes the same call with
    /// `AskBatchSplit`. Phase 10's placement driver supplies this; until then a
    /// static allocator serves a pre-split deployment.
    std::function<std::vector<GroupId>(std::size_t)> allocate_group_ids{};

    /// @brief `allocate_group_ids` with the driver's placement suggestions.
    ///
    /// Preferred over `allocate_group_ids` when set; the ids are used exactly
    /// as that hook's would be. The suggestions are **not** applied, and cannot
    /// be: a child's state is derived locally from the parent's on each replica
    /// that holds it, so a machine without the parent cannot construct the child
    /// at split time (`.kiro/specs/elastic-shard-capacity/` design §9, rejected
    /// alternative 2). Children keep the parent's replica set; every allocation
    /// whose suggested voters or learners differ from it is counted as
    /// `shard.allocation.suggestion_ignored` and logged, so a driver author is
    /// told rather than left guessing. Placement after the split is what the
    /// driver's `add_replica` / `remove_replica` operators are for.
    std::function<std::vector<shard_id_allocation<GroupId, node_id_type>>(std::size_t)>
        allocate_shard_ids{};

    /// @brief Turns a routing key into the bytes that ride inside a split entry.
    ///
    /// Every replica must decode exactly the keys the leader encoded, or they
    /// cut their state machines in different places.
    std::function<std::vector<std::byte>(const Key&)> encode_key{};
    std::function<Key(const std::vector<std::byte>&)> decode_key{};

    /// @brief Maximum children one split may produce (TiKV RFC 0006's batch split).
    ///
    /// A one-key-at-a-time API cannot express the fix RFC 0006 exists for: "the
    /// split speed cannot keep up with write speed" under a fast sequential
    /// write.
    std::size_t batch_split_limit{10};

    /// @brief Whether the RIGHTMOST child inherits the parent's group id, log
    /// and term. Default is the leftmost, matching the `(-inf, k)` reading.
    bool right_derive{false};

    // ── lazy replica creation (Requirement 12, design §5.4 step F) ───────────

    /// @brief Whether a message for an unknown group may create a replica.
    ///
    /// On by default: it is how a node held offline through a split acquires
    /// its child, and the alternative is a control-plane push that has to
    /// retry until the node comes back.
    bool lazy_replica_creation{true};

    /// @brief Looks a group's descriptor up outside the local routing map.
    ///
    /// Consulted only when the local map has no row, and only once per group
    /// per `unknown_group_lookup_interval` — an unknown group id arriving at
    /// message rate must not turn into a control-plane query at message rate.
    /// Phase 10's placement driver supplies this.
    std::function<std::optional<descriptor_type>(const GroupId&)> lookup_descriptor{};

    /// @brief Minimum gap between external lookups for the same group id.
    std::chrono::milliseconds unknown_group_lookup_interval{std::chrono::seconds{1}};

    /// @brief Extra election-timeout stagger applied to each non-derived child.
    ///
    /// N children electing simultaneously across the same machines produce a
    /// burst of RequestVote traffic and a correlated latency spike on every
    /// child. Staggering keeps the unavailability window to roughly one
    /// election timeout for one child, and near zero for the derived one, which
    /// campaigns immediately if it sits on the parent's leader.
    std::chrono::milliseconds child_election_stagger{std::chrono::milliseconds{50}};

    // ── merge (Requirement 15, design §5.5) ──────────────────────────────────
    //
    // There is deliberately no lease-based rollback. Requirement 15.5 permits
    // one as an escape hatch, but it would let the source release itself on a
    // deadline, which makes "two shards own one range" reachable whenever the
    // clocks disagree — and nothing else in Kythira assumes bounded clock
    // skew. A source frozen by `merge_prepare` is released only by observing a
    // committed `merge_abandoned` in the target's own log (`abandon_merge`).

    /// @brief Ask the placement driver to colocate two shards' replica sets.
    ///
    /// Called once per `merge_options::_auto_align` merge refused for
    /// alignment, with the source and target descriptors as this host saw
    /// them. The driver answers asynchronously, with add/remove-replica
    /// operators on its next heartbeats; the host re-checks colocation every
    /// tick and proposes the merge once it holds. Returning false means the
    /// driver declined, and the merge fails at once rather than waiting out
    /// `_align_timeout` for operators that will never come. Unset means there
    /// is nobody to ask, which fails the same way.
    std::function<bool(const descriptor_type& source, const descriptor_type& target)>
        request_merge_alignment{};

    // ── the arbiter (Requirement 15, design §6.6) ────────────────────────────

    /// @brief The declarative policy, channel (a). Absent means no automatic
    /// split or merge — which is a legitimate, fully static deployment.
    std::function<split_decision<Key>(const shard_stats<GroupId, Key, node_id_type>&)>
        evaluate_split{};
    std::function<merge_decision(const shard_stats<GroupId, Key, node_id_type>&,
                                 const shard_stats<GroupId, Key, node_id_type>&)>
        evaluate_merge{};

    /// @brief Global kill switch for the AUTOMATIC channels.
    ///
    /// Admin commands are unaffected. Turning this off is what an operator
    /// reaches for when the cluster is misbehaving and they want it to stop
    /// moving while they look.
    bool automatic_split_merge_enabled{true};

    /// @brief Minimum time between operations on one shard, enforced by the
    /// HOST rather than by the policy (Requirement 7.6).
    ///
    /// A custom policy that forgets its own cooldown still cannot oscillate.
    /// Defence in depth on the one knob whose misconfiguration is unbounded.
    std::chrono::milliseconds split_merge_interval{std::chrono::hours{1}};

    /// @brief Told, on every replica and synchronously in the apply path,
    ///        the descriptors of all of this node's groups whenever a split or
    ///        merge changed them or a group was destroyed.
    ///
    /// A host whose state machines persist their own state
    /// (`persistent_state_machine`) needs this to restart after a split:
    /// such a group's applied index survives the restart, so nothing replays
    /// the split, and the node must re-create every group from the layout it
    /// last had rather than from its bootstrap layout. Called before the
    /// parent applies any later entry, so a layout saved here is never older
    /// than the state that a restart finds in the engine; a crash before it
    /// returns leaves the split entry unapplied in the parent's persisted
    /// state, and the replay re-creates what the old layout lacks. Must not
    /// call back into the host.
    std::function<void(const std::vector<descriptor_type>&)> on_local_layout_changed{};

    /// @brief Called once a local replica has been torn down: merged away
    /// (at the end of the merge commit's apply phase), or tombstoned or
    /// removed by `destroy_group()`.
    ///
    /// For state outside the host that is keyed by group and must not outlive
    /// the replica. The libcoap transport's per-group OSCORE contexts are the
    /// case it exists for: their key material is zeroed here
    /// (`forget_oscore_group()`, .kiro/specs/coap-transport-multi-raft/
    /// Requirement 4.9) rather than left to fall out of a map. Runs after the
    /// node has stopped, on the thread that stopped it.
    std::function<void(const GroupId&)> on_group_destroyed;

    /// @brief How many split or merge operations may be in flight at once.
    ///
    /// Enforced BEFORE proposing, never by aborting something already
    /// committed — the same discipline as TiKV's schedule limits, and for the
    /// same reason: a rebalancing storm that saturates the network is worse
    /// than a slow rebalance.
    std::size_t max_concurrent_split_merge{4};

    /// @brief How long a frozen source waits before reporting itself stalled.
    ///
    /// A stuck merge leaves the source unavailable but *correct*. That is the
    /// right trade, and it is surfaced rather than left to be guessed at: past
    /// this threshold every policy tick logs a warning naming the target and
    /// emits `kythira.multiraft.merge.stalled{group, target}`.
    std::chrono::milliseconds merge_stall_warning_after{std::chrono::seconds{30}};

    // ── the placement driver, channel (d) (Requirement 14, design §7) ────────

    using shard_report_type = shard_report<GroupId, Key, node_id_type>;
    using shard_operation_type = shard_operation<GroupId, Key, node_id_type>;
    using node_report_type = node_report<node_id_type>;

    /// @brief One call per interval carrying EVERY local leader's report.
    ///
    /// Batched, not per shard. At a thousand shards and a ten-second interval
    /// the difference is 100 RPS of control-plane traffic from one machine
    /// against 0.1 RPS, and a control plane whose load grows with shard count
    /// fails at exactly the scale sharding was adopted to reach.
    ///
    /// Called from `tick()`, on the ticking thread, once per
    /// `heartbeat_interval`. A driver that cannot answer promptly should return
    /// an empty operator list rather than block: operators are advisory and
    /// there is another heartbeat coming.
    std::function<std::vector<shard_operation_type>(const std::vector<shard_report_type>&)>
        report_shard_heartbeat{};

    /// @brief One call per interval describing this machine.
    std::function<void(const node_report_type&)> report_node_heartbeat{};

    /// @brief Told at apply time rather than waited for on the next heartbeat.
    ///
    /// A split changes the routing table for the whole cluster, and up to a
    /// heartbeat interval of clients holding descriptors for a range that no
    /// longer exists is a cost with no corresponding benefit.
    std::function<void(const descriptor_type&, const std::vector<descriptor_type>&)> report_split{};
    std::function<void(const descriptor_type&, const descriptor_type&)> report_merge{};

    /// @brief Heartbeat cadence. Zero disables the tick-driven heartbeat
    ///        entirely, leaving `heartbeat()` for a caller that drives it from
    ///        its own thread.
    std::chrono::milliseconds heartbeat_interval{std::chrono::seconds{10}};

    /// @brief Failure-domain labels for this machine, forwarded in the node
    ///        report. The same vocabulary `quorum_manager` provisions against.
    std::vector<std::string> node_labels{};

    /// @brief Total and available bytes on this machine's storage.
    ///
    /// A hook rather than a `statvfs` call, because the host does not know
    /// which filesystem the state machines actually live on — an object-store
    /// backed engine has no local capacity to report at all, and reporting the
    /// root filesystem's would be worse than reporting nothing.
    std::function<std::pair<std::uint64_t, std::uint64_t>()> capacity_probe{};

    /// @brief The machine is asking not to be given more work.
    ///
    /// Evaluated per heartbeat. Left unset, the host reports "not overloaded",
    /// which is the honest answer for a host with no way to tell.
    std::function<bool()> overload_probe{};

    /// @brief Told what became of each operator one heartbeat returned.
    ///
    /// Called once per heartbeat, after every operator has been applied or
    /// skipped, with one outcome per operator in the order received. A skip is
    /// feedback the driver is expected to act on — back off on `shard_busy`,
    /// re-plan on `stale_epoch` or `not_leader` — and without this hook the
    /// only way to see one is the host's own counters, which a driver on
    /// another machine cannot read. Unset means nobody is listening.
    std::function<void(const std::vector<operator_outcome>&)> report_operator_outcomes{};

    /// @brief The split capacity gate's floor (`arbiter_gate::capacity`).
    ///
    /// When set, a split is refused — on every channel, admin included — if
    /// `capacity_probe` reports fewer available bytes than this, or if the
    /// available bytes left after writing the children's synthetic snapshots
    /// (estimated as the parent's approximate size) would fall below it.
    /// Merges are exempt: they reduce consumption.
    ///
    /// **Unset by default, and unset disables the gate entirely** — today's
    /// behaviour, unchanged. A set floor with no `capacity_probe` also leaves
    /// the gate open: the host does not know its free space, and refusing every
    /// split on a guess would be worse than not gating. A refusal is counted as
    /// `split.rejected{gate=capacity}` and surfaced in the shard's next report
    /// (`shard_report::_capacity_refusals`), which is how an elastic capacity
    /// controller learns the cluster is out of room without a second channel.
    std::optional<std::uint64_t> split_capacity_floor_bytes{};

    /// @brief How many entries a replica may trail the leader's log and still
    ///        count as caught up in `shard_report::_pending_replicas`.
    ///
    /// A placement driver promotes a learner only once it is no longer
    /// pending, so this is "close enough to vote without stalling commits".
    /// A small positive lag rather than zero: under a steady write load a
    /// replica is always a heartbeat's worth of entries behind, and a zero
    /// lag would keep every learner pending forever.
    std::uint64_t replica_catch_up_lag{64};

    // ── transactions (.kiro/specs/multi-raft-transactions/) ──────────────────
    //
    // Read only on a host whose state machine is a
    // `transactional_state_machine`; an unwrapped host ignores both.

    /// @brief The options a transaction gets when it names none
    ///        (Requirement 10.3).
    txn_options txn_defaults{};

    /// @brief How often a shard leader looks for intents past their TTL and
    ///        resolves them, and for finished records to clean up (task 7).
    ///
    /// No intent outlives its TTL plus two of these while its primary shard
    /// is reachable (Requirement 4.6): one interval until the resolver next
    /// looks, and one for the resolve itself to commit.
    std::chrono::milliseconds resolver_interval{std::chrono::seconds{1}};

    /// @brief How long a shard leader keeps a finished transaction's record
    ///        and settled entries before proposing their cleanup
    ///        (Requirement 4.7).
    ///
    /// Counted from when this leader first saw the transaction finished, so
    /// a new leader starts the count again: retention can run long after a
    /// leader change, never short. It must comfortably exceed the longest
    /// transaction timeout. A record is what turns a prepare or commit
    /// retried after the transaction finished into a no-op, and once it is
    /// gone such a retry is answered as if the transaction were unknown.
    std::chrono::milliseconds txn_record_retention{std::chrono::minutes{10}};

    /// @brief How long a version stays readable after it is overwritten,
    ///        under `mvcc::on` (Requirement 8.6).
    ///
    /// The safe point is the oracle timestamp this host took at least this
    /// long ago: the oracle is a counter, not a clock, so each host samples
    /// it once per resolver pass and remembers when. Versions older than the
    /// newest one at or below the safe point are collected, and a snapshot
    /// read or transaction that started below it fails with
    /// `snapshot_too_old`. It must comfortably exceed the longest snapshot
    /// transaction. A host that has run for less than this collects nothing.
    std::chrono::milliseconds txn_gc_lifetime{std::chrono::minutes{10}};

    /// @brief The least time between two `gc` entries a shard leader
    ///        proposes for one shard, under `mvcc::on`.
    std::chrono::milliseconds txn_gc_interval{std::chrono::minutes{1}};

    /// @brief The old-version bytes one shard may hold before its leader
    ///        collects early, under `mvcc::on`; zero never collects early.
    ///
    /// Every write adds a version, and `txn_gc_lifetime` keeps each one for
    /// ten minutes by default whatever it costs: a shard of hot keys holds
    /// every write of the last ten minutes. A shard whose state machine
    /// reports `version_bytes()` above this budget gets a `gc` up to the
    /// oracle sample `txn_gc_pressure_lifetime` old instead, held below the
    /// start of every transaction that holds an intent on the shard. The
    /// leader reports the bytes as `kythira.multiraft.txn.gc.version_bytes`
    /// on every pass. A state machine without `version_bytes()` never
    /// collects early.
    std::size_t txn_gc_version_budget_bytes{std::size_t{256} << 20};

    /// @brief How long a version stays readable after it is overwritten on a
    ///        shard over `txn_gc_version_budget_bytes`.
    ///
    /// The floor that keeps a running transaction's snapshot: it must
    /// exceed the longest transaction timeout, as `txn_gc_lifetime` must.
    /// A transaction older than this that holds nothing on the shard yet,
    /// such as a `WATCH` left open, fails with `snapshot_too_old` there,
    /// where it would otherwise have lasted `txn_gc_lifetime`. Ignored when
    /// it is not shorter than `txn_gc_lifetime`.
    std::chrono::milliseconds txn_gc_pressure_lifetime{std::chrono::minutes{1}};

    /// @brief The least time between two early `gc` entries for one shard.
    ///        Each entry walks the shard's keys on every replica.
    std::chrono::milliseconds txn_gc_pressure_interval{std::chrono::seconds{5}};

    /// @brief The most transactions one resolver pass resolves per group,
    ///        and the most records one cleanup entry drops.
    ///
    /// Bounds the work a backlog can put on one pass; the rest wait for the
    /// next interval.
    std::size_t resolver_batch{64};

    /// @brief The transaction clock, in milliseconds: what stamps TTL
    ///        deadlines and the resolver's `now_ms`.
    ///
    /// Unset means `std::chrono::system_clock`. Every party that stamps or
    /// compares a deadline (each host's resolver, and the coordinator through
    /// its client's `now_ms()`) must read the same clock, or one host's
    /// "expired" is another's "fresh"; `multi_raft::txn_now_ms()` is the
    /// accessor clients use.
    std::function<std::uint64_t()> txn_clock_ms{};

    // ── timestamp oracle (multi-raft-transactions tier 2, Requirement 7) ────

    /// @brief The id of the group that replicates the timestamp oracle's
    ///        high-water mark, or none.
    ///
    /// The group is created with `multi_raft::create_oracle_group()` on every
    /// host that holds a replica of it. It owns no keys: it never enters the
    /// routing map, and split, merge, the policy, placement reports and
    /// operators all pass it over. The id must not collide with any shard's,
    /// which `allocate_group_ids` must also respect. Needs a
    /// `transactional_state_machine`.
    std::optional<GroupId> oracle_group{};

    /// @brief How many timestamps the oracle's leader reserves per Raft
    ///        entry (Requirement 7.3).
    std::uint64_t oracle_window{10'000};

    /// @brief A deployment's own oracle (Requirement 7.6).
    ///
    /// When set, `multi_raft::allocate_timestamps` calls it instead of the
    /// in-host oracle group, as `allocate_shard_ids` replaces a static
    /// allocator. It returns at least `n` consecutive non-zero timestamps
    /// and throws when it cannot.
    std::function<timestamp_range(std::size_t)> allocate_timestamps{};
};

// ─────────────────────────────────────────────────────────────────────────────
// The host
// ─────────────────────────────────────────────────────────────────────────────

/// @brief Owns many Raft groups in one process.
///
/// Not copyable and not movable: every group's transport view holds a pointer
/// to this object's shared client and demultiplexer, so its address is part of
/// the running state.
///
/// @tparam Types   A bundle satisfying `raft_types`, describing the *shared*
///                 transport and the per-group components.
/// @tparam Key     The routing key. Must satisfy `shard_key`.
/// @tparam GroupId Must satisfy `raft_group_id`.
template<raft_types Types, shard_key Key, raft_group_id GroupId = std::uint64_t> class multi_raft {
public:
    /// @name Type aliases
    /// @{
    using types = Types;
    using key_type = Key;
    using group_id_type = GroupId;
    using node_id_type = typename Types::node_id_type;
    using term_id_type = typename Types::term_id_type;
    using log_index_type = typename Types::log_index_type;
    using log_entry_type = typename Types::log_entry_type;
    using future_type = typename Types::future_type;
    using state_machine_type = typename Types::state_machine_type;

    using shared_client_type = typename Types::network_client_type;
    using shared_server_type = typename Types::network_server_type;

    using messages_type =
        group_rpc_messages<node_id_type, term_id_type, log_index_type, log_entry_type, GroupId>;
    using demux_type = multi_group_network_server<shared_server_type, GroupId, messages_type>;
    using group_types = group_scoped_types<Types, GroupId, demux_type>;
    using group_node_type = node<group_types>;

    /// @brief Whether this host's transport can batch AppendEntries at all
    ///        (`.kiro/specs/multi-raft-message-batching/` Requirement 1.2).
    static constexpr bool k_transport_batches =
        append_entries_batching_client<shared_client_type, messages_type> &&
        network_server_with_append_entries_batch<shared_server_type, node_id_type>;
    using batcher_type = append_entries_batcher<shared_client_type, messages_type>;

    using descriptor_type = shard_descriptor<GroupId, Key, node_id_type>;
    using shard_map_type = shard_map<GroupId, Key, node_id_type>;
    using config_type = multi_raft_config<Types, Key, GroupId>;
    using tombstone_set_type = tombstone_set<GroupId>;
    using shard_report_type = shard_report<GroupId, Key, node_id_type>;
    using shard_operation_type = shard_operation<GroupId, Key, node_id_type>;
    using node_report_type = node_report<node_id_type>;
    /// @}

    explicit multi_raft(config_type cfg);
    ~multi_raft();

    multi_raft(const multi_raft&) = delete;
    auto operator=(const multi_raft&) -> multi_raft& = delete;
    multi_raft(multi_raft&&) = delete;
    auto operator=(multi_raft&&) -> multi_raft& = delete;

    /// @name Lifecycle
    /// @{

    /// @brief Start the shared server and every registered group.
    auto start() -> void;

    /// @brief Stop every group, drain the executor, and stop the shared server.
    ///
    /// Synchronous: when it returns there is no joinable thread left and no
    /// group callback is executing. A stop/start/stop sequence is supported,
    /// mirroring the regression `node::stop()` itself guards against.
    ///
    /// Safe against a `tick()` already in flight on another thread: the tick
    /// holds the executor alive for its own duration and then finds it
    /// stopped. It is still the caller's job not to *start* a tick after
    /// `stop()` and expect it to drive anything.
    auto stop() -> void;

    [[nodiscard]] auto is_running() const -> bool;

    /// @brief This host's node identifier, shared by every group's replica.
    [[nodiscard]] auto node_id() const -> const node_id_type&;
    /// @}

    /// @name Group registry
    /// @{

    /// @brief Create a local replica of `descriptor`'s group.
    ///
    /// The replica is assigned a stripe, given a group-scoped store and
    /// transport view, registered with the demultiplexer, and — if the host is
    /// already running — started.
    ///
    /// @throws unknown_shard_exception if the group already exists locally.
    auto create_group(const descriptor_type& descriptor) -> void;

    /// @brief Create a group from its id and voter set, with an unbounded range.
    ///
    /// The bootstrap shape: one group owning `(-inf, +inf)`.
    auto create_group(const GroupId& group, const std::vector<node_id_type>& voters) -> void;

    /// @brief Create a local replica whose store is seeded before the node opens it.
    ///
    /// Split apply needs this: a child begins life at the parent's apply index
    /// with an EMPTY log and a synthetic snapshot that *is* its share of the
    /// parent's state, and `node::start()` reads that snapshot during
    /// `initialize_from_storage()`. Seeding after construction would be too
    /// late.
    auto create_group(const descriptor_type& descriptor,
                      const std::function<void(typename Types::persistence_engine_type&)>& seed)
        -> void;

    /// @brief Tear down a local replica.
    ///
    /// Unregisters the group from the demultiplexer first so no new work can
    /// arrive, drains its stripe, then stops and destroys the node. Teardown
    /// never runs on the destroyed group's own stripe — that stripe is
    /// executing the group.
    ///
    /// @param reason Recorded in the tombstone set, so a stale peer's messages
    ///               for this group are dropped rather than re-creating it.
    auto destroy_group(const GroupId& group, tombstone_reason reason) -> bool;

    [[nodiscard]] auto has_group(const GroupId& group) const -> bool;

    /// @brief Whether this node hosts `group` or is listed as one of its
    /// replicas in the local routing map, so a message for it may create one.
    ///
    /// The same membership test the lazy-creation path applies, without its
    /// side effects: no external lookup, no replica created. A tombstoned group
    /// is never a member. Meant for admission checks below the host, such as
    /// the libcoap transport's per-group OSCORE `hosts_group`, which must
    /// refuse to derive keys for a group this node will never run.
    [[nodiscard]] auto is_member_of(const GroupId& group) const -> bool;
    [[nodiscard]] auto group_count() const -> std::size_t;
    [[nodiscard]] auto group_ids() const -> std::vector<GroupId>;

    /// @brief The group's `node`, or `nullptr`. For tests and host-internal use.
    [[nodiscard]] auto group_node(const GroupId& group) -> group_node_type*;

    /// @brief Call `f(state_machine, descriptor)` under the group's node
    ///        lock, holding the group alive for the call; empty if this host
    ///        has no live replica of `group`.
    ///
    /// Unlike `group_node(group)->with_state_machine(...)`, a merge that
    /// destroys the group concurrently cannot free it during the call. The
    /// descriptor is the replica's own, read under the same lock the apply
    /// path narrows it under, so it always matches the state `f` sees.
    template<typename F>
    auto with_group_state_machine(const GroupId& group, F&& f) -> std::optional<
        std::invoke_result_t<F&, typename Types::state_machine_type&, const descriptor_type&>> {
        auto g = find_group(group);
        if (!g || g->_destroyed.load(std::memory_order_acquire)) {
            return std::nullopt;
        }
        return g->_node->with_state_machine(
            [&](typename Types::state_machine_type& sm)
                -> std::optional<std::invoke_result_t<F&, typename Types::state_machine_type&,
                                                      const descriptor_type&>> {
                if (g->_destroyed.load(std::memory_order_acquire)) {
                    return std::nullopt;
                }
                return f(sm, g->_descriptor);
            });
    }

    /// @brief `with_group_state_machine`, but only on a replica that has
    ///        caught up with its group (`node::with_current_state_machine`):
    ///        empty as well when this host's replica of `group` is a leader
    ///        that has not applied an entry of its term yet, or a follower
    ///        or learner that has not been caught up since it started (or
    ///        not within `max_staleness`, when one is given).
    ///
    /// For reads that answer "no such thing" from what the replica holds: a
    /// learner still being sent its snapshot would answer that for
    /// everything its group created.
    template<typename F>
    auto with_current_group_state_machine(
        const GroupId& group, F&& f,
        std::optional<std::chrono::steady_clock::duration> max_staleness = std::nullopt)
        -> std::optional<
            std::invoke_result_t<F&, typename Types::state_machine_type&, const descriptor_type&>> {
        using result =
            std::invoke_result_t<F&, typename Types::state_machine_type&, const descriptor_type&>;
        auto g = find_group(group);
        if (!g || g->_destroyed.load(std::memory_order_acquire)) {
            return std::nullopt;
        }
        auto out = g->_node->with_current_state_machine(
            [&](typename Types::state_machine_type& sm) -> std::optional<result> {
                if (g->_destroyed.load(std::memory_order_acquire)) {
                    return std::nullopt;
                }
                return f(sm, g->_descriptor);
            },
            max_staleness);
        if (!out) {
            return std::nullopt;
        }
        return std::move(*out);
    }
    /// @}

    /// @name Client surface (Requirement 16)
    /// @{

    /// @brief Route `command` by `key` and submit it to the owning shard.
    ///
    /// Resolves the key against the local routing map, checks the resolved
    /// shard's epoch against the local replica's, and submits. The retry loop
    /// handles the two failures a *host* can repair without leaving the
    /// process: a stale routing row (repaired from the local groups'
    /// authoritative descriptors, then retried) and a shard frozen mid-merge
    /// (backed off, then retried).
    ///
    /// **It does not forward to another node.** Kythira's transport carries no
    /// client-command RPC — commands reach a node through whatever the
    /// application already speaks — so a request whose local replica is not
    /// the leader fails with `shard_not_leader_exception` carrying the hint,
    /// and the caller does the hop. That is MicroRaft's contract, surfaced at
    /// the boundary that can actually honour it.
    ///
    /// @throws unrouted_key_exception       no shard owns the key
    /// @throws unknown_shard_exception      no local replica of the owning shard
    /// @throws shard_not_leader_exception   local replica is not the leader
    /// @throws cross_shard_command_exception  the command's own key is elsewhere
    auto submit_command(const Key& key, const std::vector<std::byte>& command,
                        std::chrono::milliseconds timeout) -> future_type;

    /// @brief Submit to a named shard at a named epoch.
    ///
    /// The form a client uses once it holds a descriptor: no key lookup, and
    /// the epoch is checked rather than derived, so a request computed against
    /// a routing table that has since moved is rejected instead of served.
    auto submit_command(const GroupId& group, shard_epoch expected_epoch,
                        const std::vector<std::byte>& command, std::chrono::milliseconds timeout)
        -> future_type;

    /// @brief Submit using the configured partitioner to derive the key.
    ///
    /// @throws std::logic_error if no partitioner is configured.
    auto submit_command(const std::vector<std::byte>& command, std::chrono::milliseconds timeout)
        -> future_type;

    /// @brief Submit an ordinary command that names several keys to the
    ///        shard owning all of them.
    ///
    /// Routes by `keys.front()` and checks every key against the local
    /// replica's own range, as `submit_txn` does: a key elsewhere means the
    /// caller planned against a routing table that has since moved (a split
    /// between routing and submission), so the request is refused with
    /// `shard_epoch_mismatch_exception` carrying the descriptors now covering
    /// the stray keys, and the caller re-plans. The command is submitted as
    /// `submit_command` submits it (enveloped on a transactional state
    /// machine). The configured partitioner's key must be one of `keys`.
    /// @throws std::invalid_argument (via the future) if `keys` is empty.
    auto submit_multi_key_command(const std::vector<Key>& keys,
                                  const std::vector<std::byte>& command,
                                  std::chrono::milliseconds timeout) -> future_type;

    /// @brief Submit a transaction envelope to the shard owning every key in
    ///        `keys` (multi-raft-transactions task 5).
    ///
    /// The multi-key form of `submit_command`, for the coordinator's prepare,
    /// commit, abort and resolve ops. It resolves `keys.front()`, then checks
    /// *every* key against the local replica's own range: a key outside it
    /// means the coordinator partitioned against a routing table that has
    /// since moved, so the request is refused with
    /// `shard_epoch_mismatch_exception` carrying the descriptors now covering
    /// those keys, and the coordinator re-partitions (Requirement 3.5). The
    /// stale-row repair, the merge-freeze backoff and the not-leader hint are
    /// `submit_command`'s, unchanged.
    ///
    /// @param envelope An encoded `txn_envelope<Key>`, submitted as is.
    /// @return (via the future) the encoded `txn_result<Key>`; decoding and
    ///         acting on it is the coordinator's job.
    /// @throws std::invalid_argument (via the future) if `keys` is empty.
    auto submit_txn(const std::vector<Key>& keys, const std::vector<std::byte>& envelope,
                    std::chrono::milliseconds timeout) -> future_type
    requires is_transactional_state_machine_v<typename Types::state_machine_type>;

    /// @name Leader-side resolver (multi-raft-transactions task 7)
    /// @{

    /// @brief Sends a transaction op to whichever host leads the shard owning
    ///        `keys`, and returns its encoded `txn_result`. Blocking; may
    ///        throw.
    using txn_forwarder = std::function<std::vector<std::byte>(
        const std::vector<Key>& keys, const std::vector<std::byte>& envelope,
        std::chrono::milliseconds timeout)>;

    /// @brief How the resolver reaches a primary shard this host does not
    ///        lead.
    ///
    /// The resolver asks the primary's shard for a transaction's fate with a
    /// `check_and_resolve` entry. When this host leads that shard too, it
    /// proposes the entry itself; otherwise it hands it to the forwarder,
    /// which is the deployment's own client (in process,
    /// `multi_raft_txn_client::send`). With no forwarder, such intents wait
    /// until the primary's leader moves here or a reader resolves them, and
    /// each attempt is counted as `unreachable`.
    auto set_txn_forwarder(txn_forwarder forwarder) -> void;

    /// @brief How the resolver reaches a primary in another host.
    ///
    /// A transaction may span this host and another one on the same nodes
    /// (the Redis keyspace migration moves a key from one key space's host
    /// to the other's in one transaction). An intent here may then name a
    /// primary that lives in the other host: `is_foreign` says which keys
    /// those are, and the resolver sends its check of such a primary
    /// through `send` instead of routing it here, where it would never be
    /// found. Unset (the default): every key is this host's.
    auto set_foreign_txn(std::function<bool(const Key&)> is_foreign, txn_forwarder send) -> void;

    /// @brief Where a plain write under `mvcc::on` gets its commit
    ///        timestamp when this host cannot serve one.
    using timestamp_forwarder =
        std::function<timestamp_range(std::size_t n, std::chrono::milliseconds timeout)>;

    /// @brief How a plain write reaches the oracle from a host that does not
    ///        lead the oracle group.
    ///
    /// Under `mvcc::on` every plain write needs a commit timestamp. With an
    /// `allocate_timestamps` hook, or on the host leading the oracle group,
    /// the host takes it itself; elsewhere it asks the forwarder, which is
    /// the deployment's own client (in process,
    /// `multi_raft_txn_client::allocate_timestamps`). With no forwarder such
    /// a write fails with `shard_not_leader_exception` naming the oracle
    /// group's leader.
    auto set_timestamp_forwarder(timestamp_forwarder forwarder) -> void;

    /// @brief The transaction clock (`multi_raft_config::txn_clock_ms`).
    [[nodiscard]] auto txn_now_ms() const -> std::uint64_t;

    /// @brief What the resolver has done since `start()`, for tests and
    ///        operators. Each count is also a metric.
    struct txn_resolver_counts {
        /// Resolver passes run.
        std::uint64_t _passes{0};
        /// Expired intents whose primary had committed, rolled forward here.
        std::uint64_t _committed{0};
        /// Expired intents whose primary had aborted (or was aborted by this
        /// resolve), removed here.
        std::uint64_t _aborted{0};
        /// Expired intents whose primary is still pending: a live
        /// coordinator heartbeating it.
        std::uint64_t _pending{0};
        /// Resolves that could not reach the primary's leader.
        std::uint64_t _unreachable{0};
        /// Records and settled entries dropped by cleanup entries.
        std::uint64_t _cleaned{0};
    };
    [[nodiscard]] auto txn_resolver_stats() const -> txn_resolver_counts;
    /// @}

    /// @name Timestamp oracle (multi-raft-transactions task 10)
    /// @{

    /// @brief Create this host's replica of the oracle group.
    ///
    /// @throws std::logic_error if `multi_raft_config::oracle_group` is
    ///         unset.
    auto create_oracle_group(const std::vector<node_id_type>& voters) -> void
    requires is_transactional_state_machine_v<typename Types::state_machine_type>;

    /// @brief Whether `group` is the configured oracle group.
    [[nodiscard]] auto is_oracle_group(const GroupId& group) const -> bool;

    /// @brief `n` timestamps from the configured oracle: the
    ///        `allocate_timestamps` hook when set, else the in-host oracle
    ///        group, which only the host leading it can serve (others fail
    ///        with `shard_not_leader_exception` and the leader hint).
    ///
    /// Blocks for its batch; the future is ready on return.
    auto allocate_timestamps(std::size_t n, std::chrono::milliseconds timeout)
        -> future_default<timestamp_range>;

    /// @brief The in-host oracle's counters; zero with no oracle group.
    [[nodiscard]] auto oracle_stats() const -> timestamp_oracle_counts;
    /// @}

    /// @brief Linearisable read against the shard owning `key`.
    auto read_state(const Key& key, std::chrono::milliseconds timeout) -> future_type;

    /// @brief Linearisable read barrier on the shard owning `key`: routed and
    ///        counted as `read_state`, but it resolves with an empty buffer
    ///        once the replica here has applied everything committed before
    ///        the call (`node::read_barrier`), without copying the group's
    ///        state. The caller reads through `with_group_state_machine`.
    auto read_barrier(const Key& key, std::chrono::milliseconds timeout) -> future_type;

    /// @brief Resolve `key` to a descriptor without submitting anything.
    [[nodiscard]] auto resolve(const Key& key) const -> std::optional<descriptor_type>;
    /// @brief Resolve a shard-map position (a range bound, a split key) to
    /// its descriptor. The same as `resolve` unless `routing_key` is set.
    [[nodiscard]] auto resolve_position(const Key& position) const
        -> std::optional<descriptor_type>;
    /// @brief `key`'s shard-map position (`multi_raft_config::routing_key`).
    [[nodiscard]] auto position_of(const Key& key) const -> Key {
        return _cfg.routing_key ? _cfg.routing_key(key) : key;
    }
    /// @}

    /// @name Split (Requirement 11, design §5.3 and §5.4)
    /// @{

    /// @brief Propose a split of `group` at `at_keys`. Leader-only.
    ///
    /// Runs design §5.3's sequence: gate, then candidate keys minus the state
    /// machine's vetoes, then a fallback to `suggest_split_keys`, then the id
    /// allocation, then the derived children, then the proposal.
    ///
    /// The returned future resolves when the split entry has been committed and
    /// applied on this replica.
    ///
    /// @param at_keys Empty means "you choose": the state machine's suggestions
    ///                are used, which is how a policy that says "split, I don't
    ///                care where" is served.
    ///
    /// @throws (via the future)
    ///   `shard_busy_exception`             the shard is not `stable`
    ///   `shard_not_leader_exception`       this replica does not lead it
    ///   `split_key_out_of_range_exception` a named key is outside the range
    ///   `no_valid_split_key_exception`     every candidate was vetoed and the
    ///                                      state machine suggested none
    ///   `std::runtime_error`               the id authority was unavailable
    auto split_shard(const GroupId& group, std::vector<Key> at_keys,
                     std::chrono::milliseconds timeout) -> future_type;

    /// @brief Split with explicit operator control (design §6.2).
    auto split_shard(const GroupId& group, std::vector<Key> at_keys, split_options options,
                     std::chrono::milliseconds timeout) -> future_type;

    /// @brief Pre-split an EMPTY shard at `boundaries`.
    ///
    /// For the bulk-load case TiKV RFC 0082 names: "in the very beginning,
    /// writes will only happen in a single region, the problem can be solved by
    /// pre-split + scatter". Refused on a non-empty shard, deliberately —
    /// otherwise it becomes a second, weaker `split_shard` that skips the
    /// state machine's veto.
    auto pre_split(const GroupId& group, std::vector<Key> boundaries,
                   std::chrono::milliseconds timeout) -> future_type;

    /// @brief Remove a shard from the automatic channels.
    ///
    /// Freezing blocks the policy, the state-machine hints and the placement
    /// driver — but NOT explicit admin commands. Freezing an operator out of
    /// their own escape hatch would be a bad joke at 3 a.m.
    auto freeze_shard(const GroupId& group) -> bool;
    auto thaw_shard(const GroupId& group) -> bool;

    /// @brief The global kill switch for the automatic channels.
    auto set_automatic_split_merge_enabled(bool enabled) -> void;
    [[nodiscard]] auto automatic_split_merge_enabled() const -> bool;

    /// @brief Ask the arbiter whether an operation would be admitted, without
    /// starting one. Diagnostic; the real gates run inside the operations.
    [[nodiscard]] auto would_admit(const GroupId& group, signal_channel channel) const
        -> arbiter_decision<GroupId>;

    /// @brief Statistics for one shard, as a policy would see them.
    [[nodiscard]] auto stats_for(const GroupId& group) const
        -> std::optional<shard_stats<GroupId, Key, node_id_type>>;

    /// @brief What channel (c′)'s sampler is doing for one shard.
    ///
    /// Diagnostic, and not a luxury: "no load split happened" is the same
    /// observable outcome for a cold shard, a shard mid-window, a shard whose
    /// spike ended early, and a shard backed off after a single-hot-key
    /// verdict. Only the last is something an operator can act on.
    [[nodiscard]] auto load_sampler_state_of(const GroupId& group) const
        -> std::optional<load_sampler_state>;

    /// @brief The sampler's counters for one shard: windows started, spikes
    ///        abandoned, single-hot-key verdicts, proposals.
    [[nodiscard]] auto load_sampler_counters(const GroupId& group) const
        -> std::optional<std::array<std::uint64_t, 4>>;

    /// @brief How many operations the arbiter has refused, by gate.
    [[nodiscard]] auto rejection_count(arbiter_gate gate) const -> std::uint64_t;

    /// @brief How many merges a policy has vetoed, and by which policy.
    ///
    /// Separately counted from the other refusals because under the composite's
    /// unanimity rule a single member can hold every merge in the cluster
    /// hostage, and the first question an operator asks is *which one*. An
    /// empty key is the unattributed case.
    [[nodiscard]] auto merge_veto_count(const std::string& policy) const -> std::uint64_t;
    [[nodiscard]] auto merge_veto_count() const -> std::uint64_t;

    /// @brief How many operations are in flight across every local shard.
    [[nodiscard]] auto operations_in_flight() const -> std::size_t;

    /// @name Placement driver, channel (d) (Requirement 14, design §7)
    /// @{

    /// @brief Send one batched heartbeat now and act on what comes back.
    ///
    /// Returns the number of operators received. Safe to call from any thread;
    /// `tick()` also calls it on the configured cadence.
    auto heartbeat() -> std::size_t;

    /// @brief One report per shard this host currently **leads**.
    ///
    /// Leader-only, following TiKV. A follower's view of size and load is the
    /// leader's view delayed, so N-1 copies of a stale report would cost
    /// bandwidth to tell the driver nothing it does not already know.
    [[nodiscard]] auto build_shard_reports() const -> std::vector<shard_report_type>;
    /// Copies each local leader's Raft membership into its descriptor.
    auto sync_leader_membership() -> void;

    /// @brief This machine's own report: capacity, counts, rates, labels.
    [[nodiscard]] auto build_node_report() const -> node_report_type;

    /// @brief Act on one operator, or decline it with a counted reason.
    ///
    /// Every rejection here is a **normal** outcome, not an error: the driver
    /// computed the operator from a report that is at most one heartbeat old,
    /// and one heartbeat is exactly how out of date it is allowed to be. The
    /// driver reissues if it still wants the operator, so nothing needs undoing
    /// and nothing needs queueing.
    auto apply_operator(const shard_operation_type& op) -> operator_outcome;

    /// @brief Move `group`'s leadership to `to`. Requires a TimeoutNow-capable
    ///        transport; see `network_client_with_timeout_now`.
    auto transfer_leadership(const GroupId& group, const node_id_type& to,
                             std::chrono::milliseconds timeout) -> future_type;

    /// @brief Hand `group`'s leadership to some *other* voter.
    ///
    /// The point of a scatter is that the children of a split must not all lead
    /// from the machine that was already the hotspot. The target is chosen
    /// round-robin over the descriptor's voters, from purely local information
    /// — this host knows which groups *it* leads and nothing about anyone
    /// else's leader count, so anything more informed would be a guess dressed
    /// up as a measurement. The placement driver's `transfer_leader` operator
    /// is the informed version; this is the version that works with no control
    /// plane at all.
    auto scatter(const GroupId& group, std::chrono::milliseconds timeout) -> future_type;

    [[nodiscard]] auto heartbeat_count() const -> std::uint64_t;
    [[nodiscard]] auto received_operator_count() const -> std::uint64_t;
    [[nodiscard]] auto accepted_operator_count() const -> std::uint64_t;
    [[nodiscard]] auto skipped_operator_count() const -> std::uint64_t;
    /// @brief How many operators were skipped for one specific reason.
    [[nodiscard]] auto skipped_operator_count(skipped_operator_reason reason) const
        -> std::uint64_t;

    /// @brief How many id allocations carried placement suggestions this host
    ///        could not apply (`shard.allocation.suggestion_ignored`).
    [[nodiscard]] auto suggestion_ignored_count() const -> std::uint64_t;
    /// @}

    /// @brief Called on every role, term or membership transition.
    ///
    /// MicroRaft's `RaftNodeReportListener`, and the reason it is a push rather
    /// than a poll: an operator watching a thousand groups cannot poll them.
    auto set_report_listener(
        std::function<void(const group_report<GroupId, node_id_type>&)> listener) -> void;

    /// @brief The shard's current operation state, or `nullopt` if not local.
    [[nodiscard]] auto operation_state(const GroupId& group) const
        -> std::optional<shard_operation_state>;

    /// @brief How many splits this node has applied. Test and diagnostic use.
    [[nodiscard]] auto applied_split_count() const -> std::uint64_t;

    /// @brief Merge `source` into `target`. Proposed by the source's leader.
    ///
    /// Runs design §5.5's protocol. This host must lead the source; the target
    /// side is driven by whichever host leads the target, which learns of the
    /// merge by applying the `merge_prepare` entry on its own local source
    /// replica. That works because merge **requires colocated replicas**, so
    /// the machine leading the target necessarily holds one — one fewer channel
    /// than design §5.5's out-of-band notification, and one fewer way for the
    /// two sides to disagree.
    ///
    /// The returned future resolves when `merge_prepare` has been committed and
    /// applied on this replica — that is, when the source is frozen and the
    /// merge is under way. It does **not** wait for the target to commit;
    /// `merge_state()` reports that.
    ///
    /// @throws (via the future)
    ///   `shard_not_adjacent_exception`        the ranges do not touch
    ///   `shard_alignment_required_exception`  the replica sets are not colocated
    ///   `shard_busy_exception`                either shard is not `stable`
    ///   `shard_epoch_mismatch_exception`      either descriptor has moved
    ///   `shard_not_leader_exception`          this replica does not lead the source
    auto merge_shards(const GroupId& source, const GroupId& target,
                      std::chrono::milliseconds timeout) -> future_type;

    /// @brief Merge with explicit control (design §6.2): the channel it is
    ///        arbitrated as, and whether to wait for alignment.
    ///
    /// With `_auto_align`, a merge refused only because the replica sets are
    /// not colocated asks the placement driver to align them and resolves
    /// when the merge is finally proposed and its `merge_prepare` applied, or
    /// fails once `_align_timeout` passes. An admin merge waiting for
    /// alignment holds both shards against the automatic channels for the
    /// whole wait (Requirement 17.3).
    auto merge_shards(const GroupId& source, const GroupId& target, merge_options options,
                      std::chrono::milliseconds timeout) -> future_type;

    /// @brief How many `_auto_align` merges are waiting for colocation.
    [[nodiscard]] auto pending_alignment_count() const -> std::size_t;

    /// @brief Abandon a merge this host's source leader started.
    ///
    /// Asks the target to record `merge_abandoned` in its own log; once that is
    /// committed, the source proposes `merge_rollback` and resumes serving. The
    /// target refuses if `merge_commit` is already proposed — commit always
    /// wins, because both decisions are made by the same single log.
    auto abandon_merge(const GroupId& source, std::chrono::milliseconds timeout) -> future_type;

    /// @brief How many merges this node has applied on a target. Diagnostic.
    [[nodiscard]] auto applied_merge_count() const -> std::uint64_t;

    /// @brief How many merges this node has rolled back. Diagnostic.
    [[nodiscard]] auto rolled_back_merge_count() const -> std::uint64_t;

    /// @brief How many times a frozen source has been reported stalled.
    ///
    /// Each report is also emitted as `kythira.multiraft.merge.stalled{group,
    /// target}`; this is the same count, for a caller without a metrics sink.
    [[nodiscard]] auto stalled_merge_report_count() const -> std::uint64_t;

    /// @brief The target a frozen source is merging into, if it is frozen.
    [[nodiscard]] auto merge_target_of(const GroupId& source) const -> std::optional<GroupId>;

    /// @brief Re-apply a committed administration entry, as a crash-recovery
    /// replay does.
    ///
    /// Administration entries are idempotent by contract — that is what makes
    /// split apply's "children first, then the parent" ordering safe without a
    /// store that spans groups — and this is how that contract is exercised
    /// without corrupting a log to reach it. Returns `false` if the group is
    /// not local or the entry is not an administration entry.
    auto replay_admin_entry(const GroupId& group, const log_entry_type& entry, log_index_type index)
        -> bool;
    /// @}

    /// @name Driving
    /// @{

    /// @brief Drive every ready group through the four phases.
    ///
    /// Ordering is TiKV's and matters: persist strictly before send (never
    /// advertise an append you have not durably taken), and apply strictly
    /// after send (a follower's copy is on the wire before the leader spends
    /// time in the state machine).
    auto tick() -> tick_report;

    /// @brief Ticks so far that took, or followed a gap of, half an election
    /// timeout or more (each one also logged as "Slow tick").
    [[nodiscard]] auto slow_tick_count() const -> std::uint64_t {
        return _slow_ticks.load(std::memory_order_relaxed);
    }

    /// @brief Queue work to run on `group`'s stripe during the next apply phase.
    ///
    /// The apply phase exists because `node<Types>` applies committed entries
    /// inline, on whichever thread drove the commit — so the host's own
    /// per-group work (admin-entry dispatch from Phase 6 onward, policy
    /// follow-ups) needs a place that is already ordered after the send phase.
    auto defer_to_apply_phase(const GroupId& group, std::function<void()> work) -> bool;

    /// How long a target waits for its `merge_commit` to apply before it
    /// proposes it again. A proposal outstanding that long was almost always
    /// lost to a leadership change; a duplicate is harmless either way.
    static constexpr std::chrono::seconds k_merge_commit_retry_after{5};
    /// @}

    /// @name Hibernation
    /// @{

    /// @brief Take a group out of hibernation. Returns `true` if it was hibernating.
    ///
    /// Wake conditions per Requirement 5.5: any client request, any inbound
    /// RPC, any configuration change, any placement-driver operator. The
    /// inbound-RPC case is wired through the demultiplexer's message observer.
    auto wake(const GroupId& group) -> bool;

    [[nodiscard]] auto is_hibernating(const GroupId& group) const -> bool;
    [[nodiscard]] auto hibernating_count() const -> std::size_t;
    /// @}

    /// @name Routing table and tombstones
    /// @{

    [[nodiscard]] auto shard_map_snapshot() const -> shard_map_type;

    /// @brief Merge descriptors learned from elsewhere into the local map.
    auto learn_descriptors(const std::vector<descriptor_type>& descriptors) -> bool;

    /// @brief Replace a local group's authoritative descriptor *and* publish it.
    ///
    /// The local replica of a group is the authority for that group's row; the
    /// routing map is a cache of it. Split and merge apply call this; nothing
    /// else should.
    auto update_descriptor(const GroupId& group, const descriptor_type& descriptor) -> bool;

    /// @brief Replace a local group's authoritative descriptor *without*
    /// publishing it to the routing map.
    ///
    /// The two halves are separate because split apply performs them at
    /// separate points: the descriptor rows are written durably in step E and
    /// the map is published in step G, with the parent frozen in between. A
    /// caller that publishes early advertises a range whose children are not
    /// durable yet.
    auto set_local_descriptor(const GroupId& group, const descriptor_type& descriptor) -> bool;

    /// @brief Publish a local group's descriptor into the routing map.
    auto publish_descriptor(const GroupId& group) -> bool;

    /// @brief Drop a routing row without touching the replica.
    ///
    /// Merge apply removes the source's row once the survivor owns its range.
    /// A row dropped while the replica is still local is repaired by the next
    /// resolution, which is what makes this safe to call out of order.
    auto forget_routing_row(const GroupId& group) -> bool;

    /// @brief The descriptor the local replica of `group` believes is current.
    [[nodiscard]] auto local_descriptor(const GroupId& group) const
        -> std::optional<descriptor_type>;

    /// @brief Repair the routing map from every local group's own descriptor.
    ///
    /// Returns `true` if anything changed. This is what the routing retry loop
    /// does after an epoch mismatch, and it is why a stale map costs one extra
    /// resolution rather than a control-plane query.
    auto refresh_map_from_local_groups() -> bool;

    /// @brief Commands and reads routed to `group` since it was created.
    [[nodiscard]] auto load_counters(const GroupId& group) const
        -> std::pair<std::uint64_t, std::uint64_t>;

    [[nodiscard]] auto is_tombstoned(const GroupId& group) const -> bool;

    /// @brief Drop tombstones older than the configured horizon.
    auto gc_tombstones(std::chrono::system_clock::time_point now) -> std::size_t;
    /// @}

    /// @name Observability
    /// @{

    /// @brief Messages dropped for a tombstoned or unplaceable group.
    [[nodiscard]] auto stale_group_message_count() const -> std::uint64_t;

    /// @brief Whether this host batches AppendEntries: enabled in its config
    ///        and supported by its transport.
    [[nodiscard]] auto batching_active() const -> bool { return _batcher != nullptr; }

    /// @brief The AppendEntries batcher, or null when `batching_active()` is
    ///        false. For metrics and tests.
    [[nodiscard]] auto batcher() const -> const batcher_type* { return _batcher.get(); }

    /// @brief Batching counters for a caller without a metrics sink; all zero
    ///        when `batching_active()` is false. The same figures go to the
    ///        host's metrics on every tick (see `batching_metrics_emitter`).
    struct batching_stats {
        std::uint64_t _batches_sent{0};
        std::uint64_t _members_sent{0};
        /// Batches refused (not implemented, or too large) whose members
        /// were resent alone.
        std::uint64_t _fallbacks{0};
        /// Destinations currently sent lone AppendEntries until their next
        /// probe.
        std::size_t _marked_destinations{0};
    };
    [[nodiscard]] auto batching_statistics() const -> batching_stats;

    [[nodiscard]] auto executor_stripe_count() const -> std::size_t;

    /// @brief Which stripe a group runs on. `npos` if the group is unknown.
    [[nodiscard]] auto stripe_of(const GroupId& group) const -> std::size_t;

    /// @brief Override the default unknown-group behaviour.
    ///
    /// The default is `lazy_replica_creation` (Requirement 12): tombstone check
    /// in the transport, then the local routing map, then one rate-limited
    /// external lookup, then a replica if and only if this node is a listed
    /// member. Replacing it replaces all of that.
    auto set_unknown_group_handler(std::function<unknown_group_action(const GroupId&)> handler)
        -> void;

    /// @brief How many replicas were created by the lazy path.
    [[nodiscard]] auto lazily_created_replica_count() const -> std::uint64_t;

    /// @brief How many external descriptor lookups the lazy path has made.
    ///
    /// The rate limit is the point: an unknown group id arriving at message
    /// rate must not become a control-plane query at message rate.
    [[nodiscard]] auto descriptor_lookup_count() const -> std::uint64_t;

    /// @brief Requirement 12's decision for a message with no local replica.
    ///
    /// This is the callback the transport installs; it is public because it is
    /// the whole of the lazy-creation policy and a caller replacing it wants to
    /// be able to delegate back to it.
    ///
    /// It does **not** consult the tombstone set: that check lives upstream in
    /// the transport, deliberately, so that a tombstoned group's message never
    /// reaches replica creation at all.
    auto handle_unknown_group(const GroupId& group) -> unknown_group_action;
    /// @}

private:
    /// @brief A live local group, other than `desc`'s own, whose range shares
    /// a key with `desc`'s; `nullopt` when none does. The oracle group owns
    /// no shard range and is never an answer.
    [[nodiscard]] auto local_group_overlapping(const descriptor_type& desc) const
        -> std::optional<GroupId>;

    /// @brief Everything the host owns about one group.
    ///
    /// Held by `shared_ptr` so that a tick phase already holding a reference is
    /// unaffected by a concurrent `destroy_group()` removing it from the
    /// registry. The node lives exactly as long as the `group_state` does and
    /// goes with the last reference: `destroy_group()` stops it and sets
    /// `_destroyed`, but never frees it out from under a holder.
    struct group_state {
        /// @param latency_windows Sub-windows in each latency digest's ring;
        ///        see `multi_raft_config::latency_window_count`.
        explicit group_state(std::size_t latency_windows = latency_digest::k_default_windows,
                             load_split_sampler_config sampler = {}, bucket_config buckets = {})
            : _load_sampler(sampler),
              _bucket_set(buckets._enabled ? std::make_unique<bucket_set<Key>>(
                                                 buckets, unbounded_shard_range<Key>(),
                                                 std::chrono::steady_clock::now())
                                           : nullptr),
              _read_latency(latency_windows),
              _apply_latency(latency_windows) {}

        /// @brief Stop the node before destroying it, on EVERY path.
        ///
        /// `node<Types>` has no destructor that joins its own threads — that is
        /// deliberate, `stop()` is the synchronous teardown — so destroying a
        /// node that was never stopped calls `std::terminate()` on a joinable
        /// thread. `destroy_group()` stops it explicitly, but `destroy_group()`
        /// is not the only thing that can drop the last reference: a deferred
        /// closure capturing this `shared_ptr` can outlive the registry entry,
        /// and then `~group_state` runs wherever that closure is finally
        /// destroyed. The merge path does exactly this, and the invariant
        /// property test found it as an abort during teardown.
        ///
        /// `node::stop()` is idempotent and handles the never-started case, so
        /// this costs nothing on the ordinary path.
        ~group_state() {
            if (_node) {
                _node->stop();
            }
        }

        group_state(const group_state&) = delete;
        auto operator=(const group_state&) -> group_state& = delete;

        GroupId _group_id{};
        std::size_t _stripe{0};
        /// Never reset while the `group_state` is alive. A tick snapshots the
        /// registry once and then posts each phase to the group's stripe
        /// separately, so a phase can land on a group *after* `destroy_group()`
        /// drained that stripe; resetting here turned that into a null
        /// dereference (`g._node->is_leader()`) in the send phase.
        std::unique_ptr<group_node_type> _node;
        descriptor_type _descriptor{};

        /// Set by `destroy_group()` and the merge path before they drain the
        /// stripe and stop the node. A tick phase that still holds this state
        /// checks it on the stripe and does nothing: the node is stopped, and
        /// driving a stopped node's election or replication timers would only
        /// put a dead replica's traffic back on the wire.
        std::atomic<bool> _destroyed{false};

        /// Wall-free idle clock: hibernation is a local scheduling decision and
        /// must not acquire a dependency on synchronised clocks.
        std::atomic<std::int64_t> _last_activity_ns{0};
        std::atomic<bool> _hibernating{false};
        /// When the group last went to sleep, and whether it led then. These
        /// pick which side of the liveness check applies; see
        /// `multi_raft_config::hibernation_check_interval`.
        std::atomic<std::int64_t> _hibernated_since_ns{0};
        std::atomic<bool> _hibernated_as_leader{false};

        mutable std::mutex _deferred_mutex;
        std::vector<std::function<void()>> _deferred;

        /// Load counters, read by the policy channel from Phase 9 onward.
        ///
        /// Cumulative. The *rates* below are derived from them on the policy
        /// tick, which is the only place with two observations and the interval
        /// between them.
        std::atomic<std::uint64_t> _reads{0};
        std::atomic<std::uint64_t> _writes{0};
        std::atomic<std::uint64_t> _read_bytes{0};
        std::atomic<std::uint64_t> _write_bytes{0};

        /// Rates as of the last policy tick, in per-second units. Published in
        /// `shard_stats` and used as the sampler's entry test — a cumulative
        /// count cannot be compared against a threshold expressed in QPS.
        std::atomic<double> _read_qps{0.0};
        std::atomic<double> _write_qps{0.0};
        std::atomic<double> _read_bytes_per_sec{0.0};
        std::atomic<double> _write_bytes_per_sec{0.0};

        /// Previous observation, for the rate derivation. Touched only on the
        /// policy tick, which runs on this group's stripe.
        std::uint64_t _prev_reads{0};
        std::uint64_t _prev_writes{0};
        std::uint64_t _prev_read_bytes{0};
        std::uint64_t _prev_write_bytes{0};
        std::chrono::steady_clock::time_point _rate_sampled_at{};

        /// @brief The load sampler and the hot keys it last produced.
        ///
        /// The sampler is not thread-safe by design — it holds a reservoir and
        /// a state machine, and a lock inside it would put one on the request
        /// path. The host takes `_sampler_mutex` around it instead, and only
        /// when sampling is configured on, so the disabled case never
        /// contends.
        mutable std::mutex _sampler_mutex;
        load_split_sampler<Key> _load_sampler;
        std::vector<hot_key_sample<Key>> _hot_keys;

        /// @brief Sub-shard load buckets (.kiro/specs/multi-raft-load-buckets/).
        ///
        /// Built once with the group when buckets are enabled, null otherwise,
        /// and never replaced: the routing path reads it through this plain
        /// pointer, so its only shared load is the set's own layout. Leaving
        /// and regaining leadership, a split and a merge all `reset()` it
        /// instead of building a new one.
        std::unique_ptr<bucket_set<Key>> _bucket_set;
        /// Whether this replica has built the set as leader and is counting
        /// into it. `stats_for` reports buckets only while it holds, so a
        /// follower's stale set is never mistaken for live load.
        std::atomic<bool> _buckets_led{false};
        /// Guards the fields below, which the apply path (split, merge) writes
        /// and the policy phase reads. Never held across a call into the node.
        mutable std::mutex _bucket_mutex;
        /// Boundaries handed down by a split parent or a merge (Requirements
        /// 4.2, 4.3), used once, the next time this replica builds its set.
        std::optional<std::vector<Key>> _inherited_boundaries;
        /// The range the set was last built for. A split narrows the parent's
        /// range and a merge widens the survivor's; a mismatch with the
        /// descriptor is how the policy phase notices and re-builds.
        shard_range<Key> _bucket_range{};
        std::chrono::steady_clock::time_point _buckets_refreshed_at{};

        /// @brief Latency percentiles over a bounded recent window (design
        ///        §6.1.4), rotated on the policy tick.
        ///
        /// Two digests of the same type and window, so `_p99_read_latency` and
        /// `_p99_apply_latency` cannot come to mean different things.
        ///
        /// By value: `latency_digest` owns atomics and is neither copyable nor
        /// movable, and `group_state` is built once with `make_shared` and only
        /// ever handed around by that pointer, so it never needs to be either.
        latency_digest _read_latency;
        latency_digest _apply_latency;

        /// @brief The arbiter's per-shard state (design §6.6).
        ///
        /// Only `stable` admits a new operation, so a conflicting split and
        /// merge are impossible by construction rather than by check-then-act.
        /// The full transition table and the remaining gates land with the
        /// arbiter in Phase 9; the state itself lives here from Phase 7 because
        /// split already needs it.
        std::atomic<shard_operation_state> _operation{shard_operation_state::stable};

        /// The channel whose operation holds `_operation`, meaningful only
        /// while it names an operation. Set by `admit` on the proposing
        /// replica and by apply on every replica, so a new leader inherits it.
        std::atomic<signal_channel> _holder{signal_channel::policy};

        /// Admin commands accepted against this shard and not yet resolved
        /// that do not themselves hold `_operation` — today, an `_auto_align`
        /// merge waiting for colocation, on both of its shards. Non-zero
        /// suspends the automatic channels (Requirement 17.3).
        std::atomic<std::uint32_t> _admin_holds{0};

        /// `arbiter_gate::capacity` refusals since this shard's last report.
        /// Exchanged to zero when the report is built, so each refusal reaches
        /// the placement driver exactly once.
        std::atomic<std::uint64_t> _capacity_refusals{0};

        /// Orders a write's admission against a split or merge claiming this
        /// shard. A write holds it shared from the moment it checks
        /// `_operation` until its entry is in the leader's log, and validates
        /// its epoch and range under it, after that check; `admit()` into
        /// `splitting` or `merging_source` holds it exclusively. So every
        /// write either reached the log before the split or merge could be
        /// proposed, and applies before its fence entry, or saw the claim and
        /// backed off. Without it, a write checked just before the claim could
        /// be appended just after the fence entry and apply to a shard that no
        /// longer owns its key: an acknowledged write, lost (found by the
        /// multi-raft-transactions bank workload, task 8).
        mutable std::shared_mutex _proposal_gate;

        // ── merge bookkeeping (design §5.5) ──────────────────────────────────
        //
        // Guarded by `_merge_mutex` rather than atomics: these move together,
        // and a half-updated merge record is exactly the state that lets a
        // frozen source resume while a target replica has already committed.
        mutable std::mutex _merge_mutex;
        /// Set on a frozen source: the target it is merging into.
        std::optional<GroupId> _merge_target;
        /// Set on a target that has accepted a merge: the source it is taking.
        std::optional<GroupId> _merge_source;
        /// The index `merge_prepare` was applied at on a frozen source.
        log_index_type _merge_prepare_index{0};
        /// The lowest index every source voter was known to hold at prepare.
        log_index_type _merge_min_index{0};
        /// Set once this target has proposed `merge_commit`: from then on it
        /// refuses to abandon. Commit always wins.
        bool _merge_commit_proposed{false};
        /// Set once this target has committed `merge_abandoned`: from then on
        /// it refuses to commit, and a new target leader replaying the entry
        /// inherits the refusal.
        bool _merge_abandoned{false};
        /// When the source was frozen, for the stall warning.
        std::chrono::steady_clock::time_point _merge_frozen_at{};
        /// Set on a frozen source: proposes this merge's `merge_commit` on the
        /// target, if this machine leads it. The policy tick calls it again
        /// while the source stays frozen, because the call made when the
        /// prepare applied is the only other one, and it can miss.
        std::function<void()> _merge_redrive;
        /// When this target last proposed `merge_commit`, so a proposal lost
        /// to a leadership change is retried rather than waited on forever.
        std::chrono::steady_clock::time_point _merge_commit_proposed_at{};

        // ── arbiter history (the anti-oscillation inputs) ────────────────────
        std::atomic<std::int64_t> _last_split_ns{0};
        std::atomic<std::int64_t> _last_merge_ns{0};
        std::atomic<std::int64_t> _leader_since_ns{0};
        /// Set by `freeze_shard`. Distinct from the operation state, because a
        /// frozen shard that starts an admin operation must return to FROZEN,
        /// not to stable.
        std::atomic<bool> _frozen{false};
    };

    using group_ptr = std::shared_ptr<group_state>;

    // ── internals ────────────────────────────────────────────────────────────

    [[nodiscard]] auto find_group(const GroupId& group) const -> group_ptr;
    [[nodiscard]] auto all_groups() const -> std::vector<group_ptr>;

    auto note_activity(const GroupId& group) -> void;
    auto note_activity(group_state& g) -> void;

    /// @brief Run `fn` for every group in `ready`, each on its own stripe,
    /// and block until all of them have finished.
    ///
    /// One barrier per phase across groups, with per-group serialisation
    /// inside it. Posting all of them and waiting once is what keeps a phase's
    /// wall time proportional to the slowest group rather than to their sum.
    /// @brief Log a tick that starved this host's leaders of heartbeats.
    auto warn_if_slow_tick(const tick_report& report) -> void;

    auto run_phase(const std::vector<group_ptr>& ready, const std::function<void(group_state&)>& fn)
        -> void;

    [[nodiscard]] auto select_ready(std::vector<group_ptr>& hibernating_out)
        -> std::vector<group_ptr>;

    auto evaluate_hibernation(const std::vector<group_ptr>& groups) -> void;
    [[nodiscard]] auto hibernation_enabled(std::size_t group_count) const -> bool;
    [[nodiscard]] auto leader_hibernate_after() const -> std::chrono::nanoseconds;
    [[nodiscard]] auto follower_hibernate_after() const -> std::chrono::nanoseconds;
    [[nodiscard]] auto hibernation_check_interval() const -> std::chrono::nanoseconds;
    [[nodiscard]] auto liveness_check_due(const group_state& g, std::int64_t now) const -> bool;

    auto persist_tombstones() -> void;
    /// Hands `on_local_layout_changed` the local groups' descriptors, one
    /// report at a time (`_layout_report_mutex`).
    auto report_local_layout() -> void;

    /// @brief A reference to the current pool that stays valid while held.
    [[nodiscard]] auto current_executor() const -> std::shared_ptr<striped_serial_executor>;

    // ── split ────────────────────────────────────────────────────────────────

    using split_command_type = split_command<GroupId, Key, node_id_type>;
    using snapshot_type = typename Types::snapshot_type;

    /// @brief `create_group`, with control over whether the routing row is
    ///        published at the same time.
    ///
    /// Split apply needs the two halves separated. It creates every child, then
    /// narrows the parent, and only THEN publishes all the rows together
    /// (design §5.4 steps E-G). Publishing a child's row as it is created would
    /// open a window in which the child's row has already evicted the parent's
    /// overlapping one while the parent has not yet narrowed — leaving part of
    /// the parent's own range covered by nothing, and any client resolving a
    /// key there getting `unrouted_key_exception` for a range that has never
    /// stopped existing.
    ///
    /// The window is short. It is also entirely avoidable, and a crash inside
    /// it leaves the gap until the next map repair rather than for microseconds.
    auto create_group_impl(
        const descriptor_type& descriptor,
        const std::function<void(typename Types::persistence_engine_type&)>& seed, bool publish)
        -> void;

    /// @brief Install the administration-entry handler on a group's node.
    auto install_admin_handler(group_state& g) -> void;

    /// @brief Design §5.4 steps A-J, on every replica, inside the apply loop.
    ///
    /// Runs with the parent node's mutex held and with the parent's state
    /// machine by reference — which is why it never calls back into that node.
    auto apply_split(group_state& parent, const split_command_type& cmd, log_index_type at_index,
                     term_id_type at_term, typename Types::state_machine_type& parent_sm) -> void;

    using merge_prepare_command_type = merge_prepare_command<GroupId, Key, node_id_type>;
    using merge_commit_command_type =
        merge_commit_command<GroupId, Key, node_id_type, log_entry_type>;
    using merge_rollback_command_type = merge_rollback_command<GroupId>;
    using merge_abandoned_command_type = merge_abandoned_command<GroupId>;

    /// @brief Design §5.5's source-side apply: freeze, and notify by committing.
    auto apply_merge_prepare(group_state& source, const merge_prepare_command_type& cmd,
                             log_index_type at_index) -> void;

    /// @brief Step (e) of merge commit: unregister, tombstone and tear down the
    ///        local source replica, and publish the survivor's row.
    ///
    /// Extracted because it is reached from two places — the ordinary apply and
    /// the recovery replay of an entry that crashed between the absorb and the
    /// teardown. Idempotent: a source that is already gone is not an error.
    auto destroy_merged_source(group_state& target, const GroupId& source_group) -> void;

    /// @brief Design §5.5's target-side apply, on every target replica.
    auto apply_merge_commit(group_state& target, const merge_commit_command_type& cmd,
                            typename Types::state_machine_type& target_sm) -> void;

    auto apply_merge_rollback(group_state& source, const merge_rollback_command_type& cmd) -> void;
    auto apply_merge_abandoned(group_state& target, const merge_abandoned_command_type& cmd)
        -> void;

    /// @brief Propose `merge_commit` if this host leads `target`.
    ///
    /// Called after a `merge_prepare` is applied on the local source replica.
    /// The prepare entry IS the notification; see `merge_shards`.
    auto maybe_propose_merge_commit(const merge_prepare_command_type& cmd) -> void;

    /// @brief Every precondition from design §5.5's table, in one place.
    ///
    /// Checked at proposal AND re-checked at apply, because an entry proposed
    /// under one epoch can commit after the epoch moved.
    [[nodiscard]] auto check_merge_preconditions(const descriptor_type& source,
                                                 const descriptor_type& target,
                                                 const group_ptr& source_state,
                                                 const group_ptr& target_state) const
        -> std::exception_ptr;

    /// @brief Every gate from design §6.6's table, in one place.
    ///
    /// The state gate is a *transition*, not a check: `admit` claims the shard
    /// by compare-exchange, so two channels racing in the same interval cannot
    /// both proceed. `release` puts it back.
    /// @brief `arbiter_gate::capacity`: whether a split of `g` would leave the
    ///        machine below `split_capacity_floor_bytes`.
    [[nodiscard]] auto capacity_gate_refuses(group_state& g) -> bool;

    /// @brief Count and log an allocation whose placement suggestions differ
    ///        from the parent's replica set (they cannot be applied).
    auto note_allocation_suggestions(const descriptor_type& parent,
                                     const shard_id_allocation<GroupId, node_id_type>& allocation)
        -> void;

    [[nodiscard]] auto admit(group_state& g, signal_channel channel, shard_operation_state to,
                             bool override_cooldown) -> arbiter_decision<GroupId>;
    auto release(group_state& g) -> void;
    auto note_rejection(const GroupId& group, arbiter_gate gate, signal_channel channel,
                        const char* operation,
                        std::optional<signal_channel> preempted_by = std::nullopt) -> void;

    /// @brief The higher-precedence channel that holds `g` against `channel`,
    ///        if any (Requirement 17.2/17.3).
    ///
    /// An unresolved admin command suspends both automatic channels; an
    /// operation in flight holds the shard against every channel it outranks.
    /// A lower-precedence operation already admitted is NOT preempted: admit
    /// and propose are one synchronous step, and aborting a proposed operation
    /// is what Requirement 17.4 forbids.
    [[nodiscard]] auto preempting_channel(const group_state& g, signal_channel channel) const
        -> std::optional<signal_channel>;

    /// @brief An `_auto_align` merge waiting for its replica sets to line up.
    struct pending_alignment {
        GroupId _source{};
        GroupId _target{};
        merge_options _options{};
        std::chrono::milliseconds _timeout{};
        std::chrono::steady_clock::time_point _deadline{};
        typename Types::promise_type _promise;
        /// The merge proposed once the replica sets lined up; the caller's
        /// promise is settled from it.
        std::optional<future_type> _proposed;
        /// The shards this wait holds against the automatic channels; empty
        /// unless the merge came from the admin channel.
        std::vector<group_ptr> _held;
    };

    /// @brief Ask the driver to align `source` and `target`, and park the
    ///        merge until they are colocated or `_align_timeout` passes.
    auto await_alignment(const descriptor_type& source, const descriptor_type& target,
                         const group_ptr& source_state, const group_ptr& target_state,
                         merge_options options, std::chrono::milliseconds timeout,
                         std::exception_ptr refusal) -> future_type;

    /// @brief Retry or expire every pending alignment. Called once per tick.
    auto drive_pending_alignments() -> void;
    auto drop_admin_holds(const std::vector<group_ptr>& held) -> void;

    /// @brief The `policy` metric dimension, with a name for "nobody said".
    ///
    /// A single configured policy that never named itself is not anonymous by
    /// accident — it is the ordinary case — so it gets a value rather than a
    /// missing dimension, which would make the two situations
    /// indistinguishable in a query.
    [[nodiscard]] static auto policy_label(const char* policy) -> std::string {
        return policy == nullptr ? std::string{"unattributed"} : std::string{policy};
    }
    auto publish_report(group_state& g) -> void;
    auto note_merge_veto(const GroupId& group, const char* policy, merge_reason reason) -> void;

    /// @brief Turn the cumulative load counters into per-second rates, and
    ///        advance channel (c′)'s sampler off them.
    ///
    /// Called once per policy tick, which is the only place holding two
    /// observations and the interval between them.
    auto update_load_rates(group_state& g, std::chrono::steady_clock::time_point now) -> void;

    /// @brief The load buckets' policy phase for one group: build the set on
    ///        gaining leadership or a new range, drop it on losing
    ///        leadership, roll the window, and re-cut every refresh interval.
    auto update_buckets(group_state& g, std::chrono::steady_clock::time_point now) -> void;

    /// @brief Boundary candidates for `g`: the state machine's suggested
    ///        split keys where it has them, else the reservoir's quantiles.
    [[nodiscard]] auto bucket_candidates(group_state& g, const shard_range<Key>& range)
        -> std::vector<Key>;

    /// @brief Hand the split parent's boundaries to each child's replica on
    ///        this node, the derived child included (Requirement 4.2).
    auto inherit_split_buckets(group_state& parent, const std::vector<descriptor_type>& children)
        -> void;

    /// @brief Hand the merge survivor the union of both shards' boundaries,
    ///        trimmed by load (Requirement 4.3).
    auto inherit_merge_buckets(group_state& target, group_state& source,
                               const shard_range<Key>& merged) -> void;

    /// @brief Channel (a): ask the policy about every local leader, once per
    /// `policy_interval`.
    auto evaluate_policy(const std::vector<group_ptr>& ready) -> void;

    /// @brief Channel (d): heartbeat on the configured cadence, from `tick()`.
    auto maybe_heartbeat() -> void;

    /// @brief Sends the split and merge reports the apply path queued, from
    ///        each group's leader only.
    ///
    /// `report_split` and `report_merge` used to be called from inside the
    /// apply path, behind `node::is_leader()`. The apply path runs under the
    /// group node's own mutex, which `is_leader()` takes again, so the first
    /// split with `report_split` set deadlocked the replica that applied it.
    /// A driver hook is also an RPC in any real deployment, which has no
    /// business running under a Raft lock either. The apply path now queues
    /// the report and `tick()` sends it, where neither is true.
    auto flush_driver_reports() -> void;

    auto note_skipped_operator(const shard_operation_type& op, skipped_operator_reason reason)
        -> operator_outcome;

    /// @brief The configured key codec, or the default, as one object.
    [[nodiscard]] auto make_key_codec() const -> key_codec_adapter<Key>;

    [[nodiscard]] auto encode_key_or_default(const Key& k) const -> std::vector<std::byte>;
    [[nodiscard]] auto decode_key_or_default(const std::vector<std::byte>& b) const -> Key;

    /// @brief Shared body of the routing retry loop.
    ///
    /// `resolve_key` is `nullopt` for the group-addressed form, which skips the
    /// key lookup but keeps every other gate. `txn_keys` is set only by
    /// `submit_txn`: `command` is then already an envelope, every key is
    /// range-checked instead of the partitioner's one, and the result is
    /// returned undecoded.
    auto route_and_run(std::optional<Key> key, std::optional<GroupId> group,
                       std::optional<shard_epoch> expected_epoch,
                       const std::vector<std::byte>* command, bool is_read,
                       std::chrono::milliseconds timeout,
                       const std::vector<Key>* txn_keys = nullptr, bool plain_with_keys = false,
                       bool barrier_only = false) -> future_type;

    /// @brief A plain command on a wrapped host: envelope it, submit it, and
    ///        turn the result back into what an unwrapped host returns
    ///        (Requirement 2.1, 2.2).
    auto submit_plain_enveloped(group_node_type& node, const std::vector<std::byte>& command,
                                std::chrono::milliseconds timeout) -> future_type;
    /// A plain write's commit timestamp: this host's oracle, else the
    /// timestamp forwarder.
    auto plain_write_timestamp(std::chrono::milliseconds timeout) -> std::uint64_t;

    [[nodiscard]] static auto failed_future(std::exception_ptr error) -> future_type;

    [[nodiscard]] static auto now_ns() -> std::int64_t;

    // ── members ──────────────────────────────────────────────────────────────

    config_type _cfg;
    shared_client_type _client;
    demux_type _demux;
    /// Built only when batching is enabled on a transport that speaks it.
    /// Declared after `_client` so it is destroyed first: its destructor
    /// waits out batches still in flight on the client.
    std::unique_ptr<batcher_type> _batcher;
    /// Publishes `_batcher`'s counters on each tick (Requirement 6.2 of
    /// .kiro/specs/multi-raft-message-batching/). Touched only by `tick()`.
    batching_metrics_emitter _batching_metrics;

    /// Stripe count is fixed for the host's lifetime so a group's stripe index
    /// stays valid across a stop/start cycle.
    std::size_t _stripe_count{1};
    /// Recreated by `start()` and released by `stop()`.
    ///
    /// `stop()` has to leave no joinable thread behind — the same contract
    /// `node::stop()` carries, and `node` has no destructor to fall back on —
    /// but a `striped_serial_executor` cannot be restarted once its threads are
    /// joined. Holding it by pointer is what lets `stop()` honour both halves:
    /// join everything, then build a fresh pool on the next `start()`.
    ///
    /// `shared_ptr`, not `unique_ptr`, and every reader takes a copy under
    /// `_executor_mutex`. A `tick()` running concurrently with `stop()` is
    /// plausible — a driver thread is mid-tick when an operator stops the host
    /// — and with a bare pointer that tick dereferences a pool `stop()` has
    /// already destroyed. A copied `shared_ptr` keeps the pool alive for the
    /// tick's duration; the tick then finds it stopped, its `post()` calls
    /// fail, and it falls back to running inline.
    mutable std::mutex _executor_mutex;
    std::shared_ptr<striped_serial_executor> _executor;

    mutable std::shared_mutex _registry_mutex;
    std::unordered_map<GroupId, group_ptr> _groups;

    mutable std::shared_mutex _map_mutex;
    shard_map_type _shard_map;

    mutable std::mutex _tombstone_mutex;
    tombstone_set_type _tombstones;

    /// Held from collecting a layout report until `on_local_layout_changed`
    /// returns. Splits of different groups apply on different stripes at
    /// once; unserialized, their reports raced in the host's save, and an
    /// older layout could land after a newer one.
    std::mutex _layout_report_mutex;

    std::atomic<bool> _running{false};

    /// steady_clock ticks at `start()`; zero before. Reported as uptime.
    std::atomic<std::int64_t> _started_at_ns{0};

    /// A split or merge report waiting for `flush_driver_reports()`: sent only
    /// if this host still leads `_group` when the tick gets to it.
    struct pending_driver_report {
        GroupId _group{};
        std::function<void()> _send;
    };
    std::mutex _driver_reports_mutex;
    std::vector<pending_driver_report> _driver_reports;
    std::chrono::steady_clock::time_point _last_policy_run{};
    /// When the latest `tick()` started, as steady_clock ticks; 0 before the first.
    std::atomic<std::chrono::steady_clock::rep> _last_tick_started_ns{0};
    /// Ticks `warn_if_slow_tick()` reported, for `slow_tick_count()`.
    std::atomic<std::uint64_t> _slow_ticks{0};

    // ── leader-side transaction resolver (multi-raft-transactions task 7) ────
    //
    // The tick decides when a pass is due; a pass runs on its own thread,
    // because resolving means proposing entries and waiting for them to
    // commit, which the tick must never do. Only that thread touches
    // `_resolver_memory`.

    /// What one group's leader remembers between passes. Leader-local and
    /// lost on a leader change, which only restarts its clocks.
    struct resolver_group_memory {
        /// When this leader first saw each open transaction: the lock age the
        /// metrics and the abort log report (a lower bound after a leader
        /// change).
        std::map<txn_id, std::chrono::steady_clock::time_point> _open_since;
        /// When this leader first saw each finished transaction; cleanup
        /// waits `txn_record_retention` from here.
        std::map<txn_id, std::chrono::steady_clock::time_point> _finished_since;
        /// Under `mvcc::on`: the safe point this leader last proposed, and
        /// when.
        std::uint64_t _gc_proposed{0};
        std::chrono::steady_clock::time_point _gc_at{};
    };

    /// One oracle timestamp and when this host took it (`txn_gc_lifetime`).
    struct gc_sample {
        std::chrono::steady_clock::time_point _at;
        std::uint64_t _ts;
    };

    auto start_resolver() -> void;
    auto stop_resolver() -> void;
    auto resolver_loop() -> void;
    auto resolver_pass() -> void;
    auto resolve_group(group_state& g, resolver_group_memory& memory) -> void;
    /// The safe points one resolver pass may propose: the sample
    /// `txn_gc_lifetime` old, and the one `txn_gc_pressure_lifetime` old
    /// for a shard over its version budget. Either is empty until a sample
    /// is that old.
    struct gc_points {
        std::optional<std::uint64_t> _normal;
        std::optional<std::uint64_t> _pressure;
    };
    /// Under `mvcc::on`: sample the oracle, and return the safe points.
    auto gc_safe_point() -> gc_points;
    /// Under `mvcc::on`: propose `gc` on a shard this host leads.
    auto collect_group(group_state& g, resolver_group_memory& memory, const gc_points& points)
        -> void;
    auto send_txn_op(const std::vector<Key>& keys, const std::vector<std::byte>& envelope,
                     bool may_forward) -> std::vector<std::byte>;
    auto note_txn_result(std::uint8_t op_code, const std::vector<std::byte>& bytes,
                         std::chrono::nanoseconds elapsed) -> void;
    auto emit_txn_metric(std::string_view name,
                         std::initializer_list<std::pair<std::string_view, std::string>> dims,
                         std::int64_t count) -> void;

    std::mutex _resolver_mutex;
    std::condition_variable _resolver_cv;
    std::thread _resolver_thread;
    bool _resolver_stopping{false};
    bool _resolver_due{false};
    txn_forwarder _txn_forwarder;
    std::function<bool(const Key&)> _is_foreign_key;
    txn_forwarder _foreign_txn_send;
    timestamp_forwarder _timestamp_forwarder;
    /// The in-host oracle, when `oracle_group` is set and no hook is.
    std::unique_ptr<raft_timestamp_oracle<multi_raft>> _oracle;
    std::chrono::steady_clock::time_point _last_resolver_run{};
    std::unordered_map<GroupId, resolver_group_memory> _resolver_memory;
    /// Oldest first; touched only by the resolver thread.
    std::deque<gc_sample> _gc_samples;
    std::mutex _txn_metrics_mutex;
    std::atomic<std::uint64_t> _resolver_passes{0};
    std::atomic<std::uint64_t> _resolved_committed{0};
    std::atomic<std::uint64_t> _resolved_aborted{0};
    std::atomic<std::uint64_t> _resolved_pending{0};
    std::atomic<std::uint64_t> _resolve_unreachable{0};
    std::atomic<std::uint64_t> _txn_cleaned{0};
    std::atomic<std::uint64_t> _applied_splits{0};
    std::atomic<std::uint64_t> _applied_merges{0};
    std::atomic<std::uint64_t> _rolled_back_merges{0};
    std::atomic<std::uint64_t> _stalled_merges{0};
    mutable std::mutex _alignment_mutex;
    std::vector<std::shared_ptr<pending_alignment>> _pending_alignments;

    std::atomic<bool> _automatic_enabled{true};
    std::chrono::steady_clock::time_point _last_heartbeat{};
    std::atomic<std::uint64_t> _heartbeats{0};
    std::atomic<std::uint64_t> _operators_received{0};
    std::atomic<std::uint64_t> _operators_accepted{0};
    std::atomic<std::uint64_t> _operators_skipped{0};
    mutable std::mutex _skip_mutex;
    std::unordered_map<std::uint8_t, std::uint64_t> _operator_skips;
    /// Round-robin cursor for `scatter`. Local, and deliberately so: it is what
    /// makes two consecutive scatters on this host pick different targets, and
    /// nothing more is claimed for it.
    std::atomic<std::uint64_t> _scatter_cursor{0};
    mutable std::mutex _rejection_mutex;
    std::unordered_map<std::uint8_t, std::uint64_t> _rejections;
    std::unordered_map<std::string, std::uint64_t> _merge_vetoes;
    std::function<void(const group_report<GroupId, node_id_type>&)> _report_listener;
    std::atomic<std::uint64_t> _lazy_replicas{0};
    std::atomic<std::uint64_t> _descriptor_lookups{0};
    std::atomic<std::uint64_t> _suggestions_ignored{0};

    /// When each group id was last looked up externally, so the lazy path
    /// cannot turn a message flood into a control-plane flood.
    mutable std::mutex _lookup_mutex;
    std::unordered_map<GroupId, std::chrono::steady_clock::time_point> _last_lookup;
    /// When each group's "not creating a replica over a local range" warning
    /// was last logged; guarded by `_lookup_mutex`.
    std::unordered_map<GroupId, std::chrono::steady_clock::time_point> _last_overlap_warning;
};

}  // namespace kythira
