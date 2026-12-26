// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0
#pragma once

/// @file sns_topic_state_machine.hpp
/// @brief The replicated state behind SNS topics
///        (.kiro/specs/sns-compatible-notifications/ task 2, design "Publish
///        commits to a log; delivery reads it", "Delivery partitions and
///        leases" and "FIFO"; Requirements 4.3, 5.1 and 5.3).
///
/// One instance per multi_raft group. It satisfies `kythira::state_machine`
/// and holds:
///
/// - **topics**, by id, with an (account, name) index. Ids come from a
///   counter that only grows, so a deleted topic's id is never reused
///   (Requirement 4.3), and every cursor, lease and log stream named by an
///   old id stays dead;
/// - **subscriptions**, by (topic, id), with an id index;
/// - **log partitions**: each topic's publish log is cut into partitions,
///   each one stream of the core `record_segment_store` keyed
///   `t/<topic id>/<partition>`, with a per-partition sequence counter as the
///   store's sequence;
/// - **FIFO deduplication records**, per topic, for five minutes of leader
///   time;
/// - **delivery leases**: a delivery partition is (topic, log partition,
///   subscription bucket), owned by one worker under a lease that carries a
///   fencing token;
/// - **cursors** (a subscription's last delivered sequence in a log
///   partition) and **retry state** (a message waiting for its next attempt
///   to one subscription), both committed only under the current token;
/// - **the delivery layer's member list** (task 9, Requirement 10.4): core's
///   `layer_membership_core`, the records of the layer membership group,
///   kept here while topics live in one group, so delivery nodes announce,
///   report backlog and latency, and drain through the data layer they
///   already reach, and the capacity loop reads it on the leader.
///
/// ### Publishing
///
/// A publish is one command carrying up to ten entries (Requirement 5.1).
/// `apply()` checks each, appends the accepted ones to their partitions'
/// streams and calls the store's barrier before it returns, so a message id
/// the front end hands back is on disk on every replica that acknowledged
/// the entry. The state machine never looks inside a message's payload: the
/// front end encodes the subject, attributes and body (sealed with the
/// topic's data key when SSE is on, Requirement 9.1), and only the message
/// id, the group id and the dedup id are stored beside it, because delivery
/// orders by group and dedup is decided here.
///
/// The front end chooses each entry's partition (a hash of the group id on a
/// FIFO topic), the message id and the dedup id (explicit, or the SHA-256 of
/// the body for content-based deduplication), and stamps the leader's clock
/// into the command. `apply()` reads no clock, so every replica decides the
/// same way.
///
/// ### FIFO deduplication
///
/// A FIFO entry whose dedup id was accepted on the same topic less than five
/// minutes earlier (by the stamped clock) is a duplicate: it appends nothing
/// and answers the original message id and sequence, as SNS does. The
/// records are part of the state and its snapshots, so a retry after a
/// leader change, or on a replica restored from a snapshot, is still caught
/// (Requirement 5.3).
///
/// ### Leases and fencing
///
/// A worker acquires a delivery partition's lease with its owner name and a
/// duration. The grant carries a token from a counter that only grows. A
/// worker renews with its token, and commits cursors and retry state with it
/// (`commit_delivery`); a commit, renewal or release whose token is not the
/// current one is refused with `lease_lost`. Another worker can take the
/// lease only after it expires (by the stamped clock), and taking it changes
/// the token, so a worker that stalled past its lease cannot commit after
/// the new owner has started: it stops at its next commit (design "Error
/// handling"). Expiry is not checked on commit; the token is the fence.
///
/// ### Snapshots
///
/// The snapshot carries no message bytes: per partition the counter, the
/// last timestamp, the sealed segment descriptors, and (taken from the store
/// when the snapshot is serialized) the active segment's descriptor with its
/// digest so far. A replica restoring the snapshot truncates any local tail
/// past the snapshot's counters and fetches every segment it lacks, active
/// or sealed, through the `segment_fetcher` hook (task 9: delivery reads the
/// log on any replica, so a sealed segment missing there would skip
/// messages). A store-less instance (tests of the topic logic) keeps the counters
/// but writes nothing.

#include <kythira/sns/sns_codec.hpp>
#include <raft/apply_deferred.hpp>
#include <raft/layer_membership.hpp>
#include <raft/record_segment_store.hpp>
#include <raft/types.hpp>

#include <algorithm>
#include <compare>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <set>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <tuple>
#include <utility>
#include <variant>
#include <vector>

namespace kythira::sns {

/// The FIFO deduplication window (Requirement 5.3).
inline constexpr std::int64_t k_dedup_window_ms = std::int64_t{5} * 60 * 1000;
/// How long a confirmation token is valid, as on SNS.
inline constexpr std::int64_t k_confirmation_window_ms = std::int64_t{3} * 24 * 60 * 60 * 1000;
/// The most entries one publish command carries (`PublishBatch`).
inline constexpr std::size_t k_max_publish_entries = 10;
/// The most log partitions and delivery buckets a topic may have.
inline constexpr std::uint32_t k_max_partitions = 1024;
inline constexpr std::uint32_t k_max_delivery_buckets = 1024;

/// The record store stream that holds one log partition of a topic.
[[nodiscard]] inline auto publish_log_stream(std::uint64_t topic_id, std::uint32_t partition)
    -> std::string {
    return "t/" + std::to_string(topic_id) + "/" + std::to_string(partition);
}

// ---- state ----------------------------------------------------------------

using string_map = std::map<std::string, std::string, std::less<>>;

struct topic_record {
    std::uint64_t _id = 0;
    std::string _account{};
    std::string _name{};
    bool _fifo = false;
    /// Log partitions, fixed at creation.
    std::uint32_t _partitions = 1;
    /// Subscription buckets per log partition; a delivery partition is one
    /// (log partition, bucket). Fixed at creation.
    std::uint32_t _delivery_buckets = 1;
    std::int64_t _created_ms = 0;
    /// Every attribute as the API set it, `FifoTopic` included. The state
    /// machine interprets none of them; the front end validates names and
    /// values (task 4).
    string_map _attributes{};
    string_map _tags{};

    friend auto operator==(const topic_record&, const topic_record&) -> bool = default;
};

struct subscription_record {
    std::uint64_t _id = 0;
    std::uint64_t _topic_id = 0;
    std::string _protocol{};
    std::string _endpoint{};
    /// The account that subscribed.
    std::string _owner{};
    string_map _attributes{};
    bool _confirmed = false;
    /// While pending: the token `ConfirmSubscription` must present, and
    /// when it stops being accepted.
    std::string _token{};
    std::int64_t _token_expires_ms = 0;
    std::int64_t _created_ms = 0;
    /// `ConfirmSubscription`'s `AuthenticateOnUnsubscribe`: with it, only
    /// a signed, authorized caller unsubscribes; without it the
    /// `UnsubscribeURL` a notification carries works unsigned, as on SNS.
    bool _authenticate_on_unsubscribe = false;

    friend auto operator==(const subscription_record&, const subscription_record&)
        -> bool = default;
};

/// A message-signing key every front end and delivery node shares
/// (Requirement 7.3, `sns_signing_share.hpp`): its id, when it was added,
/// and the key and certificate PEM sealed under a key derived from the
/// forward secret. The state never holds the private key in the clear.
struct shared_signing_key {
    std::string _id{};
    std::int64_t _added_ms = 0;
    std::vector<std::byte> _sealed{};

    friend auto operator==(const shared_signing_key&, const shared_signing_key&) -> bool = default;
};

/// The shared signing keys, oldest first, and how many were ever added
/// (what `add_signing_key_command` expects).
struct signing_key_list {
    std::uint64_t _adds = 0;
    std::vector<shared_signing_key> _keys{};

    friend auto operator==(const signing_key_list&, const signing_key_list&) -> bool = default;
};

struct partition_state {
    /// The last sequence appended; 0 before the first message.
    std::uint64_t _last_seq = 0;
    /// The last stamped timestamp; appends never go back in time.
    std::int64_t _last_timestamp_ms = 0;
    /// Segments the store sealed by rolling, oldest first.
    std::vector<record_segment_descriptor> _sealed{};
    /// The first sequences of the sealed segments in object storage
    /// (`tier_segment_command`), ascending; no replica keeps them locally
    /// unless a read fetched one back.
    std::vector<std::uint64_t> _tiered{};

    [[nodiscard]] auto is_tiered(std::uint64_t first_seq) const -> bool {
        return std::binary_search(_tiered.begin(), _tiered.end(), first_seq);
    }

    friend auto operator==(const partition_state&, const partition_state&) -> bool = default;
};

struct dedup_record {
    std::string _message_id{};
    std::uint32_t _partition = 0;
    std::uint64_t _seq = 0;
    std::int64_t _expires_ms = 0;

    friend auto operator==(const dedup_record&, const dedup_record&) -> bool = default;
};

/// One delivery partition: a log partition and a subscription bucket.
struct delivery_partition {
    std::uint64_t _topic_id = 0;
    std::uint32_t _partition = 0;
    std::uint32_t _bucket = 0;

    friend auto operator<=>(const delivery_partition&, const delivery_partition&) = default;
};

struct lease_record {
    std::string _owner{};
    std::uint64_t _token = 0;
    std::int64_t _expires_ms = 0;

    friend auto operator==(const lease_record&, const lease_record&) -> bool = default;
};

struct retry_record {
    /// Attempts made so far.
    std::uint32_t _attempt = 0;
    /// The stamped time of the next attempt.
    std::int64_t _next_ms = 0;

    friend auto operator==(const retry_record&, const retry_record&) -> bool = default;
};

/// A subscription replaying archived messages in one log partition
/// (`ReplayPolicy`, task 8): its cursor was moved back to the start, and
/// once it reaches `_end_seq` it jumps forward to `_resume_seq`, where it
/// stood before, so the messages between are not delivered twice.
struct replay_record {
    /// Identifies the `ReplayPolicy` this replay serves (a hash of its
    /// text), so setting a new policy starts a new replay.
    std::uint64_t _policy_id = 0;
    std::uint64_t _end_seq = 0;
    std::uint64_t _resume_seq = 0;
    bool _done = false;

    friend auto operator==(const replay_record&, const replay_record&) -> bool = default;
};

/// (subscription, log partition).
using cursor_key = std::pair<std::uint64_t, std::uint32_t>;
/// (subscription, log partition, sequence).
using retry_key = std::tuple<std::uint64_t, std::uint32_t, std::uint64_t>;

// ---- stored messages ------------------------------------------------------

/// What one record of a publish log holds. `_payload` is the front end's
/// encoding of the message (and its ciphertext under SSE); the rest is what
/// delivery and deduplication need without opening it.
struct stored_message {
    std::string _message_id{};
    std::string _group_id{};
    std::string _dedup_id{};
    std::vector<std::byte> _payload{};

    friend auto operator==(const stored_message&, const stored_message&) -> bool = default;
};

inline constexpr std::uint8_t k_stored_message_version = 1;

[[nodiscard]] inline auto encode_stored_message(std::string_view message_id,
                                                std::string_view group_id,
                                                std::string_view dedup_id,
                                                std::span<const std::byte> payload)
    -> std::vector<std::byte> {
    codec::writer w;
    w.u8(k_stored_message_version).str(message_id).str(group_id).str(dedup_id).bytes(payload);
    return w.take();
}

[[nodiscard]] inline auto decode_stored_message(std::span<const std::byte> bytes)
    -> stored_message {
    codec::reader r(bytes);
    if (r.u8() != k_stored_message_version) {
        throw sns_codec_error("sns codec: unknown stored message version");
    }
    stored_message m;
    m._message_id = r.str();
    m._group_id = r.str();
    m._dedup_id = r.str();
    m._payload = r.bytes();
    r.expect_end("stored message");
    return m;
}

// ---- commands -------------------------------------------------------------

/// `CreateTopic`. Idempotent: the same name with the same attributes and
/// tags answers the existing topic's id (Requirement 4.1); different
/// attributes or tags are refused, as on SNS.
struct create_topic_command {
    std::string _account{};
    std::string _name{};
    bool _fifo = false;
    std::uint32_t _partitions = 1;
    std::uint32_t _delivery_buckets = 1;
    string_map _attributes{};
    string_map _tags{};
    std::int64_t _now_ms = 0;
};

/// `DeleteTopic`. Removes the topic, its subscriptions, partitions, dedup
/// records, leases, cursors and retry state, and drops its log streams.
/// Deleting a topic that does not exist succeeds, as on SNS.
struct delete_topic_command {
    std::string _account{};
    std::string _name{};
};

/// `SetTopicAttributes`, one attribute.
struct set_topic_attribute_command {
    std::string _account{};
    std::string _name{};
    std::string _key{};
    std::string _value{};
};

/// `TagResource` and `UntagResource`: set `_set`, then remove `_remove`.
struct tag_topic_command {
    std::string _account{};
    std::string _name{};
    string_map _set{};
    std::vector<std::string> _remove{};
};

/// `Subscribe`. The same protocol and endpoint on a topic answers the
/// existing subscription when the attributes match (a pending one takes the
/// new token, as SNS sends a new confirmation), and is refused otherwise.
struct subscribe_command {
    std::string _account{};
    std::string _name{};
    std::string _protocol{};
    std::string _endpoint{};
    std::string _owner{};
    string_map _attributes{};
    /// Whether the subscription must be confirmed first (HTTP/HTTPS and
    /// email; not SQS in the same account, Requirement 4.2). The front end
    /// decides; the token is the leader's random choice.
    bool _needs_confirmation = false;
    std::string _token{};
    std::int64_t _now_ms = 0;
};

/// `ConfirmSubscription`: the pending subscription of the topic whose token
/// this is, while the token is valid.
struct confirm_subscription_command {
    std::string _account{};
    std::string _name{};
    std::string _token{};
    std::int64_t _now_ms = 0;
    /// Recorded on the subscription; encoded last, so an entry written
    /// before it was added decodes as false.
    bool _authenticate_on_unsubscribe = false;
};

/// `Unsubscribe`. Also drops the subscription's cursors and retry state.
struct unsubscribe_command {
    std::uint64_t _subscription_id = 0;
};

/// `SetSubscriptionAttributes`, one attribute.
struct set_subscription_attribute_command {
    std::uint64_t _subscription_id = 0;
    std::string _key{};
    std::string _value{};
};

struct publish_entry {
    std::uint32_t _partition = 0;
    std::string _message_id{};
    /// Required on a FIFO topic.
    std::string _group_id{};
    /// Required on a FIFO topic (explicit, or the body's SHA-256 under
    /// content-based deduplication); ignored on a standard topic.
    std::string _dedup_id{};
    std::vector<std::byte> _payload{};
};

/// `Publish` (one entry) and `PublishBatch` (up to ten).
struct publish_command {
    std::string _account{};
    std::string _name{};
    std::vector<publish_entry> _entries{};
    std::int64_t _now_ms = 0;
};

struct acquire_lease_command {
    delivery_partition _partition{};
    std::string _owner{};
    std::int64_t _now_ms = 0;
    std::int64_t _duration_ms = 0;
};

struct renew_lease_command {
    delivery_partition _partition{};
    std::string _owner{};
    std::uint64_t _token = 0;
    std::int64_t _now_ms = 0;
    std::int64_t _duration_ms = 0;
};

struct release_lease_command {
    delivery_partition _partition{};
    std::string _owner{};
    std::uint64_t _token = 0;
};

struct cursor_update {
    std::uint64_t _subscription_id = 0;
    std::uint64_t _seq = 0;
};

struct retry_update {
    std::uint64_t _subscription_id = 0;
    std::uint64_t _seq = 0;
    std::uint32_t _attempt = 0;
    std::int64_t _next_ms = 0;
};

struct retry_clear {
    std::uint64_t _subscription_id = 0;
    std::uint64_t _seq = 0;
};

/// A delivery worker's progress on one delivery partition, all or nothing:
/// cursors (which never move back), retry state to keep and retry state to
/// drop. Refused unless `_token` is the partition's current lease token.
/// Every subscription named must belong to the partition's topic and
/// bucket, and every sequence must have been appended.
struct commit_delivery_command {
    delivery_partition _partition{};
    std::string _owner{};
    std::uint64_t _token = 0;
    std::vector<cursor_update> _cursors{};
    std::vector<retry_update> _retries{};
    std::vector<retry_clear> _cleared{};
};

/// Removes a log partition's sealed segments that every subscription has
/// passed (cursor, retry state and replays) and, when `_retention_ms` is
/// set (a FIFO topic's `ArchivePolicy`), whose newest record is older than
/// `_now_ms - _retention_ms`. The leader's worker proposes it; `apply()`
/// decides what is safe, so every replica trims the same segments.
struct trim_log_command {
    std::uint64_t _topic_id = 0;
    std::uint32_t _partition = 0;
    std::int64_t _now_ms = 0;
    std::int64_t _retention_ms = 0;
};

/// Starts a replay (see `replay_record`) under the partition's lease:
/// the cursor goes back to `_start_seq - 1`, retry state at or after
/// `_start_seq` is dropped (the replay delivers those again), and the
/// replay ends at `_end_seq`.
struct start_replay_command {
    delivery_partition _partition{};
    std::string _owner{};
    std::uint64_t _token = 0;
    std::uint64_t _subscription_id = 0;
    std::uint64_t _policy_id = 0;
    std::uint64_t _start_seq = 0;
    std::uint64_t _end_seq = 0;
};

/// Ends a replay whose cursor reached its end: the cursor jumps to where
/// it stood before the replay began.
struct finish_replay_command {
    delivery_partition _partition{};
    std::string _owner{};
    std::uint64_t _token = 0;
    std::uint64_t _subscription_id = 0;
};

/// A sealed segment of a publish log is in object storage
/// (`sns_tiering.hpp`): proposed by the topic group's leader after it
/// uploaded the segment under its object key. Every replica marks it tiered
/// and drops its local copy. `_sha256` must match the descriptor, so an
/// entry about another segment with the same first sequence does nothing.
struct tier_segment_command {
    std::uint64_t _topic_id = 0;
    std::uint32_t _partition = 0;
    std::uint64_t _first_seq = 0;
    segment_sha256 _sha256{};
};

/// Seals a log partition's active segment, so an archive that takes few
/// messages still reaches the tier (a segment rolls only when full).
/// Proposed by the tiering pass once the segment is old enough and every
/// subscription has passed it; applies only if the active segment still
/// runs from `_first_seq` to `_last_seq`, so a publish in between turns it
/// into a no-op on every replica alike.
struct seal_log_command {
    std::uint64_t _topic_id = 0;
    std::uint32_t _partition = 0;
    std::uint64_t _first_seq = 0;
    std::uint64_t _last_seq = 0;
};

/// The object of a tiered segment that a trim or a topic deletion dropped
/// is gone from object storage: forget it (`untiered()`).
struct forget_tiered_command {
    std::string _stream{};
    std::uint64_t _first_seq = 0;
    segment_sha256 _sha256{};
};

/// One command of the layer membership group (`layer_membership_core`'s
/// encoders: announce, leave, drain, load), applied to the member list
/// here. Refused (`invalid_parameter`) when the core refuses it.
struct layer_membership_command {
    std::vector<std::byte> _command{};
};

/// Adds a shared signing key, making it the one new signatures use. Refused
/// (`stale`) unless `_expect_adds` is the number of keys ever added, so two
/// nodes that each found no key commit one key between them, and a
/// rotation races no other. Only the newest `k_max_signing_keys` are kept.
struct add_signing_key_command {
    std::uint64_t _expect_adds = 0;
    shared_signing_key _key{};
};

/// The shared signing keys a topic state keeps: the current one and the
/// ones still inside their overlap.
inline constexpr std::size_t k_max_signing_keys = 5;

using topic_command =
    std::variant<create_topic_command, delete_topic_command, set_topic_attribute_command,
                 tag_topic_command, subscribe_command, confirm_subscription_command,
                 unsubscribe_command, set_subscription_attribute_command, publish_command,
                 acquire_lease_command, renew_lease_command, release_lease_command,
                 commit_delivery_command, trim_log_command, start_replay_command,
                 finish_replay_command, layer_membership_command, add_signing_key_command,
                 tier_segment_command, forget_tiered_command, seal_log_command>;

namespace detail {

inline auto put(codec::writer& w, const delivery_partition& p) -> void {
    w.u64(p._topic_id).u32(p._partition).u32(p._bucket);
}

inline auto get_partition(codec::reader& r) -> delivery_partition {
    delivery_partition p;
    p._topic_id = r.u64();
    p._partition = r.u32();
    p._bucket = r.u32();
    return p;
}

inline auto put(codec::writer& w, const create_topic_command& c) -> void {
    w.str(c._account).str(c._name).boolean(c._fifo).u32(c._partitions).u32(c._delivery_buckets);
    w.strings(c._attributes).strings(c._tags).i64(c._now_ms);
}
inline auto put(codec::writer& w, const delete_topic_command& c) -> void {
    w.str(c._account).str(c._name);
}
inline auto put(codec::writer& w, const set_topic_attribute_command& c) -> void {
    w.str(c._account).str(c._name).str(c._key).str(c._value);
}
inline auto put(codec::writer& w, const tag_topic_command& c) -> void {
    w.str(c._account)
        .str(c._name)
        .strings(c._set)
        .u32(static_cast<std::uint32_t>(c._remove.size()));
    for (const auto& k : c._remove) {
        w.str(k);
    }
}
inline auto put(codec::writer& w, const subscribe_command& c) -> void {
    w.str(c._account).str(c._name).str(c._protocol).str(c._endpoint).str(c._owner);
    w.strings(c._attributes).boolean(c._needs_confirmation).str(c._token).i64(c._now_ms);
}
inline auto put(codec::writer& w, const confirm_subscription_command& c) -> void {
    w.str(c._account).str(c._name).str(c._token).i64(c._now_ms);
    w.boolean(c._authenticate_on_unsubscribe);
}
inline auto put(codec::writer& w, const unsubscribe_command& c) -> void {
    w.u64(c._subscription_id);
}
inline auto put(codec::writer& w, const set_subscription_attribute_command& c) -> void {
    w.u64(c._subscription_id).str(c._key).str(c._value);
}
inline auto put(codec::writer& w, const publish_command& c) -> void {
    w.str(c._account)
        .str(c._name)
        .i64(c._now_ms)
        .u32(static_cast<std::uint32_t>(c._entries.size()));
    for (const auto& e : c._entries) {
        w.u32(e._partition).str(e._message_id).str(e._group_id).str(e._dedup_id).bytes(e._payload);
    }
}
inline auto put(codec::writer& w, const acquire_lease_command& c) -> void {
    put(w, c._partition);
    w.str(c._owner).i64(c._now_ms).i64(c._duration_ms);
}
inline auto put(codec::writer& w, const renew_lease_command& c) -> void {
    put(w, c._partition);
    w.str(c._owner).u64(c._token).i64(c._now_ms).i64(c._duration_ms);
}
inline auto put(codec::writer& w, const release_lease_command& c) -> void {
    put(w, c._partition);
    w.str(c._owner).u64(c._token);
}
inline auto put(codec::writer& w, const commit_delivery_command& c) -> void {
    put(w, c._partition);
    w.str(c._owner).u64(c._token);
    w.u32(static_cast<std::uint32_t>(c._cursors.size()));
    for (const auto& u : c._cursors) {
        w.u64(u._subscription_id).u64(u._seq);
    }
    w.u32(static_cast<std::uint32_t>(c._retries.size()));
    for (const auto& u : c._retries) {
        w.u64(u._subscription_id).u64(u._seq).u32(u._attempt).i64(u._next_ms);
    }
    w.u32(static_cast<std::uint32_t>(c._cleared.size()));
    for (const auto& u : c._cleared) {
        w.u64(u._subscription_id).u64(u._seq);
    }
}

inline auto put(codec::writer& w, const trim_log_command& c) -> void {
    w.u64(c._topic_id).u32(c._partition).i64(c._now_ms).i64(c._retention_ms);
}
inline auto put(codec::writer& w, const start_replay_command& c) -> void {
    put(w, c._partition);
    w.str(c._owner).u64(c._token).u64(c._subscription_id).u64(c._policy_id);
    w.u64(c._start_seq).u64(c._end_seq);
}
inline auto put(codec::writer& w, const finish_replay_command& c) -> void {
    put(w, c._partition);
    w.str(c._owner).u64(c._token).u64(c._subscription_id);
}
inline auto put(codec::writer& w, const layer_membership_command& c) -> void {
    w.bytes(c._command);
}
inline auto put(codec::writer& w, const add_signing_key_command& c) -> void {
    w.u64(c._expect_adds).str(c._key._id).i64(c._key._added_ms).bytes(c._key._sealed);
}
inline auto put(codec::writer& w, const tier_segment_command& c) -> void {
    w.u64(c._topic_id).u32(c._partition).u64(c._first_seq).raw(c._sha256);
}
inline auto put(codec::writer& w, const forget_tiered_command& c) -> void {
    w.str(c._stream).u64(c._first_seq).raw(c._sha256);
}
inline auto put(codec::writer& w, const seal_log_command& c) -> void {
    w.u64(c._topic_id).u32(c._partition).u64(c._first_seq).u64(c._last_seq);
}

inline auto get_sha256(codec::reader& r) -> segment_sha256 {
    segment_sha256 out{};
    const auto b = r.take(out.size());
    std::copy(b.begin(), b.end(), out.begin());
    return out;
}

}  // namespace detail

inline constexpr std::uint8_t k_command_version = 1;

/// A command as it goes into the Raft log: a version byte, the variant's
/// index, then its fields.
[[nodiscard]] inline auto encode_command(const topic_command& c) -> std::vector<std::byte> {
    codec::writer w;
    w.u8(k_command_version).u8(static_cast<std::uint8_t>(c.index()));
    std::visit([&w](const auto& v) { detail::put(w, v); }, c);
    return w.take();
}

[[nodiscard]] inline auto decode_command(std::span<const std::byte> bytes) -> topic_command {
    codec::reader r(bytes);
    if (r.u8() != k_command_version) {
        throw sns_codec_error("sns codec: unknown command version");
    }
    const auto kind = r.u8();
    topic_command out;
    switch (kind) {
        case 0: {
            create_topic_command c;
            c._account = r.str();
            c._name = r.str();
            c._fifo = r.boolean();
            c._partitions = r.u32();
            c._delivery_buckets = r.u32();
            c._attributes = r.strings();
            c._tags = r.strings();
            c._now_ms = r.i64();
            out = std::move(c);
            break;
        }
        case 1: {
            delete_topic_command c;
            c._account = r.str();
            c._name = r.str();
            out = std::move(c);
            break;
        }
        case 2: {
            set_topic_attribute_command c;
            c._account = r.str();
            c._name = r.str();
            c._key = r.str();
            c._value = r.str();
            out = std::move(c);
            break;
        }
        case 3: {
            tag_topic_command c;
            c._account = r.str();
            c._name = r.str();
            c._set = r.strings();
            const auto n = r.count(4);
            for (std::uint32_t i = 0; i < n; ++i) {
                c._remove.push_back(r.str());
            }
            out = std::move(c);
            break;
        }
        case 4: {
            subscribe_command c;
            c._account = r.str();
            c._name = r.str();
            c._protocol = r.str();
            c._endpoint = r.str();
            c._owner = r.str();
            c._attributes = r.strings();
            c._needs_confirmation = r.boolean();
            c._token = r.str();
            c._now_ms = r.i64();
            out = std::move(c);
            break;
        }
        case 5: {
            confirm_subscription_command c;
            c._account = r.str();
            c._name = r.str();
            c._token = r.str();
            c._now_ms = r.i64();
            if (r.remaining() > 0) {
                c._authenticate_on_unsubscribe = r.boolean();
            }
            out = std::move(c);
            break;
        }
        case 6: {
            unsubscribe_command c;
            c._subscription_id = r.u64();
            out = c;
            break;
        }
        case 7: {
            set_subscription_attribute_command c;
            c._subscription_id = r.u64();
            c._key = r.str();
            c._value = r.str();
            out = std::move(c);
            break;
        }
        case 8: {
            publish_command c;
            c._account = r.str();
            c._name = r.str();
            c._now_ms = r.i64();
            const auto n = r.count(20);
            for (std::uint32_t i = 0; i < n; ++i) {
                publish_entry e;
                e._partition = r.u32();
                e._message_id = r.str();
                e._group_id = r.str();
                e._dedup_id = r.str();
                e._payload = r.bytes();
                c._entries.push_back(std::move(e));
            }
            out = std::move(c);
            break;
        }
        case 9: {
            acquire_lease_command c;
            c._partition = detail::get_partition(r);
            c._owner = r.str();
            c._now_ms = r.i64();
            c._duration_ms = r.i64();
            out = std::move(c);
            break;
        }
        case 10: {
            renew_lease_command c;
            c._partition = detail::get_partition(r);
            c._owner = r.str();
            c._token = r.u64();
            c._now_ms = r.i64();
            c._duration_ms = r.i64();
            out = std::move(c);
            break;
        }
        case 11: {
            release_lease_command c;
            c._partition = detail::get_partition(r);
            c._owner = r.str();
            c._token = r.u64();
            out = std::move(c);
            break;
        }
        case 12: {
            commit_delivery_command c;
            c._partition = detail::get_partition(r);
            c._owner = r.str();
            c._token = r.u64();
            auto n = r.count(16);
            for (std::uint32_t i = 0; i < n; ++i) {
                cursor_update u;
                u._subscription_id = r.u64();
                u._seq = r.u64();
                c._cursors.push_back(u);
            }
            n = r.count(28);
            for (std::uint32_t i = 0; i < n; ++i) {
                retry_update u;
                u._subscription_id = r.u64();
                u._seq = r.u64();
                u._attempt = r.u32();
                u._next_ms = r.i64();
                c._retries.push_back(u);
            }
            n = r.count(16);
            for (std::uint32_t i = 0; i < n; ++i) {
                retry_clear u;
                u._subscription_id = r.u64();
                u._seq = r.u64();
                c._cleared.push_back(u);
            }
            out = std::move(c);
            break;
        }
        case 13: {
            trim_log_command c;
            c._topic_id = r.u64();
            c._partition = r.u32();
            c._now_ms = r.i64();
            c._retention_ms = r.i64();
            out = c;
            break;
        }
        case 14: {
            start_replay_command c;
            c._partition = detail::get_partition(r);
            c._owner = r.str();
            c._token = r.u64();
            c._subscription_id = r.u64();
            c._policy_id = r.u64();
            c._start_seq = r.u64();
            c._end_seq = r.u64();
            out = std::move(c);
            break;
        }
        case 15: {
            finish_replay_command c;
            c._partition = detail::get_partition(r);
            c._owner = r.str();
            c._token = r.u64();
            c._subscription_id = r.u64();
            out = std::move(c);
            break;
        }
        case 16: {
            layer_membership_command c;
            c._command = r.bytes();
            out = std::move(c);
            break;
        }
        case 17: {
            add_signing_key_command c;
            c._expect_adds = r.u64();
            c._key._id = r.str();
            c._key._added_ms = r.i64();
            c._key._sealed = r.bytes();
            out = std::move(c);
            break;
        }
        case 18: {
            tier_segment_command c;
            c._topic_id = r.u64();
            c._partition = r.u32();
            c._first_seq = r.u64();
            c._sha256 = detail::get_sha256(r);
            out = c;
            break;
        }
        case 19: {
            forget_tiered_command c;
            c._stream = r.str();
            c._first_seq = r.u64();
            c._sha256 = detail::get_sha256(r);
            out = std::move(c);
            break;
        }
        case 20: {
            seal_log_command c;
            c._topic_id = r.u64();
            c._partition = r.u32();
            c._first_seq = r.u64();
            c._last_seq = r.u64();
            out = c;
            break;
        }
        default:
            throw sns_codec_error("sns codec: unknown command kind");
    }
    r.expect_end("command");
    return out;
}

// ---- results --------------------------------------------------------------

enum class apply_status : std::uint8_t {
    ok = 0,
    /// The command did not decode.
    invalid,
    topic_not_found,
    topic_exists_with_different_attributes,
    topic_exists_with_different_tags,
    subscription_not_found,
    subscription_exists_with_different_attributes,
    /// No pending subscription of the topic has this token, or it expired.
    invalid_token,
    /// A field the front end should have refused; `_detail` says which.
    invalid_parameter,
    /// Another owner holds the lease and it has not expired.
    lease_held,
    /// The token is not the partition's current lease token.
    lease_lost,
    /// The state moved since the command was made (a signing key was
    /// added meanwhile); read again and retry.
    stale,
};
inline constexpr std::uint8_t k_max_apply_status = static_cast<std::uint8_t>(apply_status::stale);

enum class publish_status : std::uint8_t {
    ok = 0,
    /// A FIFO entry whose dedup id was accepted within the window: nothing
    /// appended, the original message id and sequence answered.
    duplicate,
    invalid_parameter,
};

struct publish_entry_result {
    publish_status _status = publish_status::ok;
    std::uint32_t _partition = 0;
    std::uint64_t _seq = 0;
    std::string _message_id{};

    friend auto operator==(const publish_entry_result&, const publish_entry_result&)
        -> bool = default;
};

struct apply_result {
    apply_status _status = apply_status::ok;
    /// The topic id (topic commands), subscription id (subscription
    /// commands) or lease token (lease commands).
    std::uint64_t _id = 0;
    /// `CreateTopic` and `Subscribe`: the topic or subscription existed.
    bool _existing = false;
    /// For `invalid_parameter` and `lease_held`: what was wrong, or who
    /// holds the lease.
    std::string _detail{};
    /// `Publish`: one result per entry, in order.
    std::vector<publish_entry_result> _entries{};

    friend auto operator==(const apply_result&, const apply_result&) -> bool = default;
};

[[nodiscard]] inline auto encode_result(const apply_result& a) -> std::vector<std::byte> {
    codec::writer w;
    w.u8(static_cast<std::uint8_t>(a._status)).u64(a._id).boolean(a._existing).str(a._detail);
    w.u32(static_cast<std::uint32_t>(a._entries.size()));
    for (const auto& e : a._entries) {
        w.u8(static_cast<std::uint8_t>(e._status)).u32(e._partition).u64(e._seq).str(e._message_id);
    }
    return w.take();
}

[[nodiscard]] inline auto decode_result(std::span<const std::byte> bytes) -> apply_result {
    codec::reader r(bytes);
    apply_result a;
    a._status = r.enumeration<apply_status>(k_max_apply_status);
    a._id = r.u64();
    a._existing = r.boolean();
    a._detail = r.str();
    const auto n = r.count(17);
    for (std::uint32_t i = 0; i < n; ++i) {
        publish_entry_result e;
        e._status = r.enumeration<publish_status>(2);
        e._partition = r.u32();
        e._seq = r.u64();
        e._message_id = r.str();
        a._entries.push_back(std::move(e));
    }
    r.expect_end("apply result");
    return a;
}

// ---- the state machine ----------------------------------------------------

/// Called during `restore_from_snapshot` for an active segment the local
/// store lacks: fetch and install it (`record_segment_store::fetch_segment`
/// from the group's peers), or throw. Restore cannot finish without it.
using segment_fetcher = std::function<void(const record_segment_descriptor&)>;

/// Called by `read_publish_log` for a tiered segment the local store lacks:
/// fetch it from object storage and install it; false when it could not.
using tier_fetcher = std::function<bool(const record_segment_descriptor&)>;

/// A sealed segment the tiering pass may upload
/// (`topic_state_machine::tier_candidates`).
struct tier_candidate {
    std::uint64_t _topic_id = 0;
    std::uint32_t _partition = 0;
    record_segment_descriptor _segment{};
};

/// Which topic and subscription ids a state machine hands out: `offset`
/// plus a multiple of `stride`. Topics spread over several groups
/// (`sns_topic_groups.hpp`) give group `i` of `n` the space `{n, i}`, so
/// an id names its group without a lookup; one group keeps `{1, 0}`, the
/// ids 1, 2, 3 it always handed out.
struct topic_id_space {
    std::uint64_t _stride = 1;
    std::uint64_t _offset = 0;

    /// The `n`-th id of the space (n from 1).
    [[nodiscard]] constexpr auto id(std::uint64_t n) const noexcept -> std::uint64_t {
        return n * _stride + _offset;
    }
    [[nodiscard]] constexpr auto valid() const noexcept -> bool {
        return _stride > 0 && _offset < _stride;
    }
};

template<typename LogIndex = std::uint64_t>
requires log_index<LogIndex>
class topic_state_machine {
public:
    topic_state_machine() = default;
    explicit topic_state_machine(segment_store* store, segment_fetcher fetch = {})
        : _store(store), _fetch(std::move(fetch)) {}

    // ---- kythira::state_machine -------------------------------------------

    auto apply(const std::vector<std::byte>& command, LogIndex index) -> std::vector<std::byte> {
        if (!_store_reconciled) {
            // Nothing was restored before this first entry, so the Raft log
            // replays from its start and rewrites every publish log: what a
            // previous run left in the store goes first (an append at or
            // below a stream's last sequence is refused, and would halt
            // this replica's apply loop).
            drop_untracked_streams();
        }
        _last_applied_index = index;
        topic_command c;
        try {
            c = decode_command(command);
        } catch (const sns_codec_error&) {
            return encode_result({._status = apply_status::invalid});
        }
        return encode_result(std::visit([this](auto& v) { return this->apply_one(v); }, c));
    }

    [[nodiscard]] auto get_state() const -> std::vector<std::byte> { return serialize(); }

    auto restore_from_snapshot(const std::vector<std::byte>& snapshot_data, LogIndex index)
        -> void {
        topic_state_machine incoming;
        std::vector<record_segment_descriptor> active;
        incoming.deserialize(snapshot_data, active);
        if (_store != nullptr) {
            for (const auto& [key, p] : incoming._partitions) {
                // A tail past the snapshot (written before a crash, its
                // entries not yet re-applied) goes; the log replays it.
                _store->truncate_after(
                    publish_log_stream(key.first, key.second),
                    p._last_seq == 0 ? std::nullopt : std::optional{p._last_seq});
            }
            // Sealed segments the replica lacks are fetched too: delivery
            // reads the log here, and a missing segment would read as
            // absent records (messages skipped), not as an error.
            // A tiered one stays in object storage until a read wants it.
            for (const auto& [key, p] : incoming._partitions) {
                for (const auto& d : p._sealed) {
                    if (!p.is_tiered(d._first_seq)) {
                        active.push_back(d);
                    }
                }
            }
            for (const auto& d : active) {
                if (!_store->has_segment(d)) {
                    if (!_fetch) {
                        throw record_segment_error("sns: snapshot names an active segment of " +
                                                   d._stream +
                                                   " this node lacks, and no fetcher is set");
                    }
                    _fetch(d);
                }
            }
        }
        _next_topic_id = incoming._next_topic_id;
        _next_subscription_id = incoming._next_subscription_id;
        _next_lease_token = incoming._next_lease_token;
        _topics = std::move(incoming._topics);
        _topic_index = std::move(incoming._topic_index);
        _subscriptions = std::move(incoming._subscriptions);
        _subscription_index = std::move(incoming._subscription_index);
        _partitions = std::move(incoming._partitions);
        _dedup = std::move(incoming._dedup);
        _leases = std::move(incoming._leases);
        _cursors = std::move(incoming._cursors);
        _retries = std::move(incoming._retries);
        _replays = std::move(incoming._replays);
        _members = std::move(incoming._members);
        _signing_keys = std::move(incoming._signing_keys);
        _untier = std::move(incoming._untier);
        _last_applied_index = index;
        // A publish log the snapshot does not know (a topic first published
        // to after it, written before a crash) goes; the log replays it.
        drop_untracked_streams();
    }

    [[nodiscard]] auto last_applied_index() const noexcept -> LogIndex {
        return _last_applied_index;
    }

    // ---- queries (the front end and delivery workers, task 4 and 6) -------

    [[nodiscard]] auto find_topic(std::string_view account, std::string_view name) const
        -> const topic_record* {
        const auto it = _topic_index.find(std::pair{std::string(account), std::string(name)});
        return it == _topic_index.end() ? nullptr : topic_by_id(it->second);
    }

    [[nodiscard]] auto topic_by_id(std::uint64_t id) const -> const topic_record* {
        const auto it = _topics.find(id);
        return it == _topics.end() ? nullptr : &it->second;
    }

    /// Every topic's id, in order (delivery workers walk them, task 6).
    [[nodiscard]] auto topic_ids() const -> std::vector<std::uint64_t> {
        std::vector<std::uint64_t> out;
        out.reserve(_topics.size());
        for (const auto& [id, t] : _topics) {
            out.push_back(id);
        }
        return out;
    }

    /// An account's topics by name, after `start_after`, at most `limit`.
    [[nodiscard]] auto list_topics(std::string_view account, std::string_view start_after = {},
                                   std::size_t limit = SIZE_MAX) const
        -> std::vector<const topic_record*> {
        std::vector<const topic_record*> out;
        for (auto it = _topic_index.upper_bound(
                 std::pair{std::string(account), std::string(start_after)});
             it != _topic_index.end() && it->first.first == account && out.size() < limit; ++it) {
            out.push_back(topic_by_id(it->second));
        }
        return out;
    }

    [[nodiscard]] auto find_subscription(std::uint64_t id) const -> const subscription_record* {
        const auto t = _subscription_index.find(id);
        if (t == _subscription_index.end()) {
            return nullptr;
        }
        const auto it = _subscriptions.find(std::pair{t->second, id});
        return it == _subscriptions.end() ? nullptr : &it->second;
    }

    /// A topic's subscriptions by id.
    [[nodiscard]] auto subscriptions_of(std::uint64_t topic_id) const
        -> std::vector<const subscription_record*> {
        std::vector<const subscription_record*> out;
        for (auto it = _subscriptions.lower_bound(std::pair{topic_id, std::uint64_t{0}});
             it != _subscriptions.end() && it->first.first == topic_id; ++it) {
            out.push_back(&it->second);
        }
        return out;
    }

    /// Every subscription by id, after `after_id`, at most `limit`
    /// (ListSubscriptions pages through them).
    [[nodiscard]] auto subscriptions_after(std::uint64_t after_id, std::size_t limit) const
        -> std::vector<const subscription_record*> {
        std::vector<const subscription_record*> out;
        for (auto it = _subscription_index.upper_bound(after_id);
             it != _subscription_index.end() && out.size() < limit; ++it) {
            out.push_back(&_subscriptions.at(std::pair{it->second, it->first}));
        }
        return out;
    }

    /// The subscriptions one delivery partition serves.
    [[nodiscard]] auto subscriptions_in(const delivery_partition& p) const
        -> std::vector<const subscription_record*> {
        std::vector<const subscription_record*> out;
        const auto* t = topic_by_id(p._topic_id);
        if (t == nullptr) {
            return out;
        }
        for (const auto* s : subscriptions_of(p._topic_id)) {
            if (bucket_of(*t, s->_id) == p._bucket) {
                out.push_back(s);
            }
        }
        return out;
    }

    /// The bucket a subscription falls in.
    [[nodiscard]] static auto bucket_of(const topic_record& t, std::uint64_t subscription_id)
        -> std::uint32_t {
        return static_cast<std::uint32_t>(subscription_id % t._delivery_buckets);
    }

    [[nodiscard]] auto partition(std::uint64_t topic_id, std::uint32_t partition) const
        -> const partition_state* {
        const auto it = _partitions.find(std::pair{topic_id, partition});
        return it == _partitions.end() ? nullptr : &it->second;
    }

    [[nodiscard]] auto lease(const delivery_partition& p) const -> const lease_record* {
        const auto it = _leases.find(p);
        return it == _leases.end() ? nullptr : &it->second;
    }

    /// A subscription's last delivered sequence in a log partition; 0 when
    /// nothing has been delivered.
    [[nodiscard]] auto cursor(std::uint64_t subscription_id, std::uint32_t partition) const
        -> std::uint64_t {
        const auto it = _cursors.find(cursor_key{subscription_id, partition});
        return it == _cursors.end() ? 0 : it->second;
    }

    /// A subscription's pending retries in a log partition, by sequence.
    [[nodiscard]] auto retries_of(std::uint64_t subscription_id, std::uint32_t partition) const
        -> std::vector<std::pair<std::uint64_t, retry_record>> {
        std::vector<std::pair<std::uint64_t, retry_record>> out;
        for (auto it = _retries.lower_bound(retry_key{subscription_id, partition, 0});
             it != _retries.end() && std::get<0>(it->first) == subscription_id &&
             std::get<1>(it->first) == partition;
             ++it) {
            out.emplace_back(std::get<2>(it->first), it->second);
        }
        return out;
    }

    /// A subscription's replay in a log partition, if one was started.
    [[nodiscard]] auto replay(std::uint64_t subscription_id, std::uint32_t partition) const
        -> const replay_record* {
        const auto it = _replays.find(cursor_key{subscription_id, partition});
        return it == _replays.end() ? nullptr : &it->second;
    }

    /// The delivery layer's members, by id.
    [[nodiscard]] auto layer_members() const -> std::vector<layers::layer_member> {
        return _members.members();
    }

    /// The shared signing keys, oldest first.
    [[nodiscard]] auto signing_keys() const -> const signing_key_list& { return _signing_keys; }

    [[nodiscard]] auto find_dedup(std::uint64_t topic_id, std::string_view dedup_id) const
        -> const dedup_record* {
        const auto it = _dedup.find(std::pair{topic_id, std::string(dedup_id)});
        return it == _dedup.end() ? nullptr : &it->second;
    }

    [[nodiscard]] auto topic_count() const noexcept -> std::size_t { return _topics.size(); }
    [[nodiscard]] auto subscription_count() const noexcept -> std::size_t {
        return _subscriptions.size();
    }
    [[nodiscard]] auto next_topic_id() const noexcept -> std::uint64_t { return _next_topic_id; }

    /// Sets the ids this replica hands out; every replica of a group must
    /// be given the same space before it applies anything.
    auto set_id_space(topic_id_space space) -> void {
        if (!space.valid()) {
            throw std::invalid_argument("topic id space: offset must be below a nonzero stride");
        }
        _id_space = space;
    }
    [[nodiscard]] auto id_space() const noexcept -> topic_id_space { return _id_space; }
    [[nodiscard]] auto store() const noexcept -> segment_store* { return _store; }

    // ---- tiering (sns_tiering.hpp) ------------------------------------------

    /// Installs what `fetch_tiered` calls.
    auto set_tier_fetcher(tier_fetcher fetch) -> void { _tier_fetch = std::move(fetch); }

    /// The sealed segment of a log partition holding `seq`; nullptr when
    /// `seq` is in the active segment, trimmed, or past the end.
    [[nodiscard]] auto sealed_segment_at(std::uint64_t topic_id, std::uint32_t part,
                                         std::uint64_t seq) const
        -> const record_segment_descriptor* {
        const auto* p = partition(topic_id, part);
        if (p == nullptr) {
            return nullptr;
        }
        const auto it = std::lower_bound(
            p->_sealed.begin(), p->_sealed.end(), seq,
            [](const record_segment_descriptor& d, std::uint64_t s) { return d._last_seq < s; });
        return it == p->_sealed.end() || it->_first_seq > seq ? nullptr : &*it;
    }

    [[nodiscard]] auto is_tiered(const record_segment_descriptor& d) const -> bool {
        for (const auto& [key, p] : _partitions) {
            if (publish_log_stream(key.first, key.second) == d._stream) {
                return p.is_tiered(d._first_seq);
            }
        }
        return false;
    }

    /// Fetches a tiered segment back into the store; false without a
    /// fetcher or when the fetch failed.
    [[nodiscard]] auto fetch_tiered(const record_segment_descriptor& d) const -> bool {
        return _tier_fetch && _tier_fetch(d);
    }

    /// Sealed segments to tier: not tiered yet, passed by every
    /// subscription (so only a replay reads them again), and whose newest
    /// record is older than `sealed_before_ms`. Oldest first per partition.
    [[nodiscard]] auto tier_candidates(std::int64_t sealed_before_ms) const
        -> std::vector<tier_candidate> {
        std::vector<tier_candidate> out;
        for (const auto& [key, p] : _partitions) {
            const auto safe = delivered_through(key.first, key.second, p._last_seq);
            for (const auto& d : p._sealed) {
                if (d._last_seq > safe || d._last_timestamp_ms >= sealed_before_ms) {
                    break;
                }
                if (!p.is_tiered(d._first_seq)) {
                    out.push_back({key.first, key.second, d});
                }
            }
        }
        return out;
    }

    /// Active segments to seal for the tier (`seal_log_command`): holding
    /// records, passed by every subscription, and whose newest record is
    /// older than `sealed_before_ms`.
    [[nodiscard]] auto seal_candidates(std::int64_t sealed_before_ms) const
        -> std::vector<seal_log_command> {
        std::vector<seal_log_command> out;
        for (const auto& [key, p] : _partitions) {
            const auto act = active_descriptor(publish_log_stream(key.first, key.second));
            if (!act || act->_records == 0 || act->_last_timestamp_ms >= sealed_before_ms ||
                act->_last_seq > delivered_through(key.first, key.second, p._last_seq)) {
                continue;
            }
            out.push_back({key.first, key.second, act->_first_seq, act->_last_seq});
        }
        return out;
    }

    /// Every tiered segment still in a log.
    [[nodiscard]] auto tiered_segments() const -> std::vector<record_segment_descriptor> {
        std::vector<record_segment_descriptor> out;
        for (const auto& [key, p] : _partitions) {
            for (const auto& d : p._sealed) {
                if (p.is_tiered(d._first_seq)) {
                    out.push_back(d);
                }
            }
        }
        return out;
    }

    /// Tiered segments gone from their logs whose objects are still to be
    /// deleted.
    [[nodiscard]] auto untiered() const noexcept -> const std::vector<record_segment_descriptor>& {
        return _untier;
    }

    // ---- snapshot codec ---------------------------------------------------

    /// 2 adds replays, 3 the delivery layer's member list, 4 the shared
    /// signing keys and `AuthenticateOnUnsubscribe`, 5 tiered segments;
    /// older snapshots (without them) still restore.
    static constexpr std::uint8_t snapshot_version = 5;

    [[nodiscard]] auto serialize() const -> std::vector<std::byte> {
        codec::writer w;
        w.u8(snapshot_version)
            .u64(_next_topic_id)
            .u64(_next_subscription_id)
            .u64(_next_lease_token);
        w.u32(static_cast<std::uint32_t>(_topics.size()));
        for (const auto& [id, t] : _topics) {
            w.u64(t._id).str(t._account).str(t._name).boolean(t._fifo).u32(t._partitions);
            w.u32(t._delivery_buckets).i64(t._created_ms).strings(t._attributes).strings(t._tags);
        }
        w.u32(static_cast<std::uint32_t>(_subscriptions.size()));
        for (const auto& [key, s] : _subscriptions) {
            w.u64(s._id).u64(s._topic_id).str(s._protocol).str(s._endpoint).str(s._owner);
            w.strings(s._attributes).boolean(s._confirmed).str(s._token).i64(s._token_expires_ms);
            w.i64(s._created_ms).boolean(s._authenticate_on_unsubscribe);
        }
        w.u32(static_cast<std::uint32_t>(_partitions.size()));
        for (const auto& [key, p] : _partitions) {
            w.u64(key.first).u32(key.second).u64(p._last_seq).i64(p._last_timestamp_ms);
            w.u32(static_cast<std::uint32_t>(p._sealed.size()));
            for (const auto& d : p._sealed) {
                w.raw(encode_segment_descriptor(d));
            }
            const auto act = active_descriptor(publish_log_stream(key.first, key.second));
            w.boolean(act.has_value());
            if (act) {
                w.raw(encode_segment_descriptor(*act));
            }
        }
        w.u32(static_cast<std::uint32_t>(_dedup.size()));
        for (const auto& [key, d] : _dedup) {
            w.u64(key.first).str(key.second).str(d._message_id).u32(d._partition).u64(d._seq);
            w.i64(d._expires_ms);
        }
        w.u32(static_cast<std::uint32_t>(_leases.size()));
        for (const auto& [key, l] : _leases) {
            detail::put(w, key);
            w.str(l._owner).u64(l._token).i64(l._expires_ms);
        }
        w.u32(static_cast<std::uint32_t>(_cursors.size()));
        for (const auto& [key, seq] : _cursors) {
            w.u64(key.first).u32(key.second).u64(seq);
        }
        w.u32(static_cast<std::uint32_t>(_retries.size()));
        for (const auto& [key, r] : _retries) {
            w.u64(std::get<0>(key)).u32(std::get<1>(key)).u64(std::get<2>(key));
            w.u32(r._attempt).i64(r._next_ms);
        }
        w.u32(static_cast<std::uint32_t>(_replays.size()));
        for (const auto& [key, r] : _replays) {
            w.u64(key.first).u32(key.second).u64(r._policy_id).u64(r._end_seq);
            w.u64(r._resume_seq).boolean(r._done);
        }
        const auto members = layers::layer_membership_core::to_bytes(_members.to_json());
        w.bytes(members);
        w.u64(_signing_keys._adds).u32(static_cast<std::uint32_t>(_signing_keys._keys.size()));
        for (const auto& k : _signing_keys._keys) {
            w.str(k._id).i64(k._added_ms).bytes(k._sealed);
        }
        std::uint32_t tiered = 0;
        for (const auto& [key, p] : _partitions) {
            tiered += static_cast<std::uint32_t>(p._tiered.size());
        }
        w.u32(tiered);
        for (const auto& [key, p] : _partitions) {
            for (const auto first : p._tiered) {
                w.u64(key.first).u32(key.second).u64(first);
            }
        }
        w.u32(static_cast<std::uint32_t>(_untier.size()));
        for (const auto& d : _untier) {
            w.raw(encode_segment_descriptor(d));
        }
        return w.take();
    }

private:
    auto deserialize(std::span<const std::byte> blob,
                     std::vector<record_segment_descriptor>& active) -> void {
        codec::reader r(blob);
        const auto version = r.u8();
        if (version == 0 || version > snapshot_version) {
            throw sns_codec_error("sns codec: unknown snapshot version");
        }
        _next_topic_id = r.u64();
        _next_subscription_id = r.u64();
        _next_lease_token = r.u64();
        auto n = r.count(8);
        for (std::uint32_t i = 0; i < n; ++i) {
            topic_record t;
            t._id = r.u64();
            t._account = r.str();
            t._name = r.str();
            t._fifo = r.boolean();
            t._partitions = r.u32();
            t._delivery_buckets = r.u32();
            t._created_ms = r.i64();
            t._attributes = r.strings();
            t._tags = r.strings();
            if (t._partitions == 0 || t._delivery_buckets == 0) {
                throw sns_codec_error("sns codec: topic without partitions or buckets");
            }
            _topic_index[std::pair{t._account, t._name}] = t._id;
            _topics.insert_or_assign(t._id, std::move(t));
        }
        n = r.count(16);
        for (std::uint32_t i = 0; i < n; ++i) {
            subscription_record s;
            s._id = r.u64();
            s._topic_id = r.u64();
            s._protocol = r.str();
            s._endpoint = r.str();
            s._owner = r.str();
            s._attributes = r.strings();
            s._confirmed = r.boolean();
            s._token = r.str();
            s._token_expires_ms = r.i64();
            s._created_ms = r.i64();
            if (version >= 4) {
                s._authenticate_on_unsubscribe = r.boolean();
            }
            _subscription_index[s._id] = s._topic_id;
            _subscriptions.insert_or_assign(std::pair{s._topic_id, s._id}, std::move(s));
        }
        n = r.count(12);
        for (std::uint32_t i = 0; i < n; ++i) {
            const auto topic = r.u64();
            const auto part = r.u32();
            partition_state p;
            p._last_seq = r.u64();
            p._last_timestamp_ms = r.i64();
            const auto segs = r.count(1);
            for (std::uint32_t j = 0; j < segs; ++j) {
                p._sealed.push_back(descriptor(r));
            }
            if (r.boolean()) {
                active.push_back(descriptor(r));
            }
            _partitions.insert_or_assign(std::pair{topic, part}, std::move(p));
        }
        n = r.count(8);
        for (std::uint32_t i = 0; i < n; ++i) {
            const auto topic = r.u64();
            auto id = r.str();
            dedup_record d;
            d._message_id = r.str();
            d._partition = r.u32();
            d._seq = r.u64();
            d._expires_ms = r.i64();
            _dedup.insert_or_assign(std::pair{topic, std::move(id)}, std::move(d));
        }
        n = r.count(16);
        for (std::uint32_t i = 0; i < n; ++i) {
            const auto key = detail::get_partition(r);
            lease_record l;
            l._owner = r.str();
            l._token = r.u64();
            l._expires_ms = r.i64();
            _leases.insert_or_assign(key, std::move(l));
        }
        n = r.count(20);
        for (std::uint32_t i = 0; i < n; ++i) {
            const auto sub = r.u64();
            const auto part = r.u32();
            _cursors.insert_or_assign(cursor_key{sub, part}, r.u64());
        }
        n = r.count(32);
        for (std::uint32_t i = 0; i < n; ++i) {
            const auto sub = r.u64();
            const auto part = r.u32();
            const auto seq = r.u64();
            retry_record rr;
            rr._attempt = r.u32();
            rr._next_ms = r.i64();
            _retries.insert_or_assign(retry_key{sub, part, seq}, rr);
        }
        if (version >= 2) {
            n = r.count(37);
            for (std::uint32_t i = 0; i < n; ++i) {
                const auto sub = r.u64();
                const auto part = r.u32();
                replay_record rp;
                rp._policy_id = r.u64();
                rp._end_seq = r.u64();
                rp._resume_seq = r.u64();
                rp._done = r.boolean();
                _replays.insert_or_assign(cursor_key{sub, part}, rp);
            }
        }
        if (version >= 3) {
            const auto members = r.bytes();
            try {
                _members.from_json(boost::json::parse(std::string_view(
                    reinterpret_cast<const char*>(members.data()), members.size())));
            } catch (const std::exception& e) {
                throw sns_codec_error(std::string("sns codec: bad member list: ") + e.what());
            }
        }
        if (version >= 4) {
            _signing_keys._adds = r.u64();
            n = r.count(16);
            for (std::uint32_t i = 0; i < n; ++i) {
                shared_signing_key k;
                k._id = r.str();
                k._added_ms = r.i64();
                k._sealed = r.bytes();
                _signing_keys._keys.push_back(std::move(k));
            }
        }
        if (version >= 5) {
            n = r.count(20);
            for (std::uint32_t i = 0; i < n; ++i) {
                const auto topic = r.u64();
                const auto part = r.u32();
                const auto first = r.u64();
                const auto it = _partitions.find(std::pair{topic, part});
                if (it == _partitions.end()) {
                    throw sns_codec_error("sns codec: tiered segment of no partition");
                }
                auto& t = it->second._tiered;
                t.insert(std::upper_bound(t.begin(), t.end(), first), first);
            }
            n = r.count(1);
            for (std::uint32_t i = 0; i < n; ++i) {
                _untier.push_back(descriptor(r));
            }
        }
        r.expect_end("snapshot");
    }

    static auto descriptor(codec::reader& r) -> record_segment_descriptor {
        auto d = decode_segment_descriptor(r.rest());
        if (!d) {
            throw sns_codec_error("sns codec: bad segment descriptor");
        }
        return std::move(*d);
    }

    [[nodiscard]] auto active_descriptor(const std::string& stream) const
        -> std::optional<record_segment_descriptor> {
        if (_store == nullptr) {
            return std::nullopt;
        }
        auto local = _store->local_segments(stream);
        if (local.empty() || local.back()._sealed) {
            return std::nullopt;
        }
        return std::move(local.back());
    }

    static auto refuse(apply_status s, std::string detail = {}) -> apply_result {
        return {._status = s, ._detail = std::move(detail)};
    }

    auto topic_at(std::string_view account, std::string_view name) -> topic_record* {
        return const_cast<topic_record*>(std::as_const(*this).find_topic(account, name));
    }

    auto subscription_at(std::uint64_t id) -> subscription_record* {
        return const_cast<subscription_record*>(std::as_const(*this).find_subscription(id));
    }

    // ---- topics -------------------------------------------------------------

    auto apply_one(const create_topic_command& c) -> apply_result {
        if (const auto* t = find_topic(c._account, c._name)) {
            if (t->_attributes != c._attributes || t->_fifo != c._fifo) {
                return refuse(apply_status::topic_exists_with_different_attributes);
            }
            if (t->_tags != c._tags) {
                return refuse(apply_status::topic_exists_with_different_tags);
            }
            return {._id = t->_id, ._existing = true};
        }
        if (c._partitions == 0 || c._partitions > k_max_partitions || c._delivery_buckets == 0 ||
            c._delivery_buckets > k_max_delivery_buckets) {
            return refuse(apply_status::invalid_parameter, "partitions or delivery buckets");
        }
        topic_record t;
        t._id = _id_space.id(++_next_topic_id);
        t._account = c._account;
        t._name = c._name;
        t._fifo = c._fifo;
        t._partitions = c._partitions;
        t._delivery_buckets = c._delivery_buckets;
        t._created_ms = c._now_ms;
        t._attributes = c._attributes;
        t._tags = c._tags;
        for (std::uint32_t p = 0; p < t._partitions; ++p) {
            _partitions.emplace(std::pair{t._id, p}, partition_state{});
        }
        const auto id = t._id;
        _topic_index[std::pair{t._account, t._name}] = id;
        _topics.emplace(id, std::move(t));
        return {._id = id};
    }

    auto apply_one(const delete_topic_command& c) -> apply_result {
        const auto* t = find_topic(c._account, c._name);
        if (t == nullptr) {
            return {};
        }
        const auto id = t->_id;
        const auto partitions = t->_partitions;
        for (auto it = _subscriptions.lower_bound(std::pair{id, std::uint64_t{0}});
             it != _subscriptions.end() && it->first.first == id;) {
            drop_delivery_state(it->first.second);
            _subscription_index.erase(it->first.second);
            it = _subscriptions.erase(it);
        }
        for (std::uint32_t p = 0; p < partitions; ++p) {
            if (const auto it = _partitions.find(std::pair{id, p}); it != _partitions.end()) {
                untier_all(it->second);
            }
            _partitions.erase(std::pair{id, p});
            if (_store != nullptr) {
                _store->drop_stream(publish_log_stream(id, p));
            }
        }
        std::erase_if(_dedup, [id](const auto& e) { return e.first.first == id; });
        std::erase_if(_leases, [id](const auto& e) { return e.first._topic_id == id; });
        _topic_index.erase(std::pair{c._account, c._name});
        _topics.erase(id);
        return {._id = id};
    }

    auto apply_one(const set_topic_attribute_command& c) -> apply_result {
        auto* t = topic_at(c._account, c._name);
        if (t == nullptr) {
            return refuse(apply_status::topic_not_found);
        }
        t->_attributes.insert_or_assign(c._key, c._value);
        return {._id = t->_id};
    }

    auto apply_one(const tag_topic_command& c) -> apply_result {
        auto* t = topic_at(c._account, c._name);
        if (t == nullptr) {
            return refuse(apply_status::topic_not_found);
        }
        for (const auto& [k, v] : c._set) {
            t->_tags.insert_or_assign(k, v);
        }
        for (const auto& k : c._remove) {
            t->_tags.erase(k);
        }
        return {._id = t->_id};
    }

    // ---- subscriptions ------------------------------------------------------

    auto apply_one(const subscribe_command& c) -> apply_result {
        const auto* t = find_topic(c._account, c._name);
        if (t == nullptr) {
            return refuse(apply_status::topic_not_found);
        }
        for (auto it = _subscriptions.lower_bound(std::pair{t->_id, std::uint64_t{0}});
             it != _subscriptions.end() && it->first.first == t->_id; ++it) {
            auto& s = it->second;
            if (s._protocol != c._protocol || s._endpoint != c._endpoint) {
                continue;
            }
            if (s._attributes != c._attributes) {
                return refuse(apply_status::subscription_exists_with_different_attributes);
            }
            if (!s._confirmed && c._needs_confirmation) {
                s._token = c._token;
                s._token_expires_ms = c._now_ms + k_confirmation_window_ms;
            }
            return {._id = s._id, ._existing = true};
        }
        subscription_record s;
        s._id = _id_space.id(++_next_subscription_id);
        s._topic_id = t->_id;
        s._protocol = c._protocol;
        s._endpoint = c._endpoint;
        s._owner = c._owner;
        s._attributes = c._attributes;
        s._confirmed = !c._needs_confirmation;
        if (c._needs_confirmation) {
            s._token = c._token;
            s._token_expires_ms = c._now_ms + k_confirmation_window_ms;
        }
        s._created_ms = c._now_ms;
        const auto id = s._id;
        _subscription_index[id] = t->_id;
        _subscriptions.emplace(std::pair{t->_id, id}, std::move(s));
        return {._id = id};
    }

    auto apply_one(const confirm_subscription_command& c) -> apply_result {
        const auto* t = find_topic(c._account, c._name);
        if (t == nullptr) {
            return refuse(apply_status::topic_not_found);
        }
        if (c._token.empty()) {
            return refuse(apply_status::invalid_token);
        }
        for (auto it = _subscriptions.lower_bound(std::pair{t->_id, std::uint64_t{0}});
             it != _subscriptions.end() && it->first.first == t->_id; ++it) {
            auto& s = it->second;
            if (!s._confirmed && s._token == c._token && c._now_ms < s._token_expires_ms) {
                s._confirmed = true;
                s._authenticate_on_unsubscribe = c._authenticate_on_unsubscribe;
                s._token.clear();
                s._token_expires_ms = 0;
                return {._id = s._id};
            }
        }
        return refuse(apply_status::invalid_token);
    }

    auto apply_one(const unsubscribe_command& c) -> apply_result {
        const auto t = _subscription_index.find(c._subscription_id);
        if (t == _subscription_index.end()) {
            return refuse(apply_status::subscription_not_found);
        }
        drop_delivery_state(c._subscription_id);
        _subscriptions.erase(std::pair{t->second, c._subscription_id});
        _subscription_index.erase(t);
        return {._id = c._subscription_id};
    }

    auto apply_one(const set_subscription_attribute_command& c) -> apply_result {
        auto* s = subscription_at(c._subscription_id);
        if (s == nullptr) {
            return refuse(apply_status::subscription_not_found);
        }
        s->_attributes.insert_or_assign(c._key, c._value);
        return {._id = s->_id};
    }

    /// A subscription's cursors and retry state, in every partition.
    auto drop_delivery_state(std::uint64_t subscription_id) -> void {
        std::erase_if(_cursors, [subscription_id](const auto& e) {
            return e.first.first == subscription_id;
        });
        _retries.erase(_retries.lower_bound(retry_key{subscription_id, 0, 0}),
                       _retries.lower_bound(retry_key{subscription_id + 1, 0, 0}));
        std::erase_if(_replays, [subscription_id](const auto& e) {
            return e.first.first == subscription_id;
        });
    }

    // ---- publishing ---------------------------------------------------------

    auto apply_one(const publish_command& c) -> apply_result {
        const auto* t = find_topic(c._account, c._name);
        if (t == nullptr) {
            return refuse(apply_status::topic_not_found);
        }
        if (c._entries.empty() || c._entries.size() > k_max_publish_entries) {
            return refuse(apply_status::invalid_parameter, "entries");
        }
        const auto topic_id = t->_id;
        std::erase_if(_dedup, [&](const auto& e) {
            return e.first.first == topic_id && e.second._expires_ms <= c._now_ms;
        });

        apply_result out{._id = topic_id};
        // Accepted entries per partition, appended together in entry order.
        std::map<std::uint32_t, std::vector<std::pair<std::uint64_t, std::vector<std::byte>>>>
            appends;
        std::map<std::uint32_t, std::int64_t> stamps;
        // What this command changes before its records are in the store, so
        // a store that fails the append leaves no trace of the entry (see
        // below): each partition's counters as they were, and the FIFO
        // deduplication ids it adds.
        std::map<std::uint32_t, std::pair<std::uint64_t, std::int64_t>> before;
        std::vector<std::string> added_dedup;
        for (const auto& e : c._entries) {
            publish_entry_result r{._partition = e._partition, ._message_id = e._message_id};
            if (e._partition >= t->_partitions || e._message_id.empty() ||
                (t->_fifo && (e._group_id.empty() || e._dedup_id.empty()))) {
                r._status = publish_status::invalid_parameter;
                out._entries.push_back(std::move(r));
                continue;
            }
            if (t->_fifo) {
                if (const auto* d = find_dedup(topic_id, e._dedup_id)) {
                    r._status = publish_status::duplicate;
                    r._partition = d->_partition;
                    r._seq = d->_seq;
                    r._message_id = d->_message_id;
                    out._entries.push_back(std::move(r));
                    continue;
                }
            }
            auto& p = _partitions[std::pair{topic_id, e._partition}];
            before.try_emplace(e._partition, p._last_seq, p._last_timestamp_ms);
            r._seq = ++p._last_seq;
            p._last_timestamp_ms = std::max(p._last_timestamp_ms, c._now_ms);
            stamps[e._partition] = p._last_timestamp_ms;
            if (t->_fifo) {
                _dedup.insert_or_assign(std::pair{topic_id, e._dedup_id},
                                        dedup_record{._message_id = e._message_id,
                                                     ._partition = e._partition,
                                                     ._seq = r._seq,
                                                     ._expires_ms = c._now_ms + k_dedup_window_ms});
                added_dedup.push_back(e._dedup_id);
            }
            appends[e._partition].emplace_back(
                r._seq, encode_stored_message(e._message_id, t->_fifo ? e._group_id : "",
                                              t->_fifo ? e._dedup_id : "", e._payload));
            out._entries.push_back(std::move(r));
        }
        if (_store != nullptr && !appends.empty()) {
            // A store can fail an append: a publish log on a segment node's
            // volume is unreachable while that node restarts. The Raft host
            // then halts this replica's apply at the entry and applies it
            // again on every heartbeat until it goes through, so the entry
            // must leave nothing behind: a sequence number taken twice puts
            // this replica's log one record off its peers', and a delivery
            // worker that reads a cursor from one and records from the
            // other skips a message. The counters and deduplication ids go
            // back, and the next try skips what an earlier one did get into
            // the store (an append whose answer was lost, or one partition
            // of several). The failure is apply_deferred: the entry is
            // committed, so the client waits for its answer.
            try {
                for (const auto& [part, records] : appends) {
                    const auto stream = publish_log_stream(topic_id, part);
                    const auto have = _append_failed
                                          ? std::optional(_store->last_seq(stream).value_or(0))
                                          : std::nullopt;
                    std::vector<segment_record_view> views;
                    views.reserve(records.size());
                    for (const auto& [seq, bytes] : records) {
                        if (!have || seq > *have) {
                            views.push_back(
                                {._seq = seq, ._timestamp_ms = stamps[part], ._data = bytes});
                        }
                    }
                    auto& sealed = _partitions[std::pair{topic_id, part}]._sealed;
                    if (have) {
                        // Segments an earlier try sealed, whose descriptors
                        // went with its lost answer.
                        std::set<std::uint64_t> known;
                        for (const auto& d : sealed) {
                            known.insert(d._first_seq);
                        }
                        for (auto& d : _store->local_segments(stream)) {
                            if (d._sealed && !known.contains(d._first_seq)) {
                                sealed.push_back(std::move(d));
                            }
                        }
                    }
                    if (views.empty()) {
                        continue;
                    }
                    auto res = _store->append(stream, views);
                    sealed.insert(sealed.end(), std::make_move_iterator(res._sealed.begin()),
                                  std::make_move_iterator(res._sealed.end()));
                }
                _store->barrier();
            } catch (const std::exception& e) {
                for (const auto& [part, was] : before) {
                    auto& p = _partitions[std::pair{topic_id, part}];
                    p._last_seq = was.first;
                    p._last_timestamp_ms = was.second;
                }
                for (const auto& id : added_dedup) {
                    _dedup.erase(std::pair{topic_id, id});
                }
                _append_failed = true;
                throw kythira::apply_deferred(std::string("sns: publish log: ") + e.what());
            }
            _append_failed = false;
        }
        return out;
    }

    // ---- delivery leases, cursors and retries -------------------------------

    [[nodiscard]] auto valid_partition(const delivery_partition& p) const -> bool {
        const auto* t = topic_by_id(p._topic_id);
        return t != nullptr && p._partition < t->_partitions && p._bucket < t->_delivery_buckets;
    }

    auto apply_one(const acquire_lease_command& c) -> apply_result {
        if (!valid_partition(c._partition)) {
            return refuse(apply_status::topic_not_found);
        }
        if (c._owner.empty() || c._duration_ms <= 0) {
            return refuse(apply_status::invalid_parameter, "owner or duration");
        }
        auto it = _leases.find(c._partition);
        if (it != _leases.end() && it->second._owner != c._owner &&
            it->second._expires_ms > c._now_ms) {
            return refuse(apply_status::lease_held, it->second._owner);
        }
        if (it != _leases.end() && it->second._owner == c._owner &&
            it->second._expires_ms > c._now_ms) {
            // The holder asking again (a restart under the same name) keeps
            // its token, so nothing it committed is fenced off.
            it->second._expires_ms = c._now_ms + c._duration_ms;
            return {._id = it->second._token, ._existing = true};
        }
        lease_record l{._owner = c._owner,
                       ._token = ++_next_lease_token,
                       ._expires_ms = c._now_ms + c._duration_ms};
        const auto token = l._token;
        _leases.insert_or_assign(c._partition, std::move(l));
        return {._id = token};
    }

    [[nodiscard]] auto holds(const delivery_partition& p, std::string_view owner,
                             std::uint64_t token) const -> bool {
        const auto it = _leases.find(p);
        return it != _leases.end() && it->second._token == token && it->second._owner == owner;
    }

    auto apply_one(const renew_lease_command& c) -> apply_result {
        if (!holds(c._partition, c._owner, c._token)) {
            return refuse(apply_status::lease_lost);
        }
        if (c._duration_ms <= 0) {
            return refuse(apply_status::invalid_parameter, "duration");
        }
        _leases[c._partition]._expires_ms = c._now_ms + c._duration_ms;
        return {._id = c._token};
    }

    auto apply_one(const release_lease_command& c) -> apply_result {
        if (!holds(c._partition, c._owner, c._token)) {
            return refuse(apply_status::lease_lost);
        }
        _leases.erase(c._partition);
        return {._id = c._token};
    }

    auto apply_one(const commit_delivery_command& c) -> apply_result {
        if (!holds(c._partition, c._owner, c._token)) {
            return refuse(apply_status::lease_lost);
        }
        const auto* t = topic_by_id(c._partition._topic_id);
        const auto* p = partition(c._partition._topic_id, c._partition._partition);
        if (t == nullptr || p == nullptr) {
            return refuse(apply_status::topic_not_found);
        }
        // Validate everything first: the commit is all or nothing.
        const auto served = [&](std::uint64_t sub, std::uint64_t seq) {
            const auto* s = find_subscription(sub);
            return s != nullptr && s->_topic_id == t->_id &&
                   bucket_of(*t, sub) == c._partition._bucket && seq >= 1 && seq <= p->_last_seq;
        };
        for (const auto& u : c._cursors) {
            if (!served(u._subscription_id, u._seq)) {
                return refuse(apply_status::invalid_parameter, "cursor");
            }
        }
        for (const auto& u : c._retries) {
            if (!served(u._subscription_id, u._seq)) {
                return refuse(apply_status::invalid_parameter, "retry");
            }
        }
        for (const auto& u : c._cleared) {
            if (!served(u._subscription_id, u._seq)) {
                return refuse(apply_status::invalid_parameter, "cleared retry");
            }
        }
        const auto part = c._partition._partition;
        for (const auto& u : c._cursors) {
            auto& cur = _cursors[cursor_key{u._subscription_id, part}];
            cur = std::max(cur, u._seq);
        }
        for (const auto& u : c._cleared) {
            _retries.erase(retry_key{u._subscription_id, part, u._seq});
        }
        for (const auto& u : c._retries) {
            _retries.insert_or_assign(retry_key{u._subscription_id, part, u._seq},
                                      retry_record{._attempt = u._attempt, ._next_ms = u._next_ms});
        }
        return {._id = c._token};
    }

    // ---- trimming and replays -----------------------------------------------

    /// The highest sequence every subscription of the topic is done with in
    /// a partition: below every cursor and every waiting retry.
    [[nodiscard]] auto delivered_through(std::uint64_t topic_id, std::uint32_t part,
                                         std::uint64_t last) const -> std::uint64_t {
        auto safe = last;
        for (auto it = _subscriptions.lower_bound(std::pair{topic_id, std::uint64_t{0}});
             it != _subscriptions.end() && it->first.first == topic_id; ++it) {
            const auto sub = it->first.second;
            safe = std::min(safe, cursor(sub, part));
            const auto r = _retries.lower_bound(retry_key{sub, part, 0});
            if (r != _retries.end() && std::get<0>(r->first) == sub &&
                std::get<1>(r->first) == part) {
                safe = std::min(safe, std::get<2>(r->first) - 1);
            }
        }
        return safe;
    }

    auto apply_one(const trim_log_command& c) -> apply_result {
        const auto* t = topic_by_id(c._topic_id);
        auto it = _partitions.find(std::pair{c._topic_id, c._partition});
        if (t == nullptr || it == _partitions.end()) {
            return refuse(apply_status::topic_not_found);
        }
        auto& p = it->second;
        const auto safe = delivered_through(c._topic_id, c._partition, p._last_seq);
        std::size_t n = 0;
        while (n < p._sealed.size()) {
            const auto& d = p._sealed[n];
            if (d._last_seq > safe ||
                (c._retention_ms > 0 && d._last_timestamp_ms > c._now_ms - c._retention_ms)) {
                break;
            }
            ++n;
        }
        if (n == 0) {
            return {._id = 0};
        }
        const auto before = p._sealed[n - 1]._last_seq + 1;
        if (_store != nullptr) {
            static_cast<void>(
                _store->trim_before(publish_log_stream(c._topic_id, c._partition), before));
        }
        for (std::size_t i = 0; i < n; ++i) {
            if (p.is_tiered(p._sealed[i]._first_seq)) {
                _untier.push_back(p._sealed[i]);
            }
        }
        std::erase_if(p._tiered, [before](std::uint64_t first) { return first < before; });
        p._sealed.erase(p._sealed.begin(), p._sealed.begin() + static_cast<std::ptrdiff_t>(n));
        return {._id = before};
    }

    // ---- tiering ------------------------------------------------------------

    auto apply_one(const tier_segment_command& c) -> apply_result {
        auto it = _partitions.find(std::pair{c._topic_id, c._partition});
        if (it == _partitions.end()) {
            return refuse(apply_status::topic_not_found);
        }
        auto& p = it->second;
        const auto d = std::find_if(
            p._sealed.begin(), p._sealed.end(),
            [&c](const record_segment_descriptor& s) { return s._first_seq == c._first_seq; });
        if (d == p._sealed.end() || d->_sha256 != c._sha256) {
            return refuse(apply_status::invalid_parameter, "no such sealed segment");
        }
        if (!p.is_tiered(c._first_seq)) {
            p._tiered.insert(std::upper_bound(p._tiered.begin(), p._tiered.end(), c._first_seq),
                             c._first_seq);
            if (_store != nullptr) {
                static_cast<void>(_store->remove_segment(d->_stream, c._first_seq));
            }
        }
        return {._id = c._first_seq};
    }

    auto apply_one(const seal_log_command& c) -> apply_result {
        auto it = _partitions.find(std::pair{c._topic_id, c._partition});
        if (it == _partitions.end()) {
            return refuse(apply_status::topic_not_found);
        }
        const auto stream = publish_log_stream(c._topic_id, c._partition);
        const auto act = active_descriptor(stream);
        if (!act || act->_first_seq != c._first_seq || act->_last_seq != c._last_seq ||
            act->_records == 0) {
            return {._id = 0};
        }
        std::optional<record_segment_descriptor> d;
        try {
            d = _store->seal(stream);
        } catch (const std::exception& e) {
            // As a failed append: nothing changed, apply it again later.
            throw kythira::apply_deferred(std::string("sns: publish log seal: ") + e.what());
        }
        if (d) {
            it->second._sealed.push_back(std::move(*d));
        }
        return {._id = c._first_seq};
    }

    auto apply_one(const forget_tiered_command& c) -> apply_result {
        std::erase_if(_untier, [&c](const record_segment_descriptor& d) {
            return d._stream == c._stream && d._first_seq == c._first_seq && d._sha256 == c._sha256;
        });
        return {._id = c._first_seq};
    }

    /// A partition's tiered segments, about to go with it, wait for their
    /// objects to be deleted.
    auto untier_all(partition_state& p) -> void {
        for (const auto& d : p._sealed) {
            if (p.is_tiered(d._first_seq)) {
                _untier.push_back(d);
            }
        }
        p._tiered.clear();
    }

    auto apply_one(const start_replay_command& c) -> apply_result {
        if (!holds(c._partition, c._owner, c._token)) {
            return refuse(apply_status::lease_lost);
        }
        const auto* t = topic_by_id(c._partition._topic_id);
        const auto* p = partition(c._partition._topic_id, c._partition._partition);
        const auto* s = find_subscription(c._subscription_id);
        if (t == nullptr || p == nullptr) {
            return refuse(apply_status::topic_not_found);
        }
        if (s == nullptr || s->_topic_id != t->_id ||
            bucket_of(*t, s->_id) != c._partition._bucket) {
            return refuse(apply_status::subscription_not_found);
        }
        if (c._start_seq == 0 || c._start_seq > p->_last_seq + 1 || c._end_seq + 1 < c._start_seq ||
            c._end_seq > p->_last_seq) {
            return refuse(apply_status::invalid_parameter, "replay range");
        }
        const auto part = c._partition._partition;
        const cursor_key key{c._subscription_id, part};
        auto& cur = _cursors[key];
        auto resume = cur;
        if (const auto it = _replays.find(key); it != _replays.end() && !it->second._done) {
            // A replay replacing one still running resumes where the first
            // would have.
            resume = std::max(resume, it->second._resume_seq);
        }
        cur = c._start_seq - 1;
        _retries.erase(_retries.lower_bound(retry_key{c._subscription_id, part, c._start_seq}),
                       _retries.lower_bound(retry_key{c._subscription_id, part + 1, 0}));
        _replays.insert_or_assign(key, replay_record{._policy_id = c._policy_id,
                                                     ._end_seq = c._end_seq,
                                                     ._resume_seq = resume,
                                                     ._done = false});
        return {._id = c._token};
    }

    auto apply_one(const layer_membership_command& c) -> apply_result {
        if (!_members.apply_command(c._command)) {
            return refuse(apply_status::invalid_parameter, "membership command refused");
        }
        return {};
    }

    auto apply_one(const add_signing_key_command& c) -> apply_result {
        if (c._expect_adds != _signing_keys._adds) {
            return refuse(apply_status::stale);
        }
        if (c._key._id.empty() || c._key._sealed.empty()) {
            return refuse(apply_status::invalid_parameter, "signing key");
        }
        for (const auto& k : _signing_keys._keys) {
            if (k._id == c._key._id) {
                return refuse(apply_status::invalid_parameter, "signing key id in use");
            }
        }
        _signing_keys._keys.push_back(c._key);
        if (_signing_keys._keys.size() > k_max_signing_keys) {
            _signing_keys._keys.erase(_signing_keys._keys.begin());
        }
        return {._id = ++_signing_keys._adds};
    }

    auto apply_one(const finish_replay_command& c) -> apply_result {
        if (!holds(c._partition, c._owner, c._token)) {
            return refuse(apply_status::lease_lost);
        }
        const cursor_key key{c._subscription_id, c._partition._partition};
        const auto it = _replays.find(key);
        if (it == _replays.end()) {
            return refuse(apply_status::subscription_not_found);
        }
        auto& cur = _cursors[key];
        cur = std::max(cur, it->second._resume_seq);
        it->second._done = true;
        return {._id = c._token};
    }

    segment_store* _store = nullptr;
    segment_fetcher _fetch;
    tier_fetcher _tier_fetch;
    /// Tiered segments a trim or a topic deletion dropped, whose objects
    /// the leader's tiering pass deletes (`forget_tiered_command`).
    std::vector<record_segment_descriptor> _untier{};
    /// Whether the store has been brought in line with this state: by a
    /// restore, or by the first apply (which drops what no state names).
    bool _store_reconciled = false;
    /// The last publish failed in the store, so the next one may find some
    /// of its records already there (apply_one(publish_command)).
    bool _append_failed = false;

    /// Every publish log stream this state has written to.
    [[nodiscard]] auto publish_log_streams() const -> std::set<std::string> {
        std::set<std::string> out;
        for (const auto& [key, p] : _partitions) {
            out.insert(publish_log_stream(key.first, key.second));
        }
        return out;
    }

    /// Drops every publish log in the store this state does not name, then
    /// marks the store reconciled.
    void drop_untracked_streams() {
        if (_store != nullptr) {
            const auto known = publish_log_streams();
            for (const auto& stream : _store->streams()) {
                if (stream.starts_with("t/") && !known.contains(stream)) {
                    _store->drop_stream(stream);
                }
            }
        }
        _store_reconciled = true;
    }
    LogIndex _last_applied_index{};

    std::uint64_t _next_topic_id = 0;
    std::uint64_t _next_subscription_id = 0;
    topic_id_space _id_space{};
    std::uint64_t _next_lease_token = 0;
    std::map<std::uint64_t, topic_record> _topics;
    /// (account, name) -> topic id. Rebuilt from `_topics` on restore.
    std::map<std::pair<std::string, std::string>, std::uint64_t> _topic_index;
    /// (topic id, subscription id) -> subscription.
    std::map<std::pair<std::uint64_t, std::uint64_t>, subscription_record> _subscriptions;
    /// subscription id -> topic id. Rebuilt on restore.
    std::map<std::uint64_t, std::uint64_t> _subscription_index;
    std::map<std::pair<std::uint64_t, std::uint32_t>, partition_state> _partitions;
    /// (topic id, dedup id) -> the accepted message.
    std::map<std::pair<std::uint64_t, std::string>, dedup_record> _dedup;
    std::map<delivery_partition, lease_record> _leases;
    std::map<cursor_key, std::uint64_t> _cursors;
    std::map<retry_key, retry_record> _retries;
    std::map<cursor_key, replay_record> _replays;
    layers::layer_membership_core _members;
    signing_key_list _signing_keys;
};

}  // namespace kythira::sns
