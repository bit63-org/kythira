// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file sns_delivery.hpp
/// @brief Leased delivery workers (`.kiro/specs/sns-compatible-notifications/`
///        task 6, design "Delivery partitions and leases" and "FIFO",
///        Requirements 6.1 and 6.3-6.7).
///
/// A `delivery_worker` is one node's delivery role. Each `run_once()`:
///
/// 1. walks every delivery partition (topic, log partition, subscription
///    bucket) the worker `_owns`, renews the leases it holds once half
///    their time has passed, and tries to acquire the rest (one held by a
///    live worker elsewhere is skipped);
/// 2. on each partition it holds, first tries the retries that are due,
///    then reads new records from the publish log, from the lowest cursor
///    of the partition's subscriptions, at most `_batch_records` of them;
/// 3. commits the cursors, the new retry state and the retries it finished
///    in one `commit_delivery` under its lease token.
///
/// ### At least once
///
/// A cursor moves past a message only when every matching subscription
/// either took it or has it in retry state, and both are committed together
/// (Requirement 6.1). A worker that crashes, or whose commit does not land,
/// leaves the cursor where it was, so the next owner delivers those
/// messages again. A worker whose lease was taken over stops at its next
/// commit, which the state machine refuses (`lease_lost`).
///
/// ### Retries and dead-letter queues
///
/// A failed delivery is kept as retry state (attempts made, next time) by
/// the subscription's effective delivery policy (`sns_delivery_policy.hpp`),
/// so a new owner resumes the same schedule. When the retries are spent, or
/// a target refuses outright (an SQS queue that does not exist, email with
/// no relay), the message goes to the subscription's dead-letter queue (the
/// `deadLetterTargetArn` of its `RedrivePolicy`), or is dropped when there
/// is none (Requirement 6.6). The dead-letter message carries the body that
/// failed and `ErrorCode` and `ErrorMessage` attributes; task 12's
/// recordings check that layout against real SNS. A dead-letter send that
/// fails is kept and tried again every `_dead_letter_retry_ms`.
///
/// ### FIFO
///
/// One message per (group, subscription) is in flight (Requirement 6.7). A
/// message whose group already has an earlier message waiting in a
/// subscription's retry state is parked behind it as retry state with no
/// attempts made, and the retry pass delivers a subscription's retries in
/// sequence order, skipping a group once one of its messages is still
/// waiting. A slow subscriber therefore holds back only its own groups, and
/// the cursor keeps moving for the rest.
///
/// ### Subscriptions
///
/// A pending subscription gets no notifications: its cursor is moved to the
/// end of the log, so it starts with what is published after it is
/// confirmed. `throttlePolicy.maxReceivesPerSecond` is a token bucket per
/// subscription in the worker; a throttled subscription's cursor waits.
///
/// ### Signatures and encryption
///
/// Signatures come from `_sign` (`sns_signing.hpp`'s `use_keyring`; without
/// it the signature members are left out). Messages sealed under SSE are
/// opened by `_open` (`use_sse`). A message whose key cannot be had now (a
/// KMS outage) stops the pass at that message, with nothing after it
/// delivered or committed, and is tried again next pass; one that will
/// never open is dropped.
///
/// ### Archive and replay
///
/// The holder of a log partition's bucket 0 sends `trim_log_command` every
/// `_trim_interval_ms` with the FIFO topic's archive retention
/// (`sns_archive.hpp`): sealed segments every subscription has passed, and
/// that are older than the retention, go. A subscription whose
/// `ReplayPolicy` has not started in this partition has its replay started
/// (`start_replay_command`, which moves its cursor back); each pass then
/// stops at the replay's last message, and once the committed cursor
/// reaches it `finish_replay_command` moves the cursor on to where it
/// stood. New messages for that subscription wait until then.
///
/// ### Not here yet
///
/// Workers on their own nodes, with the state reached over the network, are
/// task 9's: they implement `delivery_state` remotely.

#include <kythira/sns/sns_archive.hpp>
#include <kythira/sns/sns_delivery_format.hpp>
#include <kythira/sns/sns_delivery_policy.hpp>
#include <kythira/sns/sns_filter_policy.hpp>
#include <kythira/sns/sns_message.hpp>
#include <kythira/sns/sns_service.hpp>
#include <kythira/sns/sns_sse.hpp>
#include <kythira/sns/sns_targets.hpp>
#include <kythira/sns/sns_topic_state_machine.hpp>

#include <raft/record_segment_store.hpp>

#include <boost/json.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace kythira::sns {

// ---- the state a worker reads and commits ---------------------------------

/// What a delivery worker needs of the topic state and the publish log.
/// Local today (`local_delivery_state`); a delivery node apart from the
/// data nodes reaches the same calls over the network (task 9).
class delivery_state {
public:
    delivery_state() = default;
    delivery_state(const delivery_state&) = delete;
    delivery_state(delivery_state&&) = delete;
    auto operator=(const delivery_state&) -> delivery_state& = delete;
    auto operator=(delivery_state&&) -> delivery_state& = delete;
    virtual ~delivery_state() = default;

    /// Commits a lease or delivery command; nullopt when it could not be
    /// committed.
    virtual auto submit(const topic_command& c) -> std::optional<apply_result> = 0;

    [[nodiscard]] virtual auto topic_ids() const -> std::vector<std::uint64_t> = 0;
    [[nodiscard]] virtual auto topic_by_id(std::uint64_t id) const
        -> std::optional<topic_record> = 0;
    [[nodiscard]] virtual auto subscriptions_in(const delivery_partition& p) const
        -> std::vector<subscription_record> = 0;
    [[nodiscard]] virtual auto cursor(std::uint64_t subscription_id, std::uint32_t partition) const
        -> std::uint64_t = 0;
    [[nodiscard]] virtual auto retries_of(std::uint64_t subscription_id,
                                          std::uint32_t partition) const
        -> std::vector<std::pair<std::uint64_t, retry_record>> = 0;
    /// The last sequence appended to a log partition; 0 when empty.
    [[nodiscard]] virtual auto last_seq(std::uint64_t topic_id, std::uint32_t partition) const
        -> std::uint64_t = 0;
    /// Up to `max_records` records of a log partition from `from_seq` on,
    /// in order. Records trimmed by retention are simply absent.
    [[nodiscard]] virtual auto read(std::uint64_t topic_id, std::uint32_t partition,
                                    std::uint64_t from_seq, std::size_t max_records) const
        -> std::vector<segment_record> = 0;
    /// A subscription's replay in a log partition, if one was started.
    [[nodiscard]] virtual auto replay(std::uint64_t subscription_id, std::uint32_t partition) const
        -> std::optional<replay_record> = 0;
    /// The first retained sequence of a log partition published at or
    /// after `timestamp_ms`; `last_seq + 1` when there is none.
    [[nodiscard]] virtual auto first_seq_at(std::uint64_t topic_id, std::uint32_t partition,
                                            std::int64_t timestamp_ms) const -> std::uint64_t = 0;
    /// The lease the replica records on a delivery partition, if any. A
    /// worker reads it before proposing to take the partition, so a lease
    /// another worker holds costs no Raft entry each pass. A state that
    /// cannot tell answers nullopt, and the worker proposes as before.
    [[nodiscard]] virtual auto lease_of(const delivery_partition& p) const
        -> std::optional<lease_record> {
        static_cast<void>(p);
        return std::nullopt;
    }
    /// The delivery layer's member list in the topic state (Requirement
    /// 10.4); empty from a state that does not keep one.
    [[nodiscard]] virtual auto layer_members() const -> std::vector<layers::layer_member> {
        return {};
    }
    /// The shared signing keys in the topic state (Requirement 7.3); none
    /// from a state that does not keep them.
    [[nodiscard]] virtual auto signing_keys() const -> signing_key_list { return {}; }
};

/// Up to `max_records` records of a log partition from `from_seq` on, from
/// the store `sm` appends to; what `delivery_state::read` answers on a node
/// that holds the replica.
///
/// A tiered segment holding `from_seq` is fetched back from object storage
/// first (`sns_tiering.hpp`). The store reads on past a segment it lacks,
/// so the answer stops at the first gap in the sequence, and the next read
/// starts there and fetches that segment: a missing segment reads as "not
/// yet", never as messages skipped. When a sealed segment holding
/// `from_seq` cannot be read now (its fetch failed), the answer is empty
/// and `unavailable` is set.
template<typename LogIndex>
[[nodiscard]] auto read_publish_log(const topic_state_machine<LogIndex>& sm, std::uint64_t topic_id,
                                    std::uint32_t partition, std::uint64_t from_seq,
                                    std::size_t max_records, bool* unavailable = nullptr)
    -> std::vector<segment_record> {
    auto* store = sm.store();
    if (store == nullptr) {
        return {};
    }
    const auto* sealed = sm.sealed_segment_at(topic_id, partition, from_seq);
    if (sealed != nullptr && !store->has_segment(*sealed) && sm.is_tiered(*sealed)) {
        static_cast<void>(sm.fetch_tiered(*sealed));
    }
    segment_read_limits limits;
    limits._max_records = max_records;
    auto recs = store->read(publish_log_stream(topic_id, partition), from_seq, limits)._records;
    if (sealed != nullptr && (recs.empty() || recs.front()._seq != from_seq)) {
        if (unavailable != nullptr) {
            *unavailable = true;
        }
        return {};
    }
    for (std::size_t i = 1; i < recs.size(); ++i) {
        if (recs[i]._seq != recs[i - 1]._seq + 1) {
            recs.resize(i);
            break;
        }
    }
    return recs;
}

/// `delivery_state::first_seq_at` from a replica: the first retained
/// sequence published at or after `timestamp_ms`; 0 when a segment it must
/// scan cannot be read now (a tiered one whose fetch failed).
template<typename LogIndex>
[[nodiscard]] auto first_publish_seq_at(const topic_state_machine<LogIndex>& sm,
                                        std::uint64_t topic_id, std::uint32_t partition,
                                        std::int64_t timestamp_ms) -> std::uint64_t {
    const auto* p = sm.partition(topic_id, partition);
    if (p == nullptr) {
        return 1;
    }
    // Timestamps never go down along a log, so the sealed segments'
    // descriptors find the segment, and a scan finds the record.
    std::uint64_t from = 1;
    for (const auto& d : p->_sealed) {
        if (d._last_timestamp_ms >= timestamp_ms) {
            from = d._first_seq;
            break;
        }
        from = d._last_seq + 1;
    }
    while (from <= p->_last_seq) {
        bool unavailable = false;
        const auto recs = read_publish_log(sm, topic_id, partition, from, 256, &unavailable);
        if (unavailable) {
            return 0;
        }
        if (recs.empty()) {
            break;
        }
        for (const auto& r : recs) {
            if (r._timestamp_ms >= timestamp_ms) {
                return r._seq;
            }
        }
        from = recs.back()._seq + 1;
    }
    return p->_last_seq + 1;
}

/// A worker on the node that holds the state machine and its publish log
/// (the co-located layout, design "Delivery partitions and leases").
template<typename LogIndex = std::uint64_t>
class local_delivery_state final : public delivery_state {
public:
    explicit local_delivery_state(local_topic_store<LogIndex>& store) : _store(store) {}

    auto submit(const topic_command& c) -> std::optional<apply_result> override {
        return _store.submit(c);
    }
    [[nodiscard]] auto topic_ids() const -> std::vector<std::uint64_t> override {
        return sm().topic_ids();
    }
    [[nodiscard]] auto topic_by_id(std::uint64_t id) const -> std::optional<topic_record> override {
        const auto* t = sm().topic_by_id(id);
        return t == nullptr ? std::nullopt : std::optional<topic_record>(*t);
    }
    [[nodiscard]] auto subscriptions_in(const delivery_partition& p) const
        -> std::vector<subscription_record> override {
        std::vector<subscription_record> out;
        for (const auto* s : sm().subscriptions_in(p)) {
            out.push_back(*s);
        }
        return out;
    }
    [[nodiscard]] auto cursor(std::uint64_t subscription_id, std::uint32_t partition) const
        -> std::uint64_t override {
        return sm().cursor(subscription_id, partition);
    }
    [[nodiscard]] auto retries_of(std::uint64_t subscription_id, std::uint32_t partition) const
        -> std::vector<std::pair<std::uint64_t, retry_record>> override {
        return sm().retries_of(subscription_id, partition);
    }
    [[nodiscard]] auto last_seq(std::uint64_t topic_id, std::uint32_t partition) const
        -> std::uint64_t override {
        const auto* p = sm().partition(topic_id, partition);
        return p == nullptr ? 0 : p->_last_seq;
    }
    [[nodiscard]] auto read(std::uint64_t topic_id, std::uint32_t partition, std::uint64_t from_seq,
                            std::size_t max_records) const -> std::vector<segment_record> override {
        return read_publish_log(sm(), topic_id, partition, from_seq, max_records);
    }
    [[nodiscard]] auto replay(std::uint64_t subscription_id, std::uint32_t partition) const
        -> std::optional<replay_record> override {
        const auto* r = sm().replay(subscription_id, partition);
        return r == nullptr ? std::nullopt : std::optional<replay_record>(*r);
    }
    [[nodiscard]] auto first_seq_at(std::uint64_t topic_id, std::uint32_t partition,
                                    std::int64_t timestamp_ms) const -> std::uint64_t override {
        return first_publish_seq_at(sm(), topic_id, partition, timestamp_ms);
    }
    [[nodiscard]] auto lease_of(const delivery_partition& p) const
        -> std::optional<lease_record> override {
        const auto* l = sm().lease(p);
        return l == nullptr ? std::nullopt : std::optional<lease_record>(*l);
    }
    [[nodiscard]] auto layer_members() const -> std::vector<layers::layer_member> override {
        return sm().layer_members();
    }
    [[nodiscard]] auto signing_keys() const -> signing_key_list override {
        return sm().signing_keys();
    }

private:
    [[nodiscard]] auto sm() const -> const topic_state_machine<LogIndex>& {
        return _store.machine();
    }
    local_topic_store<LogIndex>& _store;
};

// ---- configuration --------------------------------------------------------

struct delivery_config {
    /// This worker's lease owner name; unique per node.
    std::string _owner = "delivery";
    std::string _region = "us-east-1";
    std::string _partition = "aws";
    /// The service's public URL with its trailing `/`, which confirmation
    /// and unsubscribe links point at. Empty: `sns_endpoint(_region)`.
    std::string _public_endpoint{};
    std::int64_t _lease_ms = 30'000;
    /// The most log records one partition reads per pass.
    std::size_t _batch_records = 100;
    /// How long a failed dead-letter send waits before it is tried again.
    std::int64_t _dead_letter_retry_ms = 20'000;
    /// How often the holder of a log partition's bucket 0 trims it (task
    /// 8). 0 never trims.
    std::int64_t _trim_interval_ms = 60'000;
    /// Which delivery partitions this worker serves. Unset: every one (the
    /// co-located layout, where each node delivers what it holds).
    std::function<bool(const delivery_partition&)> _owns{};
    /// The signature members of a document, by the topic's signature
    /// version (`sns_signing.hpp`'s `use_keyring` sets both). Unset: none.
    std::function<std::optional<envelope_signature>(const topic_record&,
                                                    const notification_fields&)>
        _sign{};
    std::function<std::optional<envelope_signature>(const topic_record&,
                                                    const confirmation_fields&)>
        _sign_confirmation{};
    /// The published message bytes from a record (opens it under SSE;
    /// `use_sse`). Throws `payload_unavailable` to try again later and
    /// `payload_corrupt` to drop it. Unset: the payload is the message.
    std::function<std::vector<std::byte>(const topic_record&, const stored_message&)> _open{};
    std::function<std::int64_t()> _now_ms = service_detail::system_now_ms;

    [[nodiscard]] auto endpoint() const -> std::string {
        return _public_endpoint.empty() ? sns_endpoint(_region) : _public_endpoint;
    }
    [[nodiscard]] auto topic_arn(const topic_record& t) const -> std::string {
        return "arn:" + _partition + ":sns:" + _region + ":" + t._account + ":" + t._name;
    }
    [[nodiscard]] auto subscription_arn(const topic_record& t, const subscription_record& s) const
        -> std::string {
        return topic_arn(t) + ":" + service_detail::subscription_suffix(t._id, s._id);
    }
};

// ---- building requests ----------------------------------------------------

/// Whether an SQS queue ARN names a FIFO queue (its name ends `.fifo`).
[[nodiscard]] inline auto sqs_fifo_queue(std::string_view queue_arn) noexcept -> bool {
    return queue_arn.ends_with(".fifo");
}

namespace delivery_detail {

[[nodiscard]] inline auto attribute(const string_map& m, std::string_view key) -> std::string_view {
    const auto it = m.find(key);
    return it == m.end() ? std::string_view{} : std::string_view(it->second);
}

/// The text SNS appends to an `email` notification.
[[nodiscard]] inline auto email_footer(std::string_view unsubscribe) -> std::string {
    return "\n\n--\nIf you wish to stop receiving notifications from this topic, please click or "
           "visit the link below to unsubscribe:\n" +
           std::string(unsubscribe) + "\n";
}

inline constexpr std::string_view k_default_email_subject = "AWS Notification Message";

}  // namespace delivery_detail

/// The request one message makes to one subscription.
[[nodiscard]] inline auto build_delivery(const delivery_config& cfg, const topic_record& t,
                                         const subscription_record& s, const stored_message& sm,
                                         const published_message& m, std::uint64_t seq,
                                         const delivery_policy& policy) -> delivery_request {
    const auto& protocol = s._protocol;
    const bool raw = delivery_detail::attribute(s._attributes, "RawMessageDelivery") == "true";
    const auto topic_arn = cfg.topic_arn(t);
    const auto sub_arn = cfg.subscription_arn(t, s);

    notification_fields f;
    f._message_id = sm._message_id;
    if (t._fifo) {
        f._sequence_number = sns_sequence_number(seq);
    }
    f._topic_arn = topic_arn;
    f._subject = m._subject;
    f._message = message_for_protocol(m, protocol);
    f._timestamp_ms = m._timestamp_ms;
    f._unsubscribe_url = unsubscribe_url(cfg.endpoint(), sub_arn);
    f._attributes = m._attributes;
    if (cfg._sign) {
        f._signature = cfg._sign(t, f);
    }

    if (protocol == "sqs") {
        sqs_delivery d;
        d._queue_arn = s._endpoint;
        if (raw) {
            d._body = f._message;
            d._attributes = m._attributes;
        } else {
            d._body = notification_body(f);
        }
        // A FIFO topic's standard queue gets neither id: SQS refuses a
        // deduplication id on a standard queue.
        if (t._fifo && sqs_fifo_queue(s._endpoint)) {
            d._group_id = sm._group_id;
            d._dedup_id = sm._dedup_id;
        }
        return d;
    }
    if (protocol == "email" || protocol == "email-json") {
        email_delivery e;
        e._to = s._endpoint;
        e._subject = m._subject.value_or(std::string(delivery_detail::k_default_email_subject));
        e._json = protocol == "email-json";
        e._body = e._json ? notification_body(f)
                          : f._message + delivery_detail::email_footer(f._unsubscribe_url);
        return e;
    }
    // http and https. Lambda and Firehose subscriptions build this shape
    // too, but the worker refuses them before sending (no target yet).
    http_delivery h;
    h._url = s._endpoint;
    h._body = raw ? f._message : notification_body(f);
    h._headers = delivery_headers("Notification", f._message_id, topic_arn, sub_arn, raw);
    if (!policy._content_type.empty()) {
        for (auto& [name, value] : h._headers) {
            if (name == "content-type") {
                value = policy._content_type;
            }
        }
    }
    return h;
}

/// The `SubscriptionConfirmation` a pending subscription is sent: to an
/// HTTP or HTTPS endpoint, an SQS queue in another account, or an email
/// address.
[[nodiscard]] inline auto build_confirmation(const delivery_config& cfg, const topic_record& t,
                                             const subscription_record& s, std::string message_id)
    -> delivery_request {
    const auto topic_arn = cfg.topic_arn(t);
    confirmation_fields f;
    f._message_id = std::move(message_id);
    f._token = s._token;
    f._topic_arn = topic_arn;
    f._message = subscription_confirmation_message(topic_arn);
    f._subscribe_url = subscribe_url(cfg.endpoint(), topic_arn, s._token);
    f._timestamp_ms = cfg._now_ms();
    if (cfg._sign_confirmation) {
        f._signature = cfg._sign_confirmation(t, f);
    }
    if (s._protocol == "sqs") {
        sqs_delivery d{._queue_arn = s._endpoint, ._body = confirmation_body(f)};
        if (t._fifo && sqs_fifo_queue(s._endpoint)) {
            // A FIFO queue refuses a message without a group (SQS's
            // MissingParameter), so the confirmation of a FIFO topic's
            // subscription to one carries one: its own message id, so it
            // holds back no real group, and the same id deduplicates it.
            d._group_id = f._message_id;
            d._dedup_id = f._message_id;
        }
        return d;
    }
    if (s._protocol == "email" || s._protocol == "email-json") {
        email_delivery e;
        e._to = s._endpoint;
        e._subject = "AWS Notification - Subscription Confirmation";
        e._json = s._protocol == "email-json";
        e._body = e._json ? confirmation_body(f)
                          : f._message + "\n\nConfirm subscription:\n" + f._subscribe_url + "\n";
        return e;
    }
    http_delivery h;
    h._url = s._endpoint;
    h._body = confirmation_body(f);
    h._headers = delivery_headers("SubscriptionConfirmation", f._message_id, topic_arn, "", false);
    return h;
}

/// Sends one subscription its confirmation, once. A confirmation that does
/// not arrive is sent again by subscribing again, as on SNS.
inline auto send_confirmation(const delivery_targets& targets, const delivery_config& cfg,
                              const topic_record& t, const subscription_record& s)
    -> delivery_result {
    if (s._confirmed || s._token.empty()) {
        return delivery_result::ok();
    }
    return targets.deliver(build_confirmation(cfg, t, s, service_detail::random_uuid()));
}

/// Opens sealed messages with `sse`, which must outlive the worker. Call it
/// once `_region` and `_partition` are set: the topic ARN binds the seal.
inline auto use_sse(delivery_config& c, sns_sse& sse) -> void {
    c._open = [&sse, cfg = c](const topic_record& t, const stored_message& sm) {
        return sse.open(cfg.topic_arn(t), sm._message_id, sm._payload);
    };
}

// ---- the worker -----------------------------------------------------------

struct delivery_stats {
    std::uint64_t _delivered = 0;
    /// Failed attempts handed to retry state.
    std::uint64_t _retried = 0;
    /// FIFO messages parked behind an earlier message of their group.
    std::uint64_t _parked = 0;
    std::uint64_t _filtered = 0;
    std::uint64_t _dead_lettered = 0;
    /// Gave up with no dead-letter queue, or the queue refused.
    std::uint64_t _dropped = 0;
    std::uint64_t _throttled = 0;
    /// Messages whose key could not be had; tried again next pass.
    std::uint64_t _unavailable = 0;
    std::uint64_t _commits = 0;
    /// Passes that delivered nothing because an earlier commit still had
    /// no answer.
    std::uint64_t _commits_held = 0;
    std::uint64_t _leases_acquired = 0;
    std::uint64_t _leases_lost = 0;
    /// Trims that dropped at least one sealed segment.
    std::uint64_t _trims = 0;
    std::uint64_t _replays_started = 0;
    std::uint64_t _replays_finished = 0;
    /// Replays held back a pass because a tiered segment they start in
    /// could not be fetched.
    std::uint64_t _replays_waiting = 0;
    /// Publish-to-delivery time of the messages delivered, summed, and how
    /// many: the delivery layer's latency signal (Requirement 10.4).
    std::uint64_t _latency_ms_sum = 0;
    std::uint64_t _latency_samples = 0;

    auto operator+=(const delivery_stats& o) -> delivery_stats& {
        _delivered += o._delivered;
        _retried += o._retried;
        _parked += o._parked;
        _filtered += o._filtered;
        _dead_lettered += o._dead_lettered;
        _dropped += o._dropped;
        _throttled += o._throttled;
        _unavailable += o._unavailable;
        _trims += o._trims;
        _replays_started += o._replays_started;
        _replays_finished += o._replays_finished;
        _replays_waiting += o._replays_waiting;
        _commits += o._commits;
        _leases_acquired += o._leases_acquired;
        _leases_lost += o._leases_lost;
        _commits_held += o._commits_held;
        _latency_ms_sum += o._latency_ms_sum;
        _latency_samples += o._latency_samples;
        return *this;
    }
};

class delivery_worker {
public:
    delivery_worker(delivery_state& state, delivery_targets targets, delivery_config config)
        : _state(state), _targets(std::move(targets)), _config(std::move(config)) {}

    /// One pass over every partition this worker owns (see the file
    /// comment). Synchronous: the daemon calls it from its delivery thread.
    auto run_once() -> delivery_stats {
        delivery_stats stats;
        const auto now = _config._now_ms();
        std::set<delivery_partition> live;
        for (const auto id : _state.topic_ids()) {
            const auto t = _state.topic_by_id(id);
            if (!t) {
                continue;
            }
            for (std::uint32_t p = 0; p < t->_partitions; ++p) {
                for (std::uint32_t b = 0; b < t->_delivery_buckets; ++b) {
                    const delivery_partition dp{id, p, b};
                    if (_config._owns && !_config._owns(dp)) {
                        continue;
                    }
                    live.insert(dp);
                    if (!hold(dp, now, stats)) {
                        continue;
                    }
                    process(*t, dp, now, stats);
                }
            }
        }
        // Topics that went away take their leases with them.
        std::erase_if(_held, [&](const auto& e) { return !live.contains(e.first); });
        std::erase_if(_backlog, [&](const auto& e) { return !_held.contains(e.first); });
        std::erase_if(_trim_at, [&](const auto& e) {
            return !live.contains(delivery_partition{e.first.first, e.first.second, 0});
        });
        return stats;
    }

    /// Gives every lease back, as a drain does (task 10): another worker
    /// takes the partitions without waiting for them to expire. Everything
    /// delivered was committed by the pass that delivered it.
    auto release_all() -> void {
        // What went unanswered goes in first, or the next owner delivers
        // it again.
        for (const auto& [dp, c] : _unsent) {
            if (const auto h = _held.find(dp); h != _held.end() && h->second == c._token) {
                static_cast<void>(_state.submit(c));
            }
        }
        _unsent.clear();
        for (const auto& [dp, l] : _held) {
            static_cast<void>(_state.submit(
                release_lease_command{._partition = dp, ._owner = _config._owner, ._token = l}));
        }
        _held.clear();
        _backlog.clear();
    }

    /// While draining, the worker takes no partition it does not hold
    /// (task 10, Requirement 11.1); `release_all` then gives the rest back.
    auto set_draining(bool on) -> void { _draining = on; }
    [[nodiscard]] auto draining() const -> bool { return _draining; }

    /// Messages waiting on the partitions this worker holds, as its last
    /// pass over each saw them: per partition, the furthest any confirmed
    /// subscription is behind the log's end (Requirement 10.4).
    [[nodiscard]] auto backlog() const -> std::uint64_t {
        std::uint64_t out = 0;
        for (const auto& [dp, n] : _backlog) {
            out += n;
        }
        return out;
    }

    [[nodiscard]] auto held() const -> std::vector<delivery_partition> {
        std::vector<delivery_partition> out;
        for (const auto& [dp, l] : _held) {
            out.push_back(dp);
        }
        return out;
    }

private:
    struct bucket {
        double _tokens = 0;
        std::int64_t _at_ms = 0;
    };

    /// Per subscription, what this pass knows about it.
    struct sub_view {
        subscription_record _sub;
        delivery_policy _policy;
        std::optional<filter_policy> _filter;
        std::uint64_t _cursor = 0;
        std::uint64_t _new_cursor = 0;
        /// FIFO groups with a message still waiting in retry state.
        std::set<std::string> _blocked;
        bool _throttled = false;
        /// The last sequence of a replay this subscription is running: the
        /// pass goes no further until the replay finishes.
        std::optional<std::uint64_t> _replay_end;
    };

    // ---- leases -------------------------------------------------------------

    auto hold(const delivery_partition& dp, std::int64_t now, delivery_stats& stats) -> bool {
        if (const auto it = _held.find(dp); it != _held.end()) {
            if (now < _renew_at[dp]) {
                return true;
            }
            const auto r = _state.submit(renew_lease_command{._partition = dp,
                                                             ._owner = _config._owner,
                                                             ._token = it->second,
                                                             ._now_ms = now,
                                                             ._duration_ms = _config._lease_ms});
            if (r && r->_status == apply_status::ok) {
                _renew_at[dp] = now + _config._lease_ms / 2;
                return true;
            }
            if (r && r->_status == apply_status::lease_lost) {
                ++stats._leases_lost;
                _held.erase(it);
                return false;
            }
            // Not committed: keep delivering under the token we have; the
            // commit is the fence.
            return true;
        }
        if (_draining) {
            return false;
        }
        if (const auto l = _state.lease_of(dp);
            l && l->_owner != _config._owner && l->_expires_ms > now) {
            // Another worker's lease is live on the replica: proposing now
            // would only commit a refusal. Try again once it lapses.
            return false;
        }
        const auto r = _state.submit(acquire_lease_command{._partition = dp,
                                                           ._owner = _config._owner,
                                                           ._now_ms = now,
                                                           ._duration_ms = _config._lease_ms});
        if (!r || r->_status != apply_status::ok) {
            return false;
        }
        _held[dp] = r->_id;
        _renew_at[dp] = now + _config._lease_ms / 2;
        ++stats._leases_acquired;
        return true;
    }

    // ---- one partition ------------------------------------------------------

    auto process(const topic_record& t, const delivery_partition& dp, std::int64_t now,
                 delivery_stats& stats) -> void {
        commit_delivery_command c{
            ._partition = dp, ._owner = _config._owner, ._token = _held.at(dp)};
        if (!resubmit(dp, c._token, stats)) {
            return;
        }
        trim(t, dp, now, stats);
        const auto last = _state.last_seq(t._id, dp._partition);
        std::vector<sub_view> subs;
        for (auto& s : _state.subscriptions_in(dp)) {
            if (!s._confirmed) {
                if (_state.cursor(s._id, dp._partition) < last) {
                    c._cursors.push_back({s._id, last});
                }
                continue;
            }
            bool lost = false;
            const auto replay_end = replay(t, dp, s, last, lost, stats);
            if (lost) {
                return;
            }
            const auto cursor = _state.cursor(s._id, dp._partition);
            sub_view v;
            v._replay_end = replay_end;
            v._policy = effective_delivery_policy(
                s._protocol, delivery_detail::attribute(t._attributes, "DeliveryPolicy"),
                delivery_detail::attribute(s._attributes, "DeliveryPolicy"));
            if (const auto fp = delivery_detail::attribute(s._attributes, "FilterPolicy");
                !fp.empty()) {
                auto parsed =
                    filter_policy::parse(fp, parse_filter_scope(delivery_detail::attribute(
                                                 s._attributes, "FilterPolicyScope")));
                if (parsed.has_value()) {
                    v._filter = std::move(*parsed);
                }
            }
            v._cursor = cursor;
            v._new_cursor = cursor;
            v._sub = std::move(s);
            subs.push_back(std::move(v));
        }

        std::uint64_t behind = 0;
        for (const auto& v : subs) {
            behind = std::max(behind, last > v._cursor ? last - v._cursor : 0);
        }
        _backlog[dp] = behind;
        for (auto& v : subs) {
            retry_pass(t, dp, v, now, c, stats);
        }
        new_pass(t, dp, subs, now, c, stats);

        for (const auto& v : subs) {
            if (v._new_cursor > v._cursor) {
                c._cursors.push_back({v._sub._id, v._new_cursor});
            }
        }
        if (!c._cursors.empty() || !c._retries.empty() || !c._cleared.empty()) {
            const auto r = _state.submit(c);
            if (r && r->_status == apply_status::ok) {
                ++stats._commits;
            } else {
                if (r && r->_status == apply_status::lease_lost) {
                    ++stats._leases_lost;
                    _held.erase(dp);
                } else if (!r) {
                    // No answer (the group is electing, or its leader is
                    // still applying): what this pass delivered is kept and
                    // committed first next time, rather than delivered
                    // again on every pass until the group answers.
                    _unsent.insert_or_assign(dp, std::move(c));
                }
                // Not committed: the cursors stay. Another worker that
                // takes the partition delivers these messages again (at
                // least once).
                return;
            }
        }
        // A replay whose cursor reached its end jumps back to where the
        // subscription stood.
        for (const auto& v : subs) {
            if (!v._replay_end || v._new_cursor < *v._replay_end) {
                continue;
            }
            const auto r = _state.submit(finish_replay_command{._partition = dp,
                                                               ._owner = _config._owner,
                                                               ._token = _held.at(dp),
                                                               ._subscription_id = v._sub._id});
            if (r && r->_status == apply_status::ok) {
                ++stats._replays_finished;
            } else if (r && r->_status == apply_status::lease_lost) {
                ++stats._leases_lost;
                _held.erase(dp);
                return;
            }
        }
    }

    /// A commit this worker made under the lease it still holds and that
    /// went unanswered, tried again before anything is delivered: true when
    /// there is none or it went through, so the pass goes on. While the
    /// group does not answer, nothing is delivered again. A commit the
    /// group refused (a subscription gone meanwhile) or fenced is dropped,
    /// and the next pass delivers from the committed cursors as usual.
    auto resubmit(const delivery_partition& dp, std::uint64_t token, delivery_stats& stats)
        -> bool {
        const auto it = _unsent.find(dp);
        if (it == _unsent.end()) {
            return true;
        }
        if (it->second._token != token) {
            _unsent.erase(it);
            return true;
        }
        const auto r = _state.submit(it->second);
        if (!r) {
            ++stats._commits_held;
            return false;
        }
        _unsent.erase(it);
        if (r->_status == apply_status::ok) {
            ++stats._commits;
        } else if (r->_status == apply_status::lease_lost) {
            ++stats._leases_lost;
            _held.erase(dp);
            return false;
        }
        return true;
    }

    // ---- archive and replay (task 8) ----------------------------------------

    /// Trims a log partition every `_trim_interval_ms`: only the holder of
    /// its bucket 0 does, and the state machine keeps whatever a
    /// subscription in any bucket has not passed, or the archive policy
    /// still keeps.
    auto trim(const topic_record& t, const delivery_partition& dp, std::int64_t now,
              delivery_stats& stats) -> void {
        if (dp._bucket != 0 || _config._trim_interval_ms <= 0) {
            return;
        }
        auto& at = _trim_at[std::pair{t._id, dp._partition}];
        if (now < at) {
            return;
        }
        at = now + _config._trim_interval_ms;
        const auto r = _state.submit(trim_log_command{._topic_id = t._id,
                                                      ._partition = dp._partition,
                                                      ._now_ms = now,
                                                      ._retention_ms = topic_retention_ms(t)});
        if (r && r->_status == apply_status::ok && r->_id != 0) {
            ++stats._trims;
        }
    }

    /// The last sequence of the replay `s` runs in this partition, first
    /// starting the one its `ReplayPolicy` asks for when that has not
    /// started; nullopt when no replay runs. Sets `lost` when the lease
    /// went.
    auto replay(const topic_record& t, const delivery_partition& dp, const subscription_record& s,
                std::uint64_t last, bool& lost, delivery_stats& stats)
        -> std::optional<std::uint64_t> {
        auto rp = _state.replay(s._id, dp._partition);
        const auto text = delivery_detail::attribute(s._attributes, "ReplayPolicy");
        if (t._fifo && !text.empty()) {
            const auto id = replay_policy_id(text);
            const auto policy = parse_replay_policy(text);
            if (policy && (!rp || rp->_policy_id != id)) {
                const auto start = _state.first_seq_at(t._id, dp._partition, policy->_start_ms);
                const auto after = policy->_end_ms ? _state.first_seq_at(t._id, dp._partition,
                                                                         *policy->_end_ms + 1)
                                                   : last + 1;
                if (start == 0 || after == 0) {
                    // Part of the archive is in object storage and could
                    // not be fetched: hold this subscription where it is
                    // and start the replay on a later pass.
                    ++stats._replays_waiting;
                    return _state.cursor(s._id, dp._partition);
                }
                auto end = std::max(std::min(after - 1, last), start - 1);
                const auto r = _state.submit(start_replay_command{._partition = dp,
                                                                  ._owner = _config._owner,
                                                                  ._token = _held.at(dp),
                                                                  ._subscription_id = s._id,
                                                                  ._policy_id = id,
                                                                  ._start_seq = start,
                                                                  ._end_seq = end});
                if (r && r->_status == apply_status::lease_lost) {
                    ++stats._leases_lost;
                    _held.erase(dp);
                    lost = true;
                    return std::nullopt;
                }
                if (r && r->_status == apply_status::ok) {
                    ++stats._replays_started;
                    rp = _state.replay(s._id, dp._partition);
                }
            }
        }
        if (rp && !rp->_done) {
            return rp->_end_seq;
        }
        return std::nullopt;
    }

    /// A record's message; nullopt when it will never open. Lets
    /// `payload_unavailable` through.
    [[nodiscard]] auto open(const topic_record& t, const segment_record& rec,
                            stored_message& sm) const -> std::optional<published_message> {
        try {
            sm = decode_stored_message(rec._data);
            if (_config._open) {
                return decode_published_message(_config._open(t, sm));
            }
            if (is_sealed_payload(sm._payload)) {
                // Sealed, and this node cannot open it: wait for a node, or
                // a configuration, that can, rather than drop it.
                throw payload_unavailable("sns: sealed message and no SSE on this worker");
            }
            return decode_published_message(sm._payload);
        } catch (const sns_codec_error&) {
            return std::nullopt;
        } catch (const payload_corrupt&) {
            return std::nullopt;
        }
    }

    auto retry_pass(const topic_record& t, const delivery_partition& dp, sub_view& v,
                    std::int64_t now, commit_delivery_command& c, delivery_stats& stats) -> void {
        for (const auto& [seq, rr] : _state.retries_of(v._sub._id, dp._partition)) {
            const auto recs = _state.read(t._id, dp._partition, seq, 1);
            if (recs.empty() || recs.front()._seq != seq) {
                // Trimmed by retention while it waited.
                c._cleared.push_back({v._sub._id, seq});
                ++stats._dropped;
                continue;
            }
            stored_message sm;
            std::optional<published_message> m;
            try {
                m = open(t, recs.front(), sm);
            } catch (const payload_unavailable&) {
                ++stats._unavailable;
                continue;
            }
            if (!m) {
                c._cleared.push_back({v._sub._id, seq});
                ++stats._dropped;
                continue;
            }
            if (t._fifo && v._blocked.contains(sm._group_id)) {
                continue;
            }
            const auto keep_waiting = [&] {
                if (t._fifo) {
                    v._blocked.insert(sm._group_id);
                }
            };
            if (rr._next_ms > now) {
                keep_waiting();
                continue;
            }
            if (rr._attempt > v._policy._retry._num_retries) {
                // Retries spent; only the dead-letter send is left.
                const auto req = build_delivery(_config, t, v._sub, sm, *m, seq, v._policy);
                if (!dead_letter(v, req, {}, stats)) {
                    c._retries.push_back(
                        {v._sub._id, seq, rr._attempt, now + _config._dead_letter_retry_ms});
                    keep_waiting();
                } else {
                    c._cleared.push_back({v._sub._id, seq});
                }
                continue;
            }
            if (!take_token(v, now)) {
                ++stats._throttled;
                keep_waiting();
                continue;
            }
            const auto req = build_delivery(_config, t, v._sub, sm, *m, seq, v._policy);
            const auto res = send(v._sub, req);
            if (const auto next = settle(v, req, res, rr._attempt + 1, now, stats)) {
                c._retries.push_back({v._sub._id, seq, next->first, next->second});
                keep_waiting();
            } else {
                c._cleared.push_back({v._sub._id, seq});
            }
        }
    }

    auto new_pass(const topic_record& t, const delivery_partition& dp, std::vector<sub_view>& subs,
                  std::int64_t now, commit_delivery_command& c, delivery_stats& stats) -> void {
        if (subs.empty()) {
            return;
        }
        std::uint64_t from = UINT64_MAX;
        for (const auto& v : subs) {
            from = std::min(from, v._cursor);
        }
        const auto recs = _state.read(t._id, dp._partition, from + 1, _config._batch_records);
        for (const auto& rec : recs) {
            stored_message sm;
            std::optional<published_message> m;
            try {
                m = open(t, rec, sm);
            } catch (const payload_unavailable&) {
                // Nothing at or after this record moves this pass.
                ++stats._unavailable;
                return;
            }
            for (auto& v : subs) {
                if (v._throttled || rec._seq <= v._new_cursor ||
                    (v._replay_end && rec._seq > *v._replay_end)) {
                    continue;
                }
                if (!m) {
                    ++stats._dropped;
                    v._new_cursor = rec._seq;
                    continue;
                }
                if (v._filter && !v._filter->matches(*m)) {
                    ++stats._filtered;
                    v._new_cursor = rec._seq;
                    continue;
                }
                if (t._fifo && v._blocked.contains(sm._group_id)) {
                    c._retries.push_back({v._sub._id, rec._seq, 0, 0});
                    ++stats._parked;
                    v._new_cursor = rec._seq;
                    continue;
                }
                if (!take_token(v, now)) {
                    ++stats._throttled;
                    v._throttled = true;
                    continue;
                }
                const auto req = build_delivery(_config, t, v._sub, sm, *m, rec._seq, v._policy);
                const auto res = send(v._sub, req);
                if (res._outcome == delivery_outcome::delivered && rec._timestamp_ms > 0) {
                    stats._latency_ms_sum += static_cast<std::uint64_t>(
                        std::max<std::int64_t>(0, _config._now_ms() - rec._timestamp_ms));
                    ++stats._latency_samples;
                }
                if (const auto next = settle(v, req, res, 1, now, stats)) {
                    c._retries.push_back({v._sub._id, rec._seq, next->first, next->second});
                    if (t._fifo) {
                        v._blocked.insert(sm._group_id);
                    }
                }
                v._new_cursor = rec._seq;
            }
        }
    }

    /// After attempt `attempts` (1-based) answered `res`: nullopt when the
    /// message is finished with (delivered, dead-lettered or dropped), else
    /// the retry state to keep (attempts made, next time).
    auto settle(const sub_view& v, const delivery_request& req, const delivery_result& res,
                std::uint32_t attempts, std::int64_t now, delivery_stats& stats)
        -> std::optional<std::pair<std::uint32_t, std::int64_t>> {
        if (res._outcome == delivery_outcome::delivered) {
            ++stats._delivered;
            return std::nullopt;
        }
        if (res._outcome == delivery_outcome::retry) {
            if (const auto delay = v._policy._retry.delay_before_retry(attempts)) {
                ++stats._retried;
                return std::pair{attempts, now + *delay};
            }
        }
        if (dead_letter(v, req, res, stats)) {
            return std::nullopt;
        }
        // The dead-letter queue did not take it: keep it past the retries
        // so only the dead-letter send is tried again.
        return std::pair{std::max(attempts, v._policy._retry._num_retries + 1),
                         now + _config._dead_letter_retry_ms};
    }

    /// Sends a message that will not be delivered to the subscription's
    /// dead-letter queue. True when finished with (sent, or dropped because
    /// there is no queue or the queue refused); false to try again later.
    auto dead_letter(const sub_view& v, const delivery_request& req, const delivery_result& why,
                     delivery_stats& stats) -> bool {
        const auto dlq = dead_letter_arn(v._sub);
        if (dlq.empty()) {
            ++stats._dropped;
            return true;
        }
        sqs_delivery d;
        d._queue_arn = dlq;
        if (const auto* q = std::get_if<sqs_delivery>(&req)) {
            d._body = q->_body;
            d._attributes = q->_attributes;
            if (sqs_fifo_queue(dlq)) {
                d._group_id = q->_group_id;
                d._dedup_id = q->_dedup_id;
            }
        } else if (const auto* h = std::get_if<http_delivery>(&req)) {
            d._body = h->_body;
        } else {
            d._body = std::get<email_delivery>(req)._body;
        }
        const auto text = [](std::string s) {
            message_attribute a;
            a._data_type = "String";
            a._string_value = std::move(s);
            return a;
        };
        d._attributes.insert_or_assign(
            "ErrorCode", text(why._error_code.empty() ? "DeliveryFailed" : why._error_code));
        d._attributes.insert_or_assign(
            "ErrorMessage",
            text(why._error_message.empty() ? "Delivery retries exhausted" : why._error_message));
        const auto r = _targets.deliver(d);
        if (r._outcome == delivery_outcome::delivered) {
            ++stats._dead_lettered;
            return true;
        }
        if (r._outcome == delivery_outcome::refused) {
            ++stats._dropped;
            return true;
        }
        return false;
    }

    [[nodiscard]] static auto dead_letter_arn(const subscription_record& s) -> std::string {
        const auto text = delivery_detail::attribute(s._attributes, "RedrivePolicy");
        if (text.empty()) {
            return {};
        }
        boost::system::error_code ec;
        const auto v = boost::json::parse(text, ec);
        const auto* o = ec ? nullptr : v.if_object();
        const auto* arn = o == nullptr ? nullptr : o->if_contains("deadLetterTargetArn");
        return arn != nullptr && arn->is_string() ? std::string(arn->get_string()) : std::string{};
    }

    [[nodiscard]] auto send(const subscription_record& s, const delivery_request& req) const
        -> delivery_result {
        if (s._protocol == "lambda" || s._protocol == "firehose") {
            return delivery_result::refused("UnsupportedProtocol",
                                            "Kythira has no " + s._protocol + " target");
        }
        return _targets.deliver(req);
    }

    /// One delivery's worth of the subscription's throttle; always true
    /// without one.
    auto take_token(const sub_view& v, std::int64_t now) -> bool {
        const auto rate = v._policy._max_receives_per_second;
        if (rate == 0) {
            return true;
        }
        auto [it, fresh] = _buckets.try_emplace(v._sub._id);
        auto& b = it->second;
        if (fresh) {
            b._tokens = rate;
            b._at_ms = now;
        }
        const auto elapsed = static_cast<double>(std::max<std::int64_t>(0, now - b._at_ms));
        b._tokens = std::min<double>(rate, b._tokens + elapsed * rate / 1000.0);
        b._at_ms = now;
        if (b._tokens < 1.0) {
            return false;
        }
        b._tokens -= 1.0;
        return true;
    }

    delivery_state& _state;
    delivery_targets _targets;
    delivery_config _config;
    /// Partition -> lease token.
    std::map<delivery_partition, std::uint64_t> _held;
    /// Commits that went unanswered, by partition (resubmit).
    std::map<delivery_partition, commit_delivery_command> _unsent;
    std::map<delivery_partition, std::int64_t> _renew_at;
    /// Per held partition, how far behind its last pass found it.
    std::map<delivery_partition, std::uint64_t> _backlog;
    bool _draining = false;
    std::map<std::uint64_t, bucket> _buckets;
    /// When each (topic, log partition) is next trimmed.
    std::map<std::pair<std::uint64_t, std::uint32_t>, std::int64_t> _trim_at;
};

}  // namespace kythira::sns
