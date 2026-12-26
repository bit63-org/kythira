// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file sns_data_access.hpp
/// @brief The reads a node without the data role makes of the data layer
///        (`.kiro/specs/sns-compatible-notifications/` task 9,
///        Requirement 10.2).
///
/// The handlers read the topic state through `topic_store` and the
/// delivery workers through `delivery_state`. Both are a small, closed set
/// of reads, so a node without a replica sends each one as a named read to
/// a data node, which answers it from its own replica:
///
/// - `POST /_kythira/sns/v1/query`, authenticated like forwarding
///   (`sns_forward.hpp`). The body is a `data_read`: its kind, its
///   arguments, and the lowest applied index the answer may come from.
/// - 200 answers the read's result in the module's binary codec; 503 means
///   this node's replica has not reached that index (or holds none) and
///   the caller tries another data node.
///
/// The index is how a remote front end reads its own writes: every command
/// it proposes answers the leader's applied index, and its next read asks
/// for at least that. Records travel in the same field order as the topic
/// state machine's snapshot.

#include <kythira/sns/sns_codec.hpp>
#include <kythira/sns/sns_delivery.hpp>
#include <kythira/sns/sns_service.hpp>
#include <kythira/sns/sns_topic_state_machine.hpp>

#include <raft/layer_membership.hpp>
#include <raft/segment_store.hpp>

#include <boost/json.hpp>

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace kythira::sns {

namespace data_wire {

inline constexpr std::string_view k_query_path = "/_kythira/sns/v1/query";

/// The most records one `read_log` answers, whatever the caller asks.
inline constexpr std::uint64_t k_max_read_records = 1000;
/// The most items one list read answers.
inline constexpr std::uint64_t k_max_list_items = 1000;

}  // namespace data_wire

/// One named read of the data layer: a `topic_store` or `delivery_state`
/// call and its arguments. Only the members its kind uses are meaningful.
struct data_read {
    enum class kind : std::uint8_t {
        find_topic = 1,
        list_topics = 2,
        subscriptions_of = 3,
        find_subscription = 4,
        topic_by_id = 5,
        subscriptions_after = 6,
        replays_of = 7,
        topic_ids = 8,
        subscriptions_in = 9,
        cursor = 10,
        retries_of = 11,
        last_seq = 12,
        read_log = 13,
        replay = 14,
        first_seq_at = 15,
        lease_of = 16,
        /// The delivery layer's member list (Requirement 10.4).
        layer_members = 17,
        /// The shared signing keys, sealed (Requirement 7.3).
        signing_keys = 18,
    };
    static constexpr std::uint8_t k_max_kind = 18;

    kind _kind = kind::find_topic;
    /// The lowest applied index the answer may be read at.
    std::uint64_t _min_index = 0;
    std::string _account;
    std::string _name;
    /// A topic, subscription or "after" id, by kind.
    std::uint64_t _id = 0;
    std::uint32_t _partition = 0;
    std::uint32_t _bucket = 0;
    /// A sequence (`read_log`'s first) or a limit (lists, `read_log`).
    std::uint64_t _from = 0;
    std::uint64_t _limit = 0;
    std::int64_t _timestamp_ms = 0;
    /// The topic group asked, and how many groups the caller routes over
    /// (`sns_topic_groups.hpp`): a data node refuses a read routed over
    /// another count, which would look in the wrong groups. A read with no
    /// count (an older caller) asks group 0 of one.
    std::uint32_t _group = 0;
    std::uint32_t _groups = 0;

    friend auto operator==(const data_read&, const data_read&) -> bool = default;
};

namespace data_wire {

inline void put_topic(codec::writer& w, const topic_record& t) {
    w.u64(t._id).str(t._account).str(t._name).boolean(t._fifo).u32(t._partitions);
    w.u32(t._delivery_buckets).i64(t._created_ms).strings(t._attributes).strings(t._tags);
}

[[nodiscard]] inline auto get_topic(codec::reader& r) -> topic_record {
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
    return t;
}

inline void put_subscription(codec::writer& w, const subscription_record& s) {
    w.u64(s._id).u64(s._topic_id).str(s._protocol).str(s._endpoint).str(s._owner);
    w.strings(s._attributes).boolean(s._confirmed).str(s._token).i64(s._token_expires_ms);
    w.i64(s._created_ms).boolean(s._authenticate_on_unsubscribe);
}

[[nodiscard]] inline auto get_subscription(codec::reader& r) -> subscription_record {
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
    s._authenticate_on_unsubscribe = r.boolean();
    return s;
}

inline void put_replay(codec::writer& w, const replay_record& p) {
    w.u64(p._policy_id).u64(p._end_seq).u64(p._resume_seq).boolean(p._done);
}

[[nodiscard]] inline auto get_replay(codec::reader& r) -> replay_record {
    replay_record p;
    p._policy_id = r.u64();
    p._end_seq = r.u64();
    p._resume_seq = r.u64();
    p._done = r.boolean();
    return p;
}

template<typename T, typename Put>
void put_optional(codec::writer& w, const std::optional<T>& v, Put put) {
    w.boolean(v.has_value());
    if (v) {
        put(w, *v);
    }
}

template<typename Get> [[nodiscard]] auto get_optional(codec::reader& r, Get get) {
    using T = decltype(get(r));
    return r.boolean() ? std::optional<T>(get(r)) : std::optional<T>{};
}

template<typename T, typename Put>
void put_list(codec::writer& w, const std::vector<T>& v, Put put) {
    w.u32(static_cast<std::uint32_t>(v.size()));
    for (const auto& x : v) {
        put(w, x);
    }
}

template<typename Get>
[[nodiscard]] auto get_list(codec::reader& r, std::size_t min_item_bytes, Get get) {
    using T = decltype(get(r));
    std::vector<T> out;
    const auto n = r.count(min_item_bytes);
    out.reserve(n);
    for (std::uint32_t i = 0; i < n; ++i) {
        out.push_back(get(r));
    }
    return out;
}

}  // namespace data_wire

[[nodiscard]] inline auto encode_read(const data_read& q) -> std::vector<std::byte> {
    codec::writer w;
    w.u8(static_cast<std::uint8_t>(q._kind)).u64(q._min_index).str(q._account).str(q._name);
    w.u64(q._id).u32(q._partition).u32(q._bucket).u64(q._from).u64(q._limit).i64(q._timestamp_ms);
    if (q._groups != 0) {
        w.u32(q._group).u32(q._groups);
    }
    return w.take();
}

/// @throws sns_codec_error for anything but a whole, known read.
[[nodiscard]] inline auto decode_read(std::span<const std::byte> in) -> data_read {
    codec::reader r(in);
    data_read q;
    const auto k = r.u8();
    if (k == 0 || k > data_read::k_max_kind) {
        throw sns_codec_error("sns data read: unknown kind");
    }
    q._kind = static_cast<data_read::kind>(k);
    q._min_index = r.u64();
    q._account = r.str();
    q._name = r.str();
    q._id = r.u64();
    q._partition = r.u32();
    q._bucket = r.u32();
    q._from = r.u64();
    q._limit = r.u64();
    q._timestamp_ms = r.i64();
    if (r.remaining() > 0) {
        q._group = r.u32();
        q._groups = r.u32();
        if (q._groups == 0 || q._group >= q._groups) {
            throw sns_codec_error("sns data read: group outside the count");
        }
    }
    r.expect_end("data read");
    return q;
}

/// Runs `q` on a node's own state and encodes the result: what a data node
/// answers a remote caller. Limits are capped (`data_wire::k_max_*`), so a
/// caller cannot ask for an unbounded answer.
[[nodiscard]] inline auto answer_read(const topic_store& topics, const delivery_state& delivery,
                                      const data_read& q) -> std::vector<std::byte> {
    using k = data_read::kind;
    namespace dw = data_wire;
    codec::writer w;
    const auto limit = static_cast<std::size_t>(std::min(q._limit, dw::k_max_list_items));
    const delivery_partition dp{q._id, q._partition, q._bucket};
    switch (q._kind) {
        case k::find_topic:
            dw::put_optional(w, topics.find_topic(q._account, q._name), dw::put_topic);
            break;
        case k::list_topics:
            dw::put_list(w, topics.list_topics(q._account, q._name, limit), dw::put_topic);
            break;
        case k::subscriptions_of:
            dw::put_list(w, topics.subscriptions_of(q._id), dw::put_subscription);
            break;
        case k::find_subscription:
            dw::put_optional(w, topics.find_subscription(q._id), dw::put_subscription);
            break;
        case k::topic_by_id:
            dw::put_optional(w, topics.topic_by_id(q._id), dw::put_topic);
            break;
        case k::subscriptions_after:
            dw::put_list(w, topics.subscriptions_after(q._id, limit), dw::put_subscription);
            break;
        case k::replays_of:
            dw::put_list(w, topics.replays_of(q._id), dw::put_replay);
            break;
        case k::topic_ids:
            dw::put_list(w, delivery.topic_ids(),
                         [](codec::writer& o, std::uint64_t id) { o.u64(id); });
            break;
        case k::subscriptions_in:
            dw::put_list(w, delivery.subscriptions_in(dp), dw::put_subscription);
            break;
        case k::cursor:
            w.u64(delivery.cursor(q._id, q._partition));
            break;
        case k::retries_of:
            dw::put_list(w, delivery.retries_of(q._id, q._partition),
                         [](codec::writer& o, const std::pair<std::uint64_t, retry_record>& e) {
                             o.u64(e.first).u32(e.second._attempt).i64(e.second._next_ms);
                         });
            break;
        case k::last_seq:
            w.u64(delivery.last_seq(q._id, q._partition));
            break;
        case k::read_log: {
            const auto max = static_cast<std::size_t>(std::min(q._limit, dw::k_max_read_records));
            dw::put_list(w, delivery.read(q._id, q._partition, q._from, max),
                         [](codec::writer& o, const segment_record& rec) {
                             o.u64(rec._seq).i64(rec._timestamp_ms).bytes(rec._data);
                         });
            break;
        }
        case k::replay:
            dw::put_optional(w, delivery.replay(q._id, q._partition), dw::put_replay);
            break;
        case k::first_seq_at:
            w.u64(delivery.first_seq_at(q._id, q._partition, q._timestamp_ms));
            break;
        case k::lease_of:
            dw::put_optional(w, delivery.lease_of(dp), [](codec::writer& o, const lease_record& l) {
                o.str(l._owner).u64(l._token).i64(l._expires_ms);
            });
            break;
        case k::layer_members: {
            // The members' JSON, as the layer membership group snapshots
            // it: the list is small and changes shape with core.
            boost::json::array a;
            for (const auto& m : delivery.layer_members()) {
                a.push_back(layers::layer_membership_core::member_to_json(m));
            }
            w.str(boost::json::serialize(a));
            break;
        }
        case k::signing_keys: {
            const auto keys = delivery.signing_keys();
            w.u64(keys._adds);
            dw::put_list(w, keys._keys, [](codec::writer& o, const shared_signing_key& key) {
                o.str(key._id).i64(key._added_ms).bytes(key._sealed);
            });
            break;
        }
    }
    return w.take();
}

}  // namespace kythira::sns
