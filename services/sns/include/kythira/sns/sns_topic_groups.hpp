// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file sns_topic_groups.hpp
/// @brief Topics spread over several Raft groups
///        (`.kiro/specs/sns-compatible-notifications/` task 9, Requirement
///        10.1).
///
/// One topic group commits every write of the service through one leader.
/// With `n` groups, each topic lives in exactly one, and so do its
/// subscriptions, publish log, leases, cursors and retries: nothing a
/// handler or a delivery worker does touches two groups, so no command
/// needs a cross-group transaction.
///
/// | What | Goes to |
/// |---|---|
/// | a command naming a topic (account, name) | `group_of_name`: FNV-1a 64 of `account \0 name`,
/// mod `n` | | a command naming a topic or subscription id | `group_of_id`: the id mod `n` | | the
/// delivery layer's member list, the shared signing keys | the home group, 0 |
///
/// Ids name their group because group `i` hands out only ids congruent to
/// `i` mod `n` (`topic_id_space{n, i}`). A topic deleted and created again
/// hashes to the same group, so the same name never lives in two groups,
/// and CreateTopic's "already exists" stays one group's decision.
///
/// `grouped_topic_store` is the `topic_store` and `delivery_state` over the
/// groups' own stores (each a local replica or a remote one, as the node
/// holds the group or not). Reads of one topic or subscription go to its
/// group; the list operations ask every group from the same token and
/// merge (ListTopics by name, ListSubscriptions by id), so their pages and
/// tokens are what one group would answer. The group count is fixed when
/// the cluster forms: changing it would move topics, and a node refuses to
/// start with a count other than the one it formed with.

#include <kythira/sns/sns_delivery.hpp>
#include <kythira/sns/sns_service.hpp>
#include <kythira/sns/sns_topic_state_machine.hpp>

#include <algorithm>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <variant>
#include <vector>

namespace kythira::sns {

/// The most topic groups a cluster can form with.
inline constexpr std::uint32_t k_max_topic_groups = 64;

/// The home group: the delivery layer's member list and the shared
/// signing keys live here.
inline constexpr std::uint32_t k_home_topic_group = 0;

/// The key a group's Raft commands route by, inside its range. One group
/// keeps the single-group key `sns` over the whole key space, as every
/// cluster formed before there were several; with more, group `g` owns
/// `[g/<gg>, g/<gg+1>)`, the first from the start and the last to the
/// end, so the ranges tile the key space.
[[nodiscard]] inline auto topic_group_key(std::uint32_t g, std::uint32_t count) -> std::string {
    if (count <= 1) {
        return "sns";
    }
    std::string k = "g/";
    k += static_cast<char>('0' + (g / 10));
    k += static_cast<char>('0' + (g % 10));
    return k;
}

struct topic_group_range {
    std::optional<std::string> _start{};
    std::optional<std::string> _end{};
};

/// Group `g`'s key range among `count`.
[[nodiscard]] inline auto topic_group_range_of(std::uint32_t g, std::uint32_t count)
    -> topic_group_range {
    topic_group_range r;
    if (g > 0) {
        r._start = topic_group_key(g, count);
    }
    if (g + 1 < count) {
        r._end = topic_group_key(g + 1, count);
    }
    return r;
}

/// Where topics go among `count` groups.
class topic_groups {
public:
    explicit topic_groups(std::uint32_t count) : _count(count) {
        if (count == 0 || count > k_max_topic_groups) {
            throw std::invalid_argument("topic groups: the count must be 1 to " +
                                        std::to_string(k_max_topic_groups));
        }
    }

    [[nodiscard]] auto count() const noexcept -> std::uint32_t { return _count; }

    /// The id space group `g` hands out.
    [[nodiscard]] auto id_space(std::uint32_t g) const -> topic_id_space {
        return {._stride = _count, ._offset = g};
    }

    [[nodiscard]] auto group_of_name(std::string_view account, std::string_view name) const noexcept
        -> std::uint32_t {
        // FNV-1a 64: stable across builds and platforms, which a
        // std::hash is not, and every node must agree.
        std::uint64_t h = 14'695'981'039'346'656'037ULL;
        const auto mix = [&h](std::string_view s) {
            for (const char c : s) {
                h ^= static_cast<unsigned char>(c);
                h *= 1'099'511'628'211ULL;
            }
        };
        mix(account);
        mix(std::string_view("\0", 1));
        mix(name);
        return static_cast<std::uint32_t>(h % _count);
    }

    [[nodiscard]] auto group_of_id(std::uint64_t id) const noexcept -> std::uint32_t {
        return static_cast<std::uint32_t>(id % _count);
    }

    /// The group a command is committed in.
    [[nodiscard]] auto group_of(const topic_command& c) const -> std::uint32_t {
        return std::visit(
            [this](const auto& cmd) -> std::uint32_t {
                using T = std::decay_t<decltype(cmd)>;
                if constexpr (requires {
                                  cmd._account;
                                  cmd._name;
                              }) {
                    return group_of_name(cmd._account, cmd._name);
                } else if constexpr (requires { cmd._partition._topic_id; }) {
                    return group_of_id(cmd._partition._topic_id);
                } else if constexpr (requires { cmd._subscription_id; }) {
                    return group_of_id(cmd._subscription_id);
                } else if constexpr (requires { cmd._topic_id; }) {
                    return group_of_id(cmd._topic_id);
                } else if constexpr (std::is_same_v<T, forget_tiered_command>) {
                    return group_of_id(stream_topic_id(cmd._stream));
                } else {
                    static_assert(std::is_same_v<T, layer_membership_command> ||
                                      std::is_same_v<T, add_signing_key_command>,
                                  "a new command needs a group");
                    return k_home_topic_group;
                }
            },
            c);
    }

    /// The topic id of a publish log's stream name (`t/<id>/<partition>`);
    /// 0, the home group's, for a name of another shape.
    [[nodiscard]] static auto stream_topic_id(std::string_view stream) noexcept -> std::uint64_t {
        if (!stream.starts_with("t/")) {
            return 0;
        }
        stream.remove_prefix(2);
        std::uint64_t id = 0;
        const auto [p, ec] = std::from_chars(stream.data(), stream.data() + stream.size(), id);
        return ec == std::errc{} && p != stream.data() ? id : 0;
    }

private:
    std::uint32_t _count;
};

/// One group's store, as a node reaches it: its replica when it holds one,
/// the data nodes over the network otherwise.
///
/// A data node that holds replicas of some groups only gives each group
/// both: `_hosted` says, call by call, whether its replica answers (a voter's
/// seat it was not released from), and the fallback store reaches the
/// group's replicas elsewhere when it does not. A group's replica can come
/// (an evacuation adds this node) or go (one moves it away) while the node
/// runs, so the choice is made per call rather than once.
///
/// Switching must not take a read back in time. Each way of reaching the
/// group gives read-your-writes on its own (a forwarded commit waits for
/// the replica to apply it; the fallback asks for the index its commits
/// reached), but not across the switch: a replica that has just become a
/// voter can still be applying entries behind what this node committed
/// through the fallback, and the fallback knows nothing of commits made
/// through the replica. A delivery worker that read its cursor back then
/// sent a message again. With `_applied` and `_floor` the replica answers
/// only once it has applied every index this node's commits to the group
/// reached, by either way; until then calls go to the fallback, which
/// `_fallback_at_least` first tells to read at that index or later.
struct topic_group_store {
    topic_store* _topics = nullptr;
    delivery_state* _delivery = nullptr;
    std::function<bool()> _hosted{};
    topic_store* _fallback_topics = nullptr;
    delivery_state* _fallback_delivery = nullptr;
    /// The index this node's replica of the group has applied.
    std::function<std::uint64_t()> _applied{};
    /// The highest index a commit this node made to the group reached,
    /// through the replica or the fallback.
    std::function<std::uint64_t()> _floor{};
    /// Has the fallback's reads ask for at least this index.
    std::function<void(std::uint64_t)> _fallback_at_least{};

    /// Whether calls go to the fallback store now.
    [[nodiscard]] auto falls_back() const -> bool {
        if (_fallback_topics == nullptr || !_hosted) {
            return false;
        }
        const auto floor = _floor ? _floor() : 0;
        const auto applied = _applied ? _applied() : floor;
        if (_hosted() && applied >= floor) {
            return false;
        }
        if (_fallback_at_least) {
            // What the replica already showed this node, it must not
            // unsee: a node whose replica goes (released, or moved away)
            // reads on from where the replica stood.
            _fallback_at_least(std::max(floor, applied));
        }
        return true;
    }
    [[nodiscard]] auto topics() const -> topic_store& {
        return falls_back() ? *_fallback_topics : *_topics;
    }
    [[nodiscard]] auto delivery() const -> delivery_state& {
        return falls_back() ? *_fallback_delivery : *_delivery;
    }
};

/// The founding voters of group `g` when each group has `replicas` of the
/// `voters` (sorted, so every node computes the same answer): `replicas`
/// consecutive voters starting at `g`, wrapping. Successive groups start
/// one voter apart, so the groups' replicas, and their leaders, spread
/// evenly. `replicas` 0, or at least the voters' count, places every group
/// on every voter.
template<typename Id>
[[nodiscard]] auto topic_group_placement(std::uint32_t g, std::vector<Id> voters,
                                         std::size_t replicas) -> std::vector<Id> {
    std::ranges::sort(voters);
    if (replicas == 0 || replicas >= voters.size()) {
        return voters;
    }
    std::vector<Id> out;
    out.reserve(replicas);
    for (std::size_t i = 0; i < replicas; ++i) {
        out.push_back(voters[(g + i) % voters.size()]);
    }
    return out;
}

/// The topic store and delivery state over every group.
class grouped_topic_store final : public topic_store, public delivery_state {
public:
    grouped_topic_store(topic_groups groups, std::vector<topic_group_store> stores)
        : _groups(groups), _stores(std::move(stores)) {
        if (_stores.size() != _groups.count()) {
            throw std::invalid_argument("grouped topic store: one store per group");
        }
        for (const auto& s : _stores) {
            if (s._topics == nullptr || s._delivery == nullptr) {
                throw std::invalid_argument("grouped topic store: a group without a store");
            }
            if ((s._fallback_topics == nullptr) != (s._fallback_delivery == nullptr)) {
                throw std::invalid_argument("grouped topic store: half a fallback store");
            }
        }
    }

    [[nodiscard]] auto groups() const noexcept -> const topic_groups& { return _groups; }

    // ---- topic_store and delivery_state -------------------------------------

    auto submit(const topic_command& c) -> std::optional<apply_result> override {
        return _stores.at(_groups.group_of(c)).topics().submit(c);
    }

    [[nodiscard]] auto find_topic(std::string_view account, std::string_view name) const
        -> std::optional<topic_record> override {
        return topics(_groups.group_of_name(account, name)).find_topic(account, name);
    }

    [[nodiscard]] auto list_topics(std::string_view account, std::string_view start_after,
                                   std::size_t limit) const -> std::vector<topic_record> override {
        std::vector<topic_record> out;
        for (const auto& s : _stores) {
            auto part = s.topics().list_topics(account, start_after, limit);
            out.insert(out.end(), std::make_move_iterator(part.begin()),
                       std::make_move_iterator(part.end()));
        }
        std::ranges::sort(out, {}, &topic_record::_name);
        if (out.size() > limit) {
            out.resize(limit);
        }
        return out;
    }

    [[nodiscard]] auto subscriptions_of(std::uint64_t topic_id) const
        -> std::vector<subscription_record> override {
        return topics(_groups.group_of_id(topic_id)).subscriptions_of(topic_id);
    }

    [[nodiscard]] auto find_subscription(std::uint64_t id) const
        -> std::optional<subscription_record> override {
        return topics(_groups.group_of_id(id)).find_subscription(id);
    }

    [[nodiscard]] auto topic_by_id(std::uint64_t id) const -> std::optional<topic_record> override {
        return topics(_groups.group_of_id(id)).topic_by_id(id);
    }

    [[nodiscard]] auto subscriptions_after(std::uint64_t after_id, std::size_t limit) const
        -> std::vector<subscription_record> override {
        std::vector<subscription_record> out;
        for (const auto& s : _stores) {
            auto part = s.topics().subscriptions_after(after_id, limit);
            out.insert(out.end(), std::make_move_iterator(part.begin()),
                       std::make_move_iterator(part.end()));
        }
        std::ranges::sort(out, {}, &subscription_record::_id);
        if (out.size() > limit) {
            out.resize(limit);
        }
        return out;
    }

    [[nodiscard]] auto replays_of(std::uint64_t subscription_id) const
        -> std::vector<replay_record> override {
        return topics(_groups.group_of_id(subscription_id)).replays_of(subscription_id);
    }

    // ---- delivery_state -----------------------------------------------------

    [[nodiscard]] auto topic_ids() const -> std::vector<std::uint64_t> override {
        std::vector<std::uint64_t> out;
        for (const auto& s : _stores) {
            const auto part = s.delivery().topic_ids();
            out.insert(out.end(), part.begin(), part.end());
        }
        std::ranges::sort(out);
        return out;
    }
    [[nodiscard]] auto subscriptions_in(const delivery_partition& p) const
        -> std::vector<subscription_record> override {
        return delivery(p._topic_id).subscriptions_in(p);
    }
    [[nodiscard]] auto cursor(std::uint64_t subscription_id, std::uint32_t partition) const
        -> std::uint64_t override {
        return delivery(subscription_id).cursor(subscription_id, partition);
    }
    [[nodiscard]] auto retries_of(std::uint64_t subscription_id, std::uint32_t partition) const
        -> std::vector<std::pair<std::uint64_t, retry_record>> override {
        return delivery(subscription_id).retries_of(subscription_id, partition);
    }
    [[nodiscard]] auto last_seq(std::uint64_t topic_id, std::uint32_t partition) const
        -> std::uint64_t override {
        return delivery(topic_id).last_seq(topic_id, partition);
    }
    [[nodiscard]] auto read(std::uint64_t topic_id, std::uint32_t partition, std::uint64_t from_seq,
                            std::size_t max_records) const -> std::vector<segment_record> override {
        return delivery(topic_id).read(topic_id, partition, from_seq, max_records);
    }
    [[nodiscard]] auto replay(std::uint64_t subscription_id, std::uint32_t partition) const
        -> std::optional<replay_record> override {
        return delivery(subscription_id).replay(subscription_id, partition);
    }
    [[nodiscard]] auto first_seq_at(std::uint64_t topic_id, std::uint32_t partition,
                                    std::int64_t timestamp_ms) const -> std::uint64_t override {
        return delivery(topic_id).first_seq_at(topic_id, partition, timestamp_ms);
    }
    [[nodiscard]] auto lease_of(const delivery_partition& p) const
        -> std::optional<lease_record> override {
        return delivery(p._topic_id).lease_of(p);
    }
    [[nodiscard]] auto layer_members() const -> std::vector<layers::layer_member> override {
        return _stores.at(k_home_topic_group).delivery().layer_members();
    }
    [[nodiscard]] auto signing_keys() const -> signing_key_list override {
        return _stores.at(k_home_topic_group).delivery().signing_keys();
    }

private:
    [[nodiscard]] auto topics(std::uint32_t g) const -> const topic_store& {
        return _stores.at(g).topics();
    }
    [[nodiscard]] auto delivery(std::uint64_t id) const -> const delivery_state& {
        return _stores.at(_groups.group_of_id(id)).delivery();
    }

    topic_groups _groups;
    std::vector<topic_group_store> _stores;
};

}  // namespace kythira::sns
