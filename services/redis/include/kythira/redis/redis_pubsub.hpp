// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file redis_pubsub.hpp
/// @brief Classic pub/sub on one gateway (.kiro/specs/redis-general-data-types/
///        task 29, Requirement 31; design Component 14).
///
/// Subscriptions live on the gateway holding the connection (31.3). This
/// header has what needs no socket and no peer, so it can be tested alone:
///
///  - `subscriber`: one subscribed connection, as the registry sees it: a
///    sink that queues bytes on the connection, the protocol its messages
///    are encoded in, and the user it authenticated as;
///  - `registry`: the gateway's channel and pattern tables, local delivery,
///    and the `PUBSUB` answers;
///  - the message encodings (`message`, `pmessage`, the (un)subscribe
///    confirmations), RESP2 arrays or RESP3 pushes;
///  - `outbox`: the bounded queue of messages to send to the other gateways,
///    which drops rather than blocks (delivery is at most once, 31.2).

#include <kythira/redis/redis_scan.hpp>
#include <kythira/redis/resp_protocol.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

namespace kythira::redis_pubsub {

// ---- encodings ----------------------------------------------------------------

/// `message <channel> <payload>`.
[[nodiscard]] inline auto message(int protocol, std::string_view channel, std::string_view payload)
    -> std::string {
    const resp_writer w(protocol);
    return w.push({w.bulk("message"), w.bulk(channel), w.bulk(payload)});
}

/// `pmessage <pattern> <channel> <payload>`.
[[nodiscard]] inline auto pmessage(int protocol, std::string_view pattern, std::string_view channel,
                                   std::string_view payload) -> std::string {
    const resp_writer w(protocol);
    return w.push({w.bulk("pmessage"), w.bulk(pattern), w.bulk(channel), w.bulk(payload)});
}

/// `smessage <shard channel> <payload>` (task 30).
[[nodiscard]] inline auto smessage(int protocol, std::string_view channel, std::string_view payload)
    -> std::string {
    const resp_writer w(protocol);
    return w.push({w.bulk("smessage"), w.bulk(channel), w.bulk(payload)});
}

/// The reply to each channel of a (P)(UN)SUBSCRIBE: `<kind> <channel>
/// <count>`, the channel null when an unsubscribe had none to leave. In
/// RESP3 it is a push, as Redis sends it.
[[nodiscard]] inline auto confirmation(int protocol, std::string_view kind,
                                       std::optional<std::string_view> channel, std::size_t count)
    -> std::string {
    const resp_writer w(protocol);
    return w.push({w.bulk(kind), channel ? w.bulk(*channel) : w.null(),
                   w.integer(static_cast<std::int64_t>(count))});
}

/// The commands a RESP2 connection may send while it has subscriptions.
[[nodiscard]] inline auto allowed_while_subscribed(std::string_view upper) -> bool {
    return upper == "SUBSCRIBE" || upper == "UNSUBSCRIBE" || upper == "PSUBSCRIBE" ||
           upper == "PUNSUBSCRIBE" || upper == "SSUBSCRIBE" || upper == "SUNSUBSCRIBE" ||
           upper == "PING" || upper == "QUIT" || upper == "RESET";
}

// ---- subscriber -----------------------------------------------------------------

/// One connection with subscriptions. The sink queues bytes on the
/// connection and answers false once it is gone or has gone past its
/// output limit (31.6), in which case the connection closes itself; the
/// closer closes it from outside (a revoked permission, 31.5).
class subscriber {
public:
    using sink_type = std::function<bool(std::string)>;
    using closer_type = std::function<void()>;

    subscriber(std::uint64_t id, sink_type sink, closer_type closer, int protocol = 2,
               std::string user = {})
        : _id(id),
          _sink(std::move(sink)),
          _closer(std::move(closer)),
          _protocol(protocol),
          _user(std::move(user)) {}

    [[nodiscard]] auto id() const noexcept -> std::uint64_t { return _id; }
    [[nodiscard]] auto protocol() const noexcept -> int {
        return _protocol.load(std::memory_order_relaxed);
    }
    auto set_protocol(int p) noexcept -> void { _protocol.store(p, std::memory_order_relaxed); }

    [[nodiscard]] auto user() const -> std::string {
        std::lock_guard lock(_mu);
        return _user;
    }
    auto set_user(std::string user) -> void {
        std::lock_guard lock(_mu);
        _user = std::move(user);
    }

    auto deliver(std::string bytes) -> bool { return _sink ? _sink(std::move(bytes)) : false; }

    auto disconnect() -> void {
        if (_closer) {
            _closer();
        }
    }

private:
    std::uint64_t _id;
    sink_type _sink;
    closer_type _closer;
    std::atomic<int> _protocol;
    mutable std::mutex _mu;
    std::string _user;
};

// ---- registry ---------------------------------------------------------------------

/// The gateway's subscriptions. Every method is thread-safe; delivery runs
/// outside the lock, so a sink may take its connection's own lock.
class registry {
public:
    using subscriber_ptr = std::shared_ptr<subscriber>;

    /// Subscribes to `channel`; returns the subscriber's channel and
    /// pattern count afterwards, which the confirmation carries.
    auto subscribe(const subscriber_ptr& s, const std::string& channel) -> std::size_t {
        std::lock_guard lock(_mu);
        auto& e = entry_of(s);
        if (e._channels.insert(channel).second) {
            _channels[channel].emplace(s->id(), s);
        }
        return e._channels.size() + e._patterns.size();
    }

    auto unsubscribe(const subscriber_ptr& s, const std::string& channel) -> std::size_t {
        std::lock_guard lock(_mu);
        auto it = _subs.find(s->id());
        if (it == _subs.end()) {
            return 0;
        }
        if (it->second._channels.erase(channel) != 0) {
            drop(_channels, channel, s->id());
        }
        return finish(it);
    }

    auto psubscribe(const subscriber_ptr& s, const std::string& pattern) -> std::size_t {
        std::lock_guard lock(_mu);
        auto& e = entry_of(s);
        if (e._patterns.insert(pattern).second) {
            _patterns[pattern].emplace(s->id(), s);
        }
        return e._channels.size() + e._patterns.size();
    }

    auto punsubscribe(const subscriber_ptr& s, const std::string& pattern) -> std::size_t {
        std::lock_guard lock(_mu);
        auto it = _subs.find(s->id());
        if (it == _subs.end()) {
            return 0;
        }
        if (it->second._patterns.erase(pattern) != 0) {
            drop(_patterns, pattern, s->id());
        }
        return finish(it);
    }

    /// The channels `s` is subscribed to, in order.
    [[nodiscard]] auto channels_of(const subscriber_ptr& s) const -> std::vector<std::string> {
        std::lock_guard lock(_mu);
        auto it = _subs.find(s->id());
        return it == _subs.end() ? std::vector<std::string>{}
                                 : std::vector<std::string>(it->second._channels.begin(),
                                                            it->second._channels.end());
    }

    [[nodiscard]] auto patterns_of(const subscriber_ptr& s) const -> std::vector<std::string> {
        std::lock_guard lock(_mu);
        auto it = _subs.find(s->id());
        return it == _subs.end() ? std::vector<std::string>{}
                                 : std::vector<std::string>(it->second._patterns.begin(),
                                                            it->second._patterns.end());
    }

    /// Channels plus patterns, Redis's subscription count.
    [[nodiscard]] auto count(const subscriber_ptr& s) const -> std::size_t {
        std::lock_guard lock(_mu);
        auto it = _subs.find(s->id());
        return it == _subs.end() ? 0 : it->second._channels.size() + it->second._patterns.size();
    }

    /// Drops every subscription of `s` (the connection closed, or `RESET`).
    auto remove(const subscriber_ptr& s) -> void {
        std::lock_guard lock(_mu);
        auto it = _subs.find(s->id());
        if (it == _subs.end()) {
            return;
        }
        for (const auto& c : it->second._channels) {
            drop(_channels, c, s->id());
        }
        for (const auto& p : it->second._patterns) {
            drop(_patterns, p, s->id());
        }
        for (const auto& c : it->second._shard) {
            drop(_shard, c, s->id());
        }
        _subs.erase(it);
    }

    // ---- sharded channels (task 30) ----

    /// Returns the subscriber's shard channel count afterwards, which an
    /// `SSUBSCRIBE` confirmation carries (Redis counts them apart).
    auto ssubscribe(const subscriber_ptr& s, const std::string& channel) -> std::size_t {
        std::lock_guard lock(_mu);
        auto& e = entry_of(s);
        if (e._shard.insert(channel).second) {
            _shard[channel].emplace(s->id(), s);
        }
        return e._shard.size();
    }

    auto sunsubscribe(const subscriber_ptr& s, const std::string& channel) -> std::size_t {
        std::lock_guard lock(_mu);
        auto it = _subs.find(s->id());
        if (it == _subs.end()) {
            return 0;
        }
        if (it->second._shard.erase(channel) != 0) {
            drop(_shard, channel, s->id());
        }
        const auto n = it->second._shard.size();
        (void)finish(it);
        return n;
    }

    [[nodiscard]] auto shard_channels_of(const subscriber_ptr& s) const
        -> std::vector<std::string> {
        std::lock_guard lock(_mu);
        auto it = _subs.find(s->id());
        return it == _subs.end()
                   ? std::vector<std::string>{}
                   : std::vector<std::string>(it->second._shard.begin(), it->second._shard.end());
    }

    [[nodiscard]] auto shard_count(const subscriber_ptr& s) const -> std::size_t {
        std::lock_guard lock(_mu);
        auto it = _subs.find(s->id());
        return it == _subs.end() ? 0 : it->second._shard.size();
    }

    /// Any subscription at all: a RESP2 connection is in subscriber mode.
    [[nodiscard]] auto subscribed(const subscriber_ptr& s) const -> bool {
        std::lock_guard lock(_mu);
        return _subs.contains(s->id());
    }

    /// Delivers a shard message to this gateway's subscribers of `channel`.
    auto spublish(std::string_view channel, std::string_view payload) -> std::size_t {
        std::vector<subscriber_ptr> out;
        {
            std::lock_guard lock(_mu);
            if (auto it = _shard.find(std::string(channel)); it != _shard.end()) {
                for (const auto& [id, s] : it->second) {
                    out.push_back(s);
                }
            }
        }
        for (const auto& s : out) {
            (void)s->deliver(smessage(s->protocol(), channel, payload));
        }
        return out.size();
    }

    /// Every shard channel with a subscriber here, and how many: what this
    /// gateway registers with each channel's leader.
    [[nodiscard]] auto shard_interest() const -> std::map<std::string, std::size_t> {
        std::lock_guard lock(_mu);
        std::map<std::string, std::size_t> out;
        for (const auto& [c, subs] : _shard) {
            out.emplace(c, subs.size());
        }
        return out;
    }

    [[nodiscard]] auto shard_active_channels(std::optional<std::string_view> pattern) const
        -> std::vector<std::string> {
        std::lock_guard lock(_mu);
        std::vector<std::string> out;
        for (const auto& [c, subs] : _shard) {
            if (!pattern || redis_glob_match(*pattern, c)) {
                out.push_back(c);
            }
        }
        return out;
    }

    [[nodiscard]] auto shard_numsub(const std::string& channel) const -> std::size_t {
        std::lock_guard lock(_mu);
        auto it = _shard.find(channel);
        return it == _shard.end() ? 0 : it->second.size();
    }

    /// Delivers to this gateway's subscribers and returns how many
    /// received it: each channel subscriber once and each matching pattern
    /// subscription once, as Redis counts.
    auto publish(std::string_view channel, std::string_view payload) -> std::size_t {
        std::vector<std::pair<subscriber_ptr, std::string>> out;
        {
            std::lock_guard lock(_mu);
            if (auto it = _channels.find(std::string(channel)); it != _channels.end()) {
                for (const auto& [id, s] : it->second) {
                    out.emplace_back(s, message(s->protocol(), channel, payload));
                }
            }
            for (const auto& [pattern, subs] : _patterns) {
                if (!redis_glob_match(pattern, channel)) {
                    continue;
                }
                for (const auto& [id, s] : subs) {
                    out.emplace_back(s, pmessage(s->protocol(), pattern, channel, payload));
                }
            }
        }
        for (auto& [s, bytes] : out) {
            (void)s->deliver(std::move(bytes));
        }
        return out.size();
    }

    /// Whether anything here would receive `channel`.
    [[nodiscard]] auto interested(std::string_view channel) const -> bool {
        std::lock_guard lock(_mu);
        if (_channels.contains(std::string(channel))) {
            return true;
        }
        for (const auto& [pattern, subs] : _patterns) {
            if (redis_glob_match(pattern, channel)) {
                return true;
            }
        }
        return false;
    }

    /// `PUBSUB CHANNELS [pattern]`: channels with a subscriber here.
    [[nodiscard]] auto active_channels(std::optional<std::string_view> pattern) const
        -> std::vector<std::string> {
        std::lock_guard lock(_mu);
        std::vector<std::string> out;
        for (const auto& [c, subs] : _channels) {
            if (!pattern || redis_glob_match(*pattern, c)) {
                out.push_back(c);
            }
        }
        std::sort(out.begin(), out.end());
        return out;
    }

    /// `PUBSUB NUMSUB`: subscribers of `channel` here (patterns not counted).
    [[nodiscard]] auto numsub(const std::string& channel) const -> std::size_t {
        std::lock_guard lock(_mu);
        auto it = _channels.find(channel);
        return it == _channels.end() ? 0 : it->second.size();
    }

    /// `PUBSUB NUMPAT` and INFO's `pubsub_patterns`: distinct patterns.
    [[nodiscard]] auto numpat() const -> std::size_t {
        std::lock_guard lock(_mu);
        return _patterns.size();
    }

    /// INFO's `pubsub_channels`: channels with a subscriber.
    [[nodiscard]] auto channel_count() const -> std::size_t {
        std::lock_guard lock(_mu);
        return _channels.size();
    }

    /// `CLIENT LIST`'s sub, psub and ssub for the subscriber `id`.
    [[nodiscard]] auto counts(std::uint64_t id) const -> std::array<std::size_t, 3> {
        std::lock_guard lock(_mu);
        const auto it = _subs.find(id);
        if (it == _subs.end()) {
            return {0, 0, 0};
        }
        return {it->second._channels.size(), it->second._patterns.size(), it->second._shard.size()};
    }

    /// Every subscribed connection, for the revocation sweep.
    [[nodiscard]] auto subscribers() const -> std::vector<subscriber_ptr> {
        std::lock_guard lock(_mu);
        std::vector<subscriber_ptr> out;
        out.reserve(_subs.size());
        for (const auto& [id, e] : _subs) {
            out.push_back(e._self);
        }
        return out;
    }

private:
    struct entry {
        subscriber_ptr _self;
        std::set<std::string> _channels;
        std::set<std::string> _patterns;
        std::set<std::string> _shard;
    };
    using table = std::map<std::string, std::map<std::uint64_t, subscriber_ptr>>;

    auto entry_of(const subscriber_ptr& s) -> entry& {
        auto [it, fresh] = _subs.try_emplace(s->id());
        if (fresh) {
            it->second._self = s;
        }
        return it->second;
    }

    static auto drop(table& t, const std::string& name, std::uint64_t id) -> void {
        auto it = t.find(name);
        if (it == t.end()) {
            return;
        }
        it->second.erase(id);
        if (it->second.empty()) {
            t.erase(it);
        }
    }

    /// Forgets an entry with nothing left; returns the classic count.
    auto finish(std::unordered_map<std::uint64_t, entry>::iterator it) -> std::size_t {
        const auto n = it->second._channels.size() + it->second._patterns.size();
        if (n == 0 && it->second._shard.empty()) {
            _subs.erase(it);
        }
        return n;
    }

    mutable std::mutex _mu;
    table _channels;
    table _patterns;
    table _shard;
    std::unordered_map<std::uint64_t, entry> _subs;
};

// ---- the leader's shard table (task 30) ----------------------------------------

/// Which gateways subscribe to which shard channels of a group this node
/// leads, each with its subscriber count until its lease runs out. A
/// gateway renews well inside the lease and re-registers with a new
/// leader, so the table is soft state, never replicated. Not thread safe.
class shard_table {
public:
    using clock = std::chrono::steady_clock;

    /// Records, renews or (with `count` 0) drops `endpoint`'s interest.
    void put(const std::string& channel, const std::string& endpoint, std::size_t count,
             clock::time_point until) {
        if (count == 0) {
            if (auto it = _by_channel.find(channel); it != _by_channel.end()) {
                it->second.erase(endpoint);
                if (it->second.empty()) {
                    _by_channel.erase(it);
                }
            }
            return;
        }
        _by_channel[channel][endpoint] = {until, count};
    }

    /// The gateways to send `channel`'s messages to, with their counts;
    /// expired entries are dropped as they are met.
    [[nodiscard]] auto targets(const std::string& channel, clock::time_point now)
        -> std::vector<std::pair<std::string, std::size_t>> {
        std::vector<std::pair<std::string, std::size_t>> out;
        auto it = _by_channel.find(channel);
        if (it == _by_channel.end()) {
            return out;
        }
        std::erase_if(it->second, [&](const auto& e) { return e.second.first <= now; });
        for (const auto& [endpoint, e] : it->second) {
            out.emplace_back(endpoint, e.second);
        }
        if (it->second.empty()) {
            _by_channel.erase(it);
        }
        return out;
    }

    void prune(clock::time_point now) {
        for (auto it = _by_channel.begin(); it != _by_channel.end();) {
            std::erase_if(it->second, [&](const auto& e) { return e.second.first <= now; });
            it = it->second.empty() ? _by_channel.erase(it) : std::next(it);
        }
    }

    [[nodiscard]] auto size() const noexcept -> std::size_t { return _by_channel.size(); }

private:
    std::map<std::string, std::map<std::string, std::pair<clock::time_point, std::size_t>>>
        _by_channel;
};

// ---- outbox ------------------------------------------------------------------------

/// One message waiting to leave this gateway: to every other gateway
/// (a classic `PUBLISH`, no target) or to one gateway's shard subscribers
/// (a leader's `SPUBLISH` fan-out, task 30).
struct outgoing {
    std::string _channel;
    std::string _payload;
    std::string _target;
};

/// Messages waiting to go to the other gateways. Bounded in bytes: past
/// the bound a message is dropped and counted, never queued (at most once,
/// 31.2), so a slow peer cannot grow this gateway's memory.
class outbox {
public:
    explicit outbox(std::size_t max_bytes) : _max_bytes(max_bytes) {}

    /// Queues one message; false when it was dropped.
    auto put(std::string channel, std::string payload, std::string target = {}) -> bool {
        {
            std::lock_guard lock(_mu);
            const auto n = channel.size() + payload.size();
            if (_closed || _bytes + n > _max_bytes) {
                ++_dropped;
                return false;
            }
            _bytes += n;
            _queue.push_back({std::move(channel), std::move(payload), std::move(target)});
        }
        _cv.notify_one();
        return true;
    }

    /// Waits up to `wait` for messages and takes all of them, oldest first.
    /// Empty on a timeout or once closed.
    auto take(std::chrono::milliseconds wait) -> std::vector<outgoing> {
        std::unique_lock lock(_mu);
        _cv.wait_for(lock, wait, [&] { return _closed || !_queue.empty(); });
        std::vector<outgoing> out(std::make_move_iterator(_queue.begin()),
                                  std::make_move_iterator(_queue.end()));
        _queue.clear();
        _bytes = 0;
        return out;
    }

    auto close() -> void {
        {
            std::lock_guard lock(_mu);
            _closed = true;
        }
        _cv.notify_all();
    }

    [[nodiscard]] auto closed() const -> bool {
        std::lock_guard lock(_mu);
        return _closed;
    }

    [[nodiscard]] auto dropped() const -> std::uint64_t {
        std::lock_guard lock(_mu);
        return _dropped;
    }

private:
    mutable std::mutex _mu;
    std::condition_variable _cv;
    std::deque<outgoing> _queue;
    std::size_t _bytes = 0;
    std::size_t _max_bytes;
    std::uint64_t _dropped = 0;
    bool _closed = false;
};

}  // namespace kythira::redis_pubsub
