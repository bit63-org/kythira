// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file redis_blocking.hpp
/// @brief The pieces of the blocking list and sorted-set commands that
///        need no gateway (.kiro/specs/redis-general-data-types/ tasks 24
///        and 37, design Component 12, Requirement 27).
///
/// A blocked client is served in four steps:
///
///  1. The front end tries the command's non-blocking form (`LPOP`, `RPOP`,
///     `LMOVE`, `LMPOP`, `ZPOPMIN`, `ZPOPMAX`, `ZMPOP`). An element answers
///     at once.
///  2. Otherwise the gateway **parks** the connection: it stops running the
///     connection's commands until the front end hands it a reply, and its
///     idle timeout does not close it meanwhile.
///  3. The front end registers a **key watch** with the leader of each
///     key's group (`KYTHIRA.DATA WATCH <key> <lease-ms> <endpoint>`). The
///     leader keeps a soft `key -> {front end, lease}` table, never
///     replicated: `watch_table` here.
///  4. On a write to a watched key the leader sends
///     `KYTHIRA.DATA WOKEN <key>...` to each watching front end, which tries
///     the pop again for its parked clients on that key, oldest first
///     (`waiters`); a pop that finds the list empty (another client won the
///     race) parks again.
///
/// Nothing in that path is durable, so the front end makes up for every way
/// a wake can be missed: it renews each watch well inside its lease, and
/// re-registers at once when the key's group has a new leader (the new
/// leader starts with an empty table); after each registration it tries
/// the pop once more, so a push that landed in the gap is found by the
/// pop's own read of the list. A wake only ever leads to a pop that reads
/// the list, so a spurious wake costs one pop and a missed one costs at
/// most one renewal interval: a push is never lost (Requirement 27.4).

#include <kythira/redis/redis_command_ids.hpp>

#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

namespace kythira::redis_blocking {

using clock = std::chrono::steady_clock;

/// How long a leader keeps a watch nobody renews.
inline constexpr std::chrono::milliseconds k_default_lease{10000};
/// The longest timeout accepted, as Redis bounds it (well past any client's
/// patience, and far from overflowing a time point).
inline constexpr std::chrono::milliseconds k_max_timeout{std::chrono::hours{24 * 365 * 100}};

/// A blocking command, parsed: what to try, which keys wake it, how long
/// it may wait.
struct request {
    redis_command_id _id{};
    /// The non-blocking commands to try in order; the first that finds an
    /// element answers. `BLPOP a b` tries `LPOP a`, then `LPOP b`; every
    /// other command has one.
    std::vector<std::vector<std::string>> _attempts;
    /// `BLPOP`/`BRPOP`: an attempt's reply is the element alone, and the
    /// client gets `[key, element]`.
    bool _wrap_key = false;
    /// `BZPOPMIN`/`BZPOPMAX`: an attempt's reply is `[member, score]`, and
    /// the client gets `[key, member, score]` (with `_wrap_key`).
    bool _splice = false;
    /// The read that says a key holds nothing to pop (`LLEN` or `ZCARD`),
    /// asked before a retry pops.
    std::string _length = "LLEN";
    /// The keys whose writes wake it: every key it pops from (a `BLMOVE`
    /// waits on its source only).
    std::vector<std::string> _keys;
    /// 0 waits forever.
    std::chrono::milliseconds _timeout{0};
    /// What a timeout answers: a null array (`BLPOP`, `BRPOP`, `BLMPOP`) or
    /// a null bulk string (`BLMOVE`, `BRPOPLPUSH`).
    bool _null_array = true;
};

/// Redis's timeout argument: seconds, fractional allowed, rounded up to the
/// millisecond; `0` is forever.
[[nodiscard]] inline auto parse_timeout(std::string_view text)
    -> std::variant<std::chrono::milliseconds, std::string> {
    const std::string s(text);
    if (s.empty() || s.size() > 64) {
        return std::string("ERR timeout is not a float or out of range");
    }
    char* end = nullptr;
    const long double v = std::strtold(s.c_str(), &end);
    if (end != s.c_str() + s.size() || std::isnan(v) ||
        std::isspace(static_cast<unsigned char>(s.front())) != 0) {
        return std::string("ERR timeout is not a float or out of range");
    }
    if (v < 0) {
        return std::string("ERR timeout is negative");
    }
    const long double ms = std::ceil(v * 1000.0L);
    if (!std::isfinite(ms) || ms > static_cast<long double>(k_max_timeout.count())) {
        return std::string("ERR timeout is out of range");
    }
    return std::chrono::milliseconds{static_cast<std::int64_t>(ms)};
}

namespace detail {
[[nodiscard]] inline auto upper(std::string_view v) -> std::string {
    std::string out(v);
    for (auto& c : out) {
        if (c >= 'a' && c <= 'z') {
            c = static_cast<char>(c - 'a' + 'A');
        }
    }
    return out;
}
[[nodiscard]] inline auto side(std::string_view v) -> std::optional<std::string> {
    auto u = upper(v);
    return u == "LEFT" || u == "RIGHT" ? std::optional(u) : std::nullopt;
}
}  // namespace detail

/// Whether `id` is one of the blocking list or sorted-set commands.
[[nodiscard]] inline auto is_blocking(redis_command_id id) noexcept -> bool {
    switch (id) {
        case redis_command_id::blpop:
        case redis_command_id::brpop:
        case redis_command_id::blmove:
        case redis_command_id::brpoplpush:
        case redis_command_id::blmpop:
        case redis_command_id::bzpopmin:
        case redis_command_id::bzpopmax:
        case redis_command_id::bzmpop:
            return true;
        default:
            return false;
    }
}

/// Parses a blocking command's arguments (`argv[0]` is its name). The
/// error is the text of the reply, without the leading `-`. Argument
/// checks the non-blocking form makes itself (`LMPOP`'s `numkeys` and
/// `COUNT`) are left to it, so the two answer alike.
[[nodiscard]] inline auto parse(redis_command_id id, const std::vector<std::string>& argv)
    -> std::variant<request, std::string> {
    request r;
    r._id = id;
    const auto n = argv.size();
    const auto timeout_at = [&](std::size_t i) -> std::optional<std::string> {
        auto t = parse_timeout(argv[i]);
        if (const auto* e = std::get_if<std::string>(&t)) {
            return *e;
        }
        r._timeout = std::get<std::chrono::milliseconds>(t);
        return std::nullopt;
    };
    switch (id) {
        case redis_command_id::blpop:
        case redis_command_id::brpop: {
            if (n < 3) {
                break;
            }
            if (auto e = timeout_at(n - 1)) {
                return *e;
            }
            const char* pop = id == redis_command_id::blpop ? "LPOP" : "RPOP";
            for (std::size_t i = 1; i + 1 < n; ++i) {
                r._attempts.push_back({pop, argv[i]});
                r._keys.push_back(argv[i]);
            }
            r._wrap_key = true;
            return r;
        }
        case redis_command_id::bzpopmin:
        case redis_command_id::bzpopmax: {
            if (n < 3) {
                break;
            }
            if (auto e = timeout_at(n - 1)) {
                return *e;
            }
            const char* pop = id == redis_command_id::bzpopmin ? "ZPOPMIN" : "ZPOPMAX";
            for (std::size_t i = 1; i + 1 < n; ++i) {
                r._attempts.push_back({pop, argv[i]});
                r._keys.push_back(argv[i]);
            }
            r._wrap_key = true;
            r._splice = true;
            r._length = "ZCARD";
            return r;
        }
        case redis_command_id::brpoplpush: {
            if (n != 4) {
                break;
            }
            if (auto e = timeout_at(3)) {
                return *e;
            }
            r._attempts.push_back({"LMOVE", argv[1], argv[2], "RIGHT", "LEFT"});
            r._keys.push_back(argv[1]);
            r._null_array = false;
            return r;
        }
        case redis_command_id::blmove: {
            if (n != 6) {
                break;
            }
            const auto from = detail::side(argv[3]);
            const auto to = detail::side(argv[4]);
            if (!from || !to) {
                return std::string("ERR syntax error");
            }
            if (auto e = timeout_at(5)) {
                return *e;
            }
            r._attempts.push_back({"LMOVE", argv[1], argv[2], *from, *to});
            r._keys.push_back(argv[1]);
            r._null_array = false;
            return r;
        }
        case redis_command_id::blmpop:
        case redis_command_id::bzmpop: {
            // BLMPOP timeout numkeys key [key ...] LEFT|RIGHT [COUNT count],
            // BZMPOP timeout numkeys key [key ...] MIN|MAX [COUNT count]
            if (n < 5) {
                break;
            }
            if (auto e = timeout_at(1)) {
                return *e;
            }
            const bool zset = id == redis_command_id::bzmpop;
            if (zset) {
                r._length = "ZCARD";
            }
            std::vector<std::string> pop{zset ? "ZMPOP" : "LMPOP"};
            pop.insert(pop.end(), argv.begin() + 2, argv.end());
            // The keys, when numkeys is sane; the pop itself answers when
            // not.
            char* end = nullptr;
            const auto numkeys = std::strtoll(argv[2].c_str(), &end, 10);
            if (end == argv[2].c_str() + argv[2].size() && numkeys > 0 &&
                static_cast<std::size_t>(numkeys) + 4 <= n) {
                for (std::size_t i = 0; i < static_cast<std::size_t>(numkeys); ++i) {
                    r._keys.push_back(argv[3 + i]);
                }
            }
            r._attempts.push_back(std::move(pop));
            return r;
        }
        default:
            return std::string("ERR not a blocking command");
    }
    std::string lower = argv.empty() ? std::string() : argv[0];
    for (auto& c : lower) {
        if (c >= 'A' && c <= 'Z') {
            c = static_cast<char>(c - 'A' + 'a');
        }
    }
    return "ERR wrong number of arguments for '" + lower + "' command";
}

/// What a non-blocking attempt's reply bytes mean for a parked client.
enum class attempt_result : std::uint8_t {
    /// It found an element: the reply goes to the client.
    served,
    /// Nothing there: keep waiting.
    empty,
    /// The data layer could not say right now (no leader, a lock, a split,
    /// a timeout): keep waiting and try again soon.
    transient,
    /// An answer that waiting cannot change (`WRONGTYPE`, `NOPERM`, a
    /// syntax error): the reply goes to the client.
    final_error,
};

[[nodiscard]] inline auto classify(std::string_view reply) noexcept -> attempt_result {
    // `*0` is `ZPOPMIN key` on a missing key; no list attempt answers it.
    if (reply == "$-1\r\n" || reply == "*-1\r\n" || reply == "_\r\n" || reply == "*0\r\n") {
        return attempt_result::empty;
    }
    if (reply.empty() || reply.front() != '-') {
        return attempt_result::served;
    }
    if (reply.starts_with("-TRYAGAIN") || reply.starts_with("-LOADING") ||
        reply.starts_with("-KYTHIRA.MOVED") || reply.find("retry") != std::string_view::npos ||
        reply.find("no shard owns") != std::string_view::npos) {
        return attempt_result::transient;
    }
    return attempt_result::final_error;
}

/// The leader's soft table (Component 12): which front ends watch which
/// keys, each until its lease runs out. Not thread safe; the front end
/// holds a lock around it.
class watch_table {
public:
    /// Records (or renews) `endpoint`'s watch on `key` until `until`.
    void watch(const std::string& key, const std::string& endpoint, clock::time_point until) {
        _by_key[key][endpoint] = until;
    }

    /// The front ends to wake for a write to `keys`, each with the watched
    /// keys among them; expired watches are dropped as they are met. The
    /// watches stay: a front end with several clients on a key may need
    /// several wakes.
    [[nodiscard]] auto woken(const std::vector<std::string>& keys, clock::time_point now)
        -> std::map<std::string, std::vector<std::string>> {
        std::map<std::string, std::vector<std::string>> out;
        for (const auto& key : keys) {
            auto it = _by_key.find(key);
            if (it == _by_key.end()) {
                continue;
            }
            for (auto w = it->second.begin(); w != it->second.end();) {
                if (w->second <= now) {
                    w = it->second.erase(w);
                    continue;
                }
                auto& list = out[w->first];
                if (std::find(list.begin(), list.end(), key) == list.end()) {
                    list.push_back(key);
                }
                ++w;
            }
            if (it->second.empty()) {
                _by_key.erase(it);
            }
        }
        return out;
    }

    /// Drops every expired watch.
    void prune(clock::time_point now) {
        for (auto it = _by_key.begin(); it != _by_key.end();) {
            std::erase_if(it->second, [&](const auto& w) { return w.second <= now; });
            it = it->second.empty() ? _by_key.erase(it) : std::next(it);
        }
    }

    /// Forgets every watch: a leader that lost its group's leadership.
    void clear() { _by_key.clear(); }

    [[nodiscard]] auto empty() const noexcept -> bool { return _by_key.empty(); }
    /// Watched keys.
    [[nodiscard]] auto size() const noexcept -> std::size_t { return _by_key.size(); }

private:
    std::map<std::string, std::map<std::string, clock::time_point>> _by_key;
};

/// A front end's parked clients, in arrival order per key (Requirement
/// 27.3: FIFO per front end; nothing is promised across front ends).
/// `T` is whatever the front end keeps per client. Not thread safe.
template<typename T> class waiters {
public:
    struct waiter {
        std::vector<std::string> _keys;
        std::optional<clock::time_point> _deadline;
        T _payload;
    };

    /// Parks a client; returns its id, which also orders arrival.
    auto add(std::vector<std::string> keys, std::optional<clock::time_point> deadline, T payload)
        -> std::uint64_t {
        const auto id = ++_next;
        for (const auto& k : keys) {
            _by_key[k].insert(id);
        }
        _all.emplace(id, waiter{std::move(keys), deadline, std::move(payload)});
        return id;
    }

    /// Unparks `id`, returning what it held.
    auto remove(std::uint64_t id) -> std::optional<T> {
        auto it = _all.find(id);
        if (it == _all.end()) {
            return std::nullopt;
        }
        for (const auto& k : it->second._keys) {
            auto by = _by_key.find(k);
            if (by != _by_key.end()) {
                by->second.erase(id);
                if (by->second.empty()) {
                    _by_key.erase(by);
                }
            }
        }
        auto out = std::move(it->second._payload);
        _all.erase(it);
        return out;
    }

    [[nodiscard]] auto find(std::uint64_t id) -> waiter* {
        auto it = _all.find(id);
        return it == _all.end() ? nullptr : &it->second;
    }

    /// The clients waiting on `key`, oldest first.
    [[nodiscard]] auto on_key(const std::string& key) const -> std::vector<std::uint64_t> {
        auto it = _by_key.find(key);
        if (it == _by_key.end()) {
            return {};
        }
        return {it->second.begin(), it->second.end()};
    }

    /// Every parked client, oldest first.
    [[nodiscard]] auto ids() const -> std::vector<std::uint64_t> {
        std::vector<std::uint64_t> out;
        out.reserve(_all.size());
        for (const auto& [id, w] : _all) {
            out.push_back(id);
        }
        return out;
    }

    /// The clients whose timeout has passed, oldest first.
    [[nodiscard]] auto expired(clock::time_point now) const -> std::vector<std::uint64_t> {
        std::vector<std::uint64_t> out;
        for (const auto& [id, w] : _all) {
            if (w._deadline && *w._deadline <= now) {
                out.push_back(id);
            }
        }
        return out;
    }

    /// The keys some client waits on.
    [[nodiscard]] auto keys() const -> std::vector<std::string> {
        std::vector<std::string> out;
        out.reserve(_by_key.size());
        for (const auto& [k, ids] : _by_key) {
            out.push_back(k);
        }
        return out;
    }

    [[nodiscard]] auto size() const noexcept -> std::size_t { return _all.size(); }
    [[nodiscard]] auto empty() const noexcept -> bool { return _all.empty(); }

private:
    std::uint64_t _next = 0;
    std::map<std::uint64_t, waiter> _all;
    std::map<std::string, std::set<std::uint64_t>> _by_key;
};

}  // namespace kythira::redis_blocking
