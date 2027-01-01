// Copyright (c) 2027 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file redis_monitor.hpp
/// `MONITOR` (redis-general-data-types task 45, Requirement 45.4): the line
/// Redis 7.4 streams for each command, what it hides, and the backlog a
/// gateway keeps for the other gateways' monitors until they collect it.

#include <kythira/redis/redis_command_types.hpp>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <deque>
#include <map>
#include <mutex>
#include <string>
#include <string_view>
#include <vector>

namespace kythira::redis_monitor {

/// Redis's sdscatrepr: the argument in double quotes, with `\\`, `"`,
/// `\n`, `\r`, `\t`, `\a` and `\b` escaped, other printable bytes as they
/// are, and every other byte as `\xHH`.
[[nodiscard]] inline auto quote(std::string_view s) -> std::string {
    std::string out;
    out.reserve(s.size() + 2);
    out += '"';
    for (const char ch : s) {
        const auto c = static_cast<unsigned char>(ch);
        switch (c) {
            case '\\':
                out += "\\\\";
                break;
            case '"':
                out += "\\\"";
                break;
            case '\n':
                out += "\\n";
                break;
            case '\r':
                out += "\\r";
                break;
            case '\t':
                out += "\\t";
                break;
            case '\a':
                out += "\\a";
                break;
            case '\b':
                out += "\\b";
                break;
            default:
                if (c >= 0x20 && c < 0x7f) {
                    out += ch;
                } else {
                    char hex[5];
                    std::snprintf(hex, sizeof(hex), "\\x%02x", c);
                    out += hex;
                }
        }
    }
    out += '"';
    return out;
}

/// Whether a monitor is shown a command at all: Redis hides every command
/// flagged admin and commands it does not know, which it never runs. For a
/// container command the flag is its subcommand's: `CLIENT SETNAME` and
/// `ACL WHOAMI` are shown, `CLIENT KILL` and `ACL SETUSER` are not.
[[nodiscard]] inline auto shown(std::string_view upper, const std::vector<std::string>& argv,
                                const redis_command_info* info) -> bool {
    if (info == nullptr) {
        return false;
    }
    constexpr std::string_view k_containers[] = {
        "ACL",    "CLIENT", "CLUSTER", "COMMAND", "CONFIG",  "FUNCTION", "LATENCY", "MEMORY",
        "MODULE", "OBJECT", "PUBSUB",  "SCRIPT",  "SLOWLOG", "XGROUP",   "XINFO"};
    // Redis 7.4's subcommands flagged admin (COMMAND INFO).
    constexpr std::string_view k_admin[] = {"ACL|DELUSER",
                                            "ACL|DRYRUN",
                                            "ACL|GETUSER",
                                            "ACL|LIST",
                                            "ACL|LOAD",
                                            "ACL|LOG",
                                            "ACL|SAVE",
                                            "ACL|SETUSER",
                                            "ACL|USERS",
                                            "CLIENT|KILL",
                                            "CLIENT|LIST",
                                            "CLIENT|NO-EVICT",
                                            "CLIENT|PAUSE",
                                            "CLIENT|UNBLOCK",
                                            "CLIENT|UNPAUSE",
                                            "CLUSTER|ADDSLOTS",
                                            "CLUSTER|ADDSLOTSRANGE",
                                            "CLUSTER|BUMPEPOCH",
                                            "CLUSTER|COUNT-FAILURE-REPORTS",
                                            "CLUSTER|DELSLOTS",
                                            "CLUSTER|DELSLOTSRANGE",
                                            "CLUSTER|FAILOVER",
                                            "CLUSTER|FLUSHSLOTS",
                                            "CLUSTER|FORGET",
                                            "CLUSTER|MEET",
                                            "CLUSTER|REPLICAS",
                                            "CLUSTER|REPLICATE",
                                            "CLUSTER|RESET",
                                            "CLUSTER|SAVECONFIG",
                                            "CLUSTER|SET-CONFIG-EPOCH",
                                            "CLUSTER|SETSLOT",
                                            "CLUSTER|SLAVES",
                                            "CONFIG|GET",
                                            "CONFIG|RESETSTAT",
                                            "CONFIG|REWRITE",
                                            "CONFIG|SET",
                                            "LATENCY|DOCTOR",
                                            "LATENCY|GRAPH",
                                            "LATENCY|HISTOGRAM",
                                            "LATENCY|HISTORY",
                                            "LATENCY|LATEST",
                                            "LATENCY|RESET",
                                            "MODULE|LIST",
                                            "MODULE|LOAD",
                                            "MODULE|LOADEX",
                                            "MODULE|UNLOAD",
                                            "SLOWLOG|GET",
                                            "SLOWLOG|LEN",
                                            "SLOWLOG|RESET"};
    if (argv.size() >= 2 && std::ranges::find(k_containers, upper) != std::end(k_containers)) {
        std::string full(upper);
        full += '|';
        for (const char c : argv[1]) {
            full += static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
        }
        return std::ranges::find(k_admin, full) == std::end(k_admin);
    }
    // KYTHIRA.MIGRATE, which carries a source's credentials, is admin too.
    return (info->flags & redis_command_flag::admin) == 0;
}

/// The arguments Redis replaces with `(redacted)`: `AUTH`'s, `HELLO`'s
/// after `AUTH`, and `MIGRATE`'s after `AUTH` or `AUTH2`.
[[nodiscard]] inline auto redacted(std::string_view upper, const std::vector<std::string>& argv)
    -> std::vector<bool> {
    std::vector<bool> out(argv.size(), false);
    const auto is = [](std::string_view a, std::string_view word) {
        return a.size() == word.size() &&
               std::equal(a.begin(), a.end(), word.begin(), [](char x, char y) {
                   return std::toupper(static_cast<unsigned char>(x)) == y;
               });
    };
    if (upper == "AUTH") {
        for (std::size_t i = 1; i < argv.size() && i <= 2; ++i) {
            out[i] = true;
        }
    } else if (upper == "HELLO") {
        for (std::size_t i = 2; i < argv.size(); ++i) {
            if (is(argv[i], "AUTH") && i + 2 < argv.size()) {
                out[i + 1] = true;
                out[i + 2] = true;
                i += 2;
            }
        }
    } else if (upper == "MIGRATE") {
        for (std::size_t i = 6; i < argv.size(); ++i) {
            if (is(argv[i], "AUTH") && i + 1 < argv.size()) {
                out[++i] = true;
            } else if (is(argv[i], "AUTH2") && i + 2 < argv.size()) {
                out[i + 1] = true;
                out[i + 2] = true;
                i += 2;
            } else if (is(argv[i], "KEYS")) {
                break;
            }
        }
    }
    return out;
}

/// One monitor line as Redis 7.4 writes it: `+<seconds>.<microseconds>
/// [<db> <client address>] "arg" ...` and CRLF.
[[nodiscard]] inline auto line(std::chrono::system_clock::time_point at, int db,
                               std::string_view client, std::string_view upper,
                               const std::vector<std::string>& argv) -> std::string {
    const auto us =
        std::chrono::duration_cast<std::chrono::microseconds>(at.time_since_epoch()).count();
    char head[64];
    std::snprintf(head, sizeof(head), "+%lld.%06lld [%d ", static_cast<long long>(us / 1000000),
                  static_cast<long long>(us % 1000000), db);
    std::string out = head;
    out += client;
    out += "] ";
    const auto hide = redacted(upper, argv);
    for (std::size_t i = 0; i < argv.size(); ++i) {
        if (i != 0) {
            out += ' ';
        }
        out += hide[i] ? std::string("\"(redacted)\"") : quote(argv[i]);
    }
    out += "\r\n";
    return out;
}

/// A line's time in microseconds, for merging lines from several gateways
/// in time order; 0 for a line that does not start as `line` writes one.
[[nodiscard]] inline auto line_time(std::string_view l) -> std::int64_t {
    std::int64_t sec = 0;
    std::int64_t usec = 0;
    std::size_t i = 1;
    if (l.empty() || l[0] != '+') {
        return 0;
    }
    for (; i < l.size() && l[i] >= '0' && l[i] <= '9'; ++i) {
        sec = sec * 10 + (l[i] - '0');
    }
    if (i >= l.size() || l[i] != '.') {
        return 0;
    }
    for (++i; i < l.size() && l[i] >= '0' && l[i] <= '9'; ++i) {
        usec = usec * 10 + (l[i] - '0');
    }
    return sec * 1000000 + usec;
}

/// Commands a monitoring connection may no longer run: Redis flags the
/// connection a replica, which refuses every command that reads or writes
/// keys or may replicate (`PUBLISH`, `SPUBLISH`, scripts and functions).
[[nodiscard]] inline auto refused_while_monitoring(std::string_view upper,
                                                   const redis_command_info* info) -> bool {
    if (info == nullptr) {
        return false;
    }
    if ((info->flags & (redis_command_flag::readonly | redis_command_flag::write)) != 0) {
        return true;
    }
    return upper == "PUBLISH" || upper == "SPUBLISH" || upper == "EVAL" || upper == "EVALSHA" ||
           upper == "EVAL_RO" || upper == "EVALSHA_RO" || upper == "FCALL" || upper == "FCALL_RO";
}

/// The lines waiting for the other gateways' monitors: one backlog per
/// collecting gateway, named by the token it collects with. A backlog no
/// one has collected for `lease` is dropped (its gateway stopped
/// monitoring or went away); past `max_bytes` the oldest lines go, and are
/// counted.
class backlog {
public:
    using clock = std::chrono::steady_clock;

    backlog(std::size_t max_bytes, std::chrono::milliseconds lease)
        : _max_bytes(max_bytes), _lease(lease) {}

    /// Whether any gateway is collecting; cheap enough for every command.
    [[nodiscard]] auto any() const -> bool { return _count.load(std::memory_order_relaxed) != 0; }

    auto put(const std::string& l, clock::time_point now = clock::now()) -> void {
        std::lock_guard lock(_mu);
        for (auto it = _queues.begin(); it != _queues.end();) {
            if (now - it->second._seen > _lease) {
                it = _queues.erase(it);
                continue;
            }
            auto& q = it->second;
            q._lines.push_back(l);
            q._bytes += l.size();
            while (q._bytes > _max_bytes && !q._lines.empty()) {
                q._bytes -= q._lines.front().size();
                q._lines.pop_front();
                ++_dropped;
            }
            ++it;
        }
        _count.store(_queues.size(), std::memory_order_relaxed);
    }

    /// The lines waiting for `token`, oldest first, at most `max_bytes` of
    /// them (at least one); registers `token` when it is new.
    auto take(const std::string& token, std::size_t max_bytes, clock::time_point now = clock::now())
        -> std::vector<std::string> {
        std::lock_guard lock(_mu);
        auto& q = _queues[token];
        q._seen = now;
        _count.store(_queues.size(), std::memory_order_relaxed);
        std::vector<std::string> out;
        std::size_t bytes = 0;
        while (!q._lines.empty() && (out.empty() || bytes + q._lines.front().size() <= max_bytes)) {
            bytes += q._lines.front().size();
            q._bytes -= q._lines.front().size();
            out.push_back(std::move(q._lines.front()));
            q._lines.pop_front();
        }
        return out;
    }

    auto forget(const std::string& token) -> void {
        std::lock_guard lock(_mu);
        _queues.erase(token);
        _count.store(_queues.size(), std::memory_order_relaxed);
    }

    [[nodiscard]] auto dropped() const -> std::uint64_t {
        std::lock_guard lock(_mu);
        return _dropped;
    }

private:
    struct queue {
        std::deque<std::string> _lines;
        std::size_t _bytes = 0;
        clock::time_point _seen;
    };
    mutable std::mutex _mu;
    std::map<std::string, queue> _queues;
    std::atomic<std::size_t> _count{0};
    std::size_t _max_bytes;
    std::chrono::milliseconds _lease;
    std::uint64_t _dropped = 0;
};

}  // namespace kythira::redis_monitor
