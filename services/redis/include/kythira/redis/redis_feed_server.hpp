// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file redis_feed_server.hpp
/// @brief Outbound replication: an external Redis or Valkey replica of a
///        Kythira gateway (.kiro/specs/redis-migration-tooling/ task 6,
///        design Component 4, Requirements 6.1, 6.3, 6.4 and 6.6).
///
/// The replica runs `REPLICAOF <gateway> <port>` and sends the usual
/// handshake: `AUTH`, `REPLCONF listening-port`, `REPLCONF capa eof capa
/// psync2`, then `PSYNC <replid|?> <offset|-1>` (or `SYNC`). The gateway
/// that receives it streams from its own replicas of every group:
///
/// 1. a full sync: `+FULLRESYNC <replid> 0`, then an RDB of every group
///    read at its applied index `I_g` (the group's change feed was tapped
///    first, under the same lock, so nothing between the read and the feed
///    is missed), disk-less (`$EOF:<mark>`) when the replica said `capa
///    eof`, else with its length first;
/// 2. `SELECT 0`, then each group's feed after `I_g` (redis_change_feed.hpp),
///    groups interleaved as their effects arrive: in order per group, so per
///    key, not across groups (deviation M1);
/// 3. `PING` when idle, `REPLCONF GETACK *` when a `WAIT` is waiting.
///
/// The replication offset counts the stream's bytes, as Redis's does. Every
/// few hundred kilobytes the server records the offset with the index each
/// group's feed had reached when those bytes were sent (a checkpoint). A
/// replica that comes back with `PSYNC <replid> <offset>` resumes from the
/// newest checkpoint at or before its offset when every group's feed still
/// holds that index and the groups are the same; the effects between the
/// checkpoint and its offset arrive again, which the absolute writes make
/// harmless (deviation M2). Otherwise it gets a full sync. A replid names
/// one full sync and everything streamed after it, so two replicas'
/// offsets never mix. Checkpoints live on the gateway that served the
/// sync; a replica that reconnects to another gateway takes a full sync.
///
/// The gateway serving a replica needs a replica of every group, as
/// `KYTHIRA.RDB EXPORT` does. A group split, merge or snapshot install
/// (the feed resets) drops the link, and the replica's reconnection takes a
/// full sync.
///
/// This header holds what does not depend on the gateway's host: the
/// command parsers, the link and replica records, the checkpoints and the
/// `INFO replication` / `ROLE` text. redis_front_end_impl.hpp runs the
/// stream.

#include <kythira/redis/resp_protocol.hpp>

#include <algorithm>
#include <atomic>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <random>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

namespace kythira {

/// A client connection as the stream writes to it, from any thread.
struct redis_session_link {
    /// Queues bytes to send; false once the connection closed (or closed
    /// it for passing its output buffer limit).
    std::function<bool(std::string)> _push;
    /// Bytes queued and not yet written to the socket.
    std::function<std::size_t()> _queued;
    std::function<void()> _close;
    /// The connection's RESP version (`HELLO`), for writers on other
    /// threads: client-side caching's redirect target (task 46).
    std::atomic<int> _protocol{2};
};

/// `PSYNC <replid> <offset>` or `SYNC` (replid `?`, offset -1).
struct redis_psync_request {
    std::string _replid = "?";
    std::int64_t _offset = -1;
};

[[nodiscard]] inline auto parse_redis_psync_request(const std::vector<std::string>& argv)
    -> std::variant<redis_psync_request, std::string> {
    if (resp_iequals(argv.front(), "SYNC")) {
        if (argv.size() != 1) {
            return std::string("ERR wrong number of arguments for 'sync' command");
        }
        return redis_psync_request{};
    }
    if (argv.size() != 3) {
        return std::string("ERR wrong number of arguments for 'psync' command");
    }
    redis_psync_request r;
    r._replid = argv[1];
    const auto& o = argv[2];
    if (std::from_chars(o.data(), o.data() + o.size(), r._offset).ptr != o.data() + o.size()) {
        return std::string("ERR value is not an integer or out of range");
    }
    return r;
}

/// A new replication id: 40 hex digits, as Redis's.
[[nodiscard]] inline auto redis_new_replid() -> std::string {
    static constexpr std::string_view k_hex = "0123456789abcdef";
    std::random_device rd;
    std::mt19937_64 gen((static_cast<std::uint64_t>(rd()) << 32U) ^ rd());
    std::string out(40, '0');
    for (auto& c : out) {
        c = k_hex[gen() % 16];
    }
    return out;
}

/// One external replica's link, shared by its stream thread, its
/// session's `REPLCONF ACK`s, `WAIT`, `INFO` and `ROLE`.
struct redis_feed_replica {
    enum class state : std::uint8_t {
        wait_bgsave,
        send_bulk,
        online
    };

    std::uint64_t _id = 0;
    std::string _ip;
    std::uint16_t _listening_port = 0;
    std::string _replid;
    std::atomic<state> _state{state::wait_bgsave};
    /// Stream bytes sent, as the replica will count them.
    std::atomic<std::int64_t> _offset{0};
    /// The last `REPLCONF ACK` offset; -1 before the first.
    std::atomic<std::int64_t> _acked{-1};
    std::atomic<std::uint64_t> _acked_ms{0};
    /// Ask the replica for an acknowledgement now (a `WAIT` is waiting).
    std::atomic<bool> _getack{false};
    std::atomic<bool> _stop{false};
    /// The stream thread has finished; it can be joined.
    std::atomic<bool> _done{false};
    std::atomic<std::uint64_t> _full_syncs{0};
    std::atomic<std::uint64_t> _partial_syncs{0};

    /// After each send: the offset reached and the index of each group's
    /// feed whose effects that offset covers. `WAIT` reads them.
    auto mark(std::int64_t offset, std::map<std::string, std::uint64_t> cursors) -> void {
        std::lock_guard lock(_marks_mu);
        _marks.emplace_back(offset, std::move(cursors));
        while (_marks.size() > k_max_marks) {
            _marks.pop_front();
        }
    }

    /// The first offset at which every group in `targets` had reached its
    /// target index; nullopt when none has yet (or the marks no longer go
    /// back far enough, which answers the same: not yet acknowledged).
    [[nodiscard]] auto offset_covering(const std::map<std::string, std::uint64_t>& targets) const
        -> std::optional<std::int64_t> {
        std::lock_guard lock(_marks_mu);
        for (const auto& [offset, cursors] : _marks) {
            bool all = true;
            for (const auto& [group, index] : targets) {
                auto it = cursors.find(group);
                if (it != cursors.end() && it->second < index) {
                    all = false;
                    break;
                }
            }
            if (all) {
                return offset;
            }
        }
        return std::nullopt;
    }

    [[nodiscard]] auto state_name() const -> std::string_view {
        switch (_state.load()) {
            case state::wait_bgsave:
                return "wait_bgsave";
            case state::send_bulk:
                return "send_bulk";
            case state::online:
                return "online";
        }
        return "online";
    }

private:
    static constexpr std::size_t k_max_marks = 4096;
    mutable std::mutex _marks_mu;
    std::deque<std::pair<std::int64_t, std::map<std::string, std::uint64_t>>> _marks;
};

/// The offset -> per-group index map (Requirement 6.4), per replid.
class redis_feed_checkpoints {
public:
    using cursors = std::map<std::string, std::uint64_t>;

    auto record(const std::string& replid, std::int64_t offset, cursors c) -> void {
        std::lock_guard lock(_mu);
        auto& list = _by_replid[replid];
        if (!list.empty() && list.back().first >= offset) {
            return;
        }
        list.emplace_back(offset, std::move(c));
        while (list.size() > k_per_replid) {
            list.pop_front();
        }
        _order.erase(std::remove(_order.begin(), _order.end(), replid), _order.end());
        _order.push_back(replid);
        while (_order.size() > k_replids) {
            _by_replid.erase(_order.front());
            _order.pop_front();
        }
    }

    /// The newest checkpoint of `replid` at or before `offset`.
    [[nodiscard]] auto at_or_before(const std::string& replid, std::int64_t offset) const
        -> std::optional<std::pair<std::int64_t, cursors>> {
        std::lock_guard lock(_mu);
        auto it = _by_replid.find(replid);
        if (it == _by_replid.end()) {
            return std::nullopt;
        }
        std::optional<std::pair<std::int64_t, cursors>> out;
        for (const auto& cp : it->second) {
            if (cp.first > offset) {
                break;
            }
            out = cp;
        }
        return out;
    }

    /// A resume at `offset` continues the stream from there: checkpoints
    /// after it described bytes the replica never got.
    auto truncate_after(const std::string& replid, std::int64_t offset) -> void {
        std::lock_guard lock(_mu);
        auto it = _by_replid.find(replid);
        if (it == _by_replid.end()) {
            return;
        }
        while (!it->second.empty() && it->second.back().first > offset) {
            it->second.pop_back();
        }
    }

private:
    static constexpr std::size_t k_per_replid = 1024;
    static constexpr std::size_t k_replids = 16;
    mutable std::mutex _mu;
    std::map<std::string, std::deque<std::pair<std::int64_t, cursors>>> _by_replid;
    std::deque<std::string> _order;
};

/// What `INFO replication` and `ROLE` show of one replica.
struct redis_feed_replica_view {
    std::string _ip;
    std::uint16_t _port = 0;
    std::string _state;
    std::int64_t _offset = 0;  ///< acknowledged (0 before the first ACK)
    std::uint64_t _lag_s = 0;
};

[[nodiscard]] inline auto redis_feed_view(const redis_feed_replica& r, std::uint64_t now_ms)
    -> redis_feed_replica_view {
    const auto acked_ms = r._acked_ms.load();
    return {r._ip, r._listening_port, std::string(r.state_name()),
            std::max<std::int64_t>(r._acked.load(), 0),
            acked_ms == 0 || now_ms < acked_ms ? 0 : (now_ms - acked_ms) / 1000};
}

/// `INFO replication` for a primary with `replicas` (Requirement 6.6).
[[nodiscard]] inline auto redis_primary_info(const std::vector<redis_feed_replica_view>& replicas,
                                             const std::string& replid, std::int64_t offset,
                                             std::size_t backlog_bytes) -> std::string {
    std::string out;
    const auto field = [&](std::string_view k, const std::string& v) {
        out.append(k).append(":").append(v).append("\r\n");
    };
    field("role", "master");
    field("connected_slaves", std::to_string(replicas.size()));
    for (std::size_t i = 0; i < replicas.size(); ++i) {
        const auto& r = replicas[i];
        field("slave" + std::to_string(i),
              "ip=" + r._ip + ",port=" + std::to_string(r._port) + ",state=" + r._state +
                  ",offset=" + std::to_string(r._offset) + ",lag=" + std::to_string(r._lag_s));
    }
    field("master_failover_state", "no-failover");
    field("master_replid", replid.empty() ? std::string(40, '0') : replid);
    field("master_replid2", std::string(40, '0'));
    field("master_repl_offset", std::to_string(offset));
    field("second_repl_offset", "-1");
    field("repl_backlog_active", replicas.empty() ? "0" : "1");
    field("repl_backlog_size", std::to_string(backlog_bytes));
    return out;
}

}  // namespace kythira
