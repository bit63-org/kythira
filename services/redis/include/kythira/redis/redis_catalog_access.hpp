// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file redis_catalog_access.hpp
/// @brief How every Redis node reads and writes the catalog group
///        (.kiro/specs/redis-general-data-types/ task 23, design
///        Component 15).
///
/// A data node holding a replica reads it directly. Every other node (a
/// front end or gateway without the data layer, or a data node outside the
/// catalog's voters) keeps a **cached copy** with its version, refreshed
/// from a replica over the internal link:
///
/// | Command | Answer (one bulk string, `encode(answer)`) |
/// |---|---|
/// | `KYTHIRA.DATA CATALOG SINCE <version> [<wait-ms>]` | the state when newer than `<version>`,
/// else `unchanged`; waits up to `<wait-ms>` (at most 1000) for a change | | `KYTHIRA.DATA CATALOG
/// PROPOSE <batch>` | `applied` with the apply result, `not_leader` with the leader it knows, or
/// `failed` | | `KYTHIRA.DATA CATALOG CREATE <voter>...` | `applied` (founded) or `unchanged`
/// (already held) | | `KYTHIRA.DATA CATALOG REFRESH <version>` | the version this node holds once
/// it has caught up to `<version>` (or its wait ran out) |
///
/// Every answer carries the leader the replica knows, so a caller goes to
/// the leader next time. A write is acknowledged only once it has applied
/// on the leader and every node `peers` names has refreshed to it
/// (Requirements 29.2 and 33.1: a change is visible everywhere before it
/// replies); a node that cannot be reached is named in the answer, so the
/// caller can say so, rather than the write blocking forever on it.
///
/// `SINCE` waits on the replica's state machine for a short, bounded time
/// rather than parking the connection as a blocking command does (task
/// 24): its caller holds a thread for the whole internal exchange anyway,
/// so parking would free only a worker on the replica. The cache instead
/// refreshes on demand (a read older than its allowance asks again) and on
/// a writer's `REFRESH`.

#include <kythira/redis/redis_catalog.hpp>

#include <algorithm>
#include <charconv>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <variant>
#include <vector>

namespace kythira::redis_catalog {

/// The most a `SINCE` may wait on the replica.
inline constexpr std::chrono::milliseconds k_max_since_wait{1000};

enum class answer_status : std::uint8_t {
    /// The state follows.
    state = 0,
    /// Nothing newer than the caller's version.
    unchanged = 1,
    /// This node holds no replica.
    no_replica = 2,
    /// Not the leader; the leader it knows is in the answer, if any.
    not_leader = 3,
    /// A proposal applied (its result follows), a replica was founded, or
    /// a refresh reached its version (the version follows).
    applied = 4,
    /// The proposal did not commit in time; it may still commit.
    failed = 5,
};

/// One `KYTHIRA.DATA CATALOG` answer: `u8 status, bytes leader, then
/// per status the state (state), the apply result (applied to a PROPOSE)
/// or a varint version (applied to a REFRESH)`.
struct answer {
    answer_status _status = answer_status::unchanged;
    std::string _leader;
    std::optional<state> _state;
    std::optional<apply_result> _result;
    std::optional<std::uint64_t> _version;
};

[[nodiscard]] inline auto encode(const answer& a) -> std::string {
    std::string out;
    out.push_back(static_cast<char>(a._status));
    detail::put_bytes(out, a._leader);
    out.push_back(a._state ? '\1' : '\0');
    if (a._state) {
        detail::put_bytes(out, encode(*a._state));
    }
    out.push_back(a._result ? '\1' : '\0');
    if (a._result) {
        detail::put_bytes(out, encode(*a._result));
    }
    out.push_back(a._version ? '\1' : '\0');
    if (a._version) {
        detail::put_varint(out, *a._version);
    }
    return out;
}

/// @throws redis_format_too_new for a state from a newer build.
[[nodiscard]] inline auto decode_answer(std::string_view in) -> std::optional<answer> {
    detail::reader r(in);
    answer a;
    const auto s = r.byte();
    auto leader = r.bytes();
    if (!s || *s > static_cast<std::uint8_t>(answer_status::failed) || !leader) {
        return std::nullopt;
    }
    a._status = static_cast<answer_status>(*s);
    a._leader = std::move(*leader);
    const auto has_state = r.byte();
    if (!has_state || *has_state > 1) {
        return std::nullopt;
    }
    if (*has_state == 1) {
        auto bytes = r.bytes();
        if (!bytes) {
            return std::nullopt;
        }
        a._state = decode_state(*bytes);
        if (!a._state) {
            return std::nullopt;
        }
    }
    const auto has_result = r.byte();
    if (!has_result || *has_result > 1) {
        return std::nullopt;
    }
    if (*has_result == 1) {
        auto bytes = r.bytes();
        if (!bytes) {
            return std::nullopt;
        }
        a._result = decode_apply_result(*bytes);
        if (!a._result) {
            return std::nullopt;
        }
    }
    const auto has_version = r.byte();
    if (!has_version || *has_version > 1) {
        return std::nullopt;
    }
    if (*has_version == 1) {
        a._version = r.varint();
        if (!a._version) {
            return std::nullopt;
        }
    }
    if (!r.done()) {
        return std::nullopt;
    }
    return a;
}

/// What a write did.
struct write_outcome {
    apply_result _result;
    /// The nodes `peers` named that did not confirm the new version.
    std::vector<std::string> _unconfirmed;
};

/// A node's way to the catalog. Thread-safe.
class access {
public:
    struct hooks {
        /// This node's replica, on a data node; may be null, or hold no
        /// group yet.
        std::shared_ptr<catalog_group> _local;
        /// Sends a command to a node's gateway (`host:port`) on the
        /// internal link: the raw RESP reply, or nullopt.
        std::function<std::optional<std::string>(const std::string&,
                                                 const std::vector<std::string>&)>
            _call;
        /// The gateways (`host:port`) of the data nodes that may hold a
        /// replica.
        std::function<std::vector<std::string>()> _data_nodes;
        /// The gateway of the node with this id (its text), if known.
        std::function<std::optional<std::string>(const std::string&)> _endpoint_of;
        /// Every other gateway and front end, as the `host:port` of its
        /// gateway, that a write waits for.
        std::function<std::vector<std::string>()> _peers;
        /// How long a write waits for its entry and for the peers.
        std::chrono::milliseconds _timeout{3000};
    };

    explicit access(hooks h) : _hooks(std::move(h)) {}

    /// Whether this node holds a replica of the group now.
    [[nodiscard]] auto holds_replica() const -> bool {
        return _hooks._local && _hooks._local->held();
    }

    /// The catalog: this node's replica's, or the cached copy, refreshed
    /// first when older than `max_age`. nullopt when no replica answers and
    /// nothing was ever cached (no catalog yet).
    [[nodiscard]] auto read(std::chrono::milliseconds max_age) -> std::optional<state> {
        if (holds_replica()) {
            if (auto s = _hooks._local->read()) {
                remember(*s, {});
                return s;
            }
        }
        {
            const std::scoped_lock lock(_mu);
            if (_cache && std::chrono::steady_clock::now() - _fetched <= max_age) {
                return _cache;
            }
        }
        (void)refresh(0, std::chrono::milliseconds{0});
        const std::scoped_lock lock(_mu);
        return _cache;
    }

    /// The version this node holds (the replica's or the cache's), 0 for
    /// none.
    [[nodiscard]] auto version() -> std::uint64_t {
        if (holds_replica()) {
            if (auto s = _hooks._local->read()) {
                return s->_version;
            }
        }
        const std::scoped_lock lock(_mu);
        return _cache ? _cache->_version : 0;
    }

    /// How long ago a replica last confirmed this node's cached copy (sent
    /// it, or said it has nothing newer), and the leader the last answer
    /// named; nullopt for a node that holds a replica or has nothing
    /// cached. A copy that stays old while reads go on means no replica
    /// answers this node: it then serves that copy, so `KYTHIRA.CATALOG
    /// STATUS` shows the age to tell a stale copy from a quiet catalog.
    [[nodiscard]] auto cache_age()
        -> std::optional<std::pair<std::chrono::milliseconds, std::string>> {
        if (holds_replica()) {
            return std::nullopt;
        }
        const std::scoped_lock lock(_mu);
        if (!_cache) {
            return std::nullopt;
        }
        return std::pair{std::chrono::duration_cast<std::chrono::milliseconds>(
                             std::chrono::steady_clock::now() - _fetched),
                         _leader};
    }

    /// Whether the last refresh showed that the cluster has no catalog:
    /// this node holds no replica and has none cached, every data node
    /// answered that it holds none (true at once with no data nodes), and
    /// no other node answered with one. False while any data node is out
    /// of reach, since it may hold the catalog.
    [[nodiscard]] auto known_absent() -> bool {
        if (holds_replica()) {
            return false;
        }
        const std::scoped_lock lock(_mu);
        return _absent;
    }

    /// Brings this node to at least `want` (0: just ask once), waiting up to
    /// `wait` for a replica that lags. Returns the version held after.
    auto refresh(std::uint64_t want, std::chrono::milliseconds wait) -> std::uint64_t {
        const auto deadline = std::chrono::steady_clock::now() + wait;
        if (holds_replica()) {
            if (want == 0) {
                return version();
            }
            auto s = _hooks._local->wait_newer(want - 1, wait);
            return s ? s->_version : version();
        }
        do {
            // Whether this round shows there is no catalog at all: every
            // data node answered that it holds no replica (an unreachable
            // one may hold it) and no other node answered with one.
            std::vector<std::string> data;
            if (_hooks._data_nodes) {
                data = _hooks._data_nodes();
            }
            std::size_t data_absent = 0;
            bool other_holds = false;
            auto nodes = candidates();
            for (std::size_t i = 0; i < nodes.size(); ++i) {
                const auto node = nodes[i];
                const auto have = cached_version();
                if (want != 0 && have >= want) {
                    return have;
                }
                const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(
                    deadline - std::chrono::steady_clock::now());
                const auto w = std::clamp(left, std::chrono::milliseconds{0}, k_max_since_wait);
                auto a = ask(node, {"SINCE", std::to_string(have), std::to_string(w.count())});
                if (!a) {
                    continue;
                }
                if (a->_status == answer_status::no_replica) {
                    if (std::find(data.begin(), data.end(), node) != data.end()) {
                        ++data_absent;
                    }
                    continue;
                }
                other_holds = true;
                // A replica answers from its own copy, which may lag the
                // leader's. Without a version to reach (want 0) only the
                // leader's answer ends the read: otherwise the leader it
                // names is asked next, and one that names none (it knows no
                // leader) leaves the rest to be asked. Taking a follower's
                // "nothing newer" kept a gateway on an old catalog for as
                // long as that follower lagged and came first.
                const bool settles = want != 0 || from_leader(node, a->_leader, nodes, i);
                if (a->_status == answer_status::state && a->_state) {
                    remember(*a->_state, a->_leader);
                    if (settles) {
                        return cached_version();
                    }
                    continue;
                }
                if (a->_status == answer_status::unchanged) {
                    touch(a->_leader);
                    if (settles && (want == 0 || have >= want)) {
                        return have;
                    }
                }
            }
            {
                const std::scoped_lock lock(_mu);
                _absent = !_cache && !other_holds && data_absent == data.size();
            }
        } while (want != 0 && std::chrono::steady_clock::now() < deadline);
        return cached_version();
    }

    /// Applies `b` on the leader, then (with `wait_for_peers`) waits until
    /// every peer has it. Returns the outcome, or an error line (no
    /// catalog, no leader). A write that only this node needs to see at
    /// once (a migration job's progress: every writer compares versions on
    /// the leader anyway) skips the wait, so a peer that is down does not
    /// hold it up for the whole timeout.
    auto write(const batch& b, bool wait_for_peers = true)
        -> std::variant<write_outcome, std::string> {
        const auto deadline = std::chrono::steady_clock::now() + _hooks._timeout;
        std::optional<apply_result> result;
        std::string last_error = "ERR the catalog has no leader yet, retry";
        bool any_replica = false;
        while (!result && std::chrono::steady_clock::now() < deadline) {
            if (holds_replica()) {
                any_replica = true;
                if (_hooks._local->leading()) {
                    result = _hooks._local->propose(b);
                    if (result) {
                        break;
                    }
                }
            }
            for (const auto& node : candidates()) {
                auto a = ask(node, {"PROPOSE", encode(b)});
                if (!a) {
                    continue;
                }
                touch(a->_leader);
                if (a->_status == answer_status::no_replica) {
                    continue;
                }
                any_replica = true;
                if (a->_status == answer_status::applied && a->_result) {
                    result = a->_result;
                    break;
                }
                if (a->_status == answer_status::failed) {
                    last_error =
                        "ERR the catalog did not commit the change in time; it may "
                        "still apply";
                }
            }
            if (!result) {
                if (!any_replica) {
                    return std::string(
                        "ERR this cluster has no catalog yet (KYTHIRA.FORMAT UPGRADE 4)");
                }
                std::this_thread::sleep_for(std::chrono::milliseconds{50});
            }
        }
        if (!result) {
            return last_error;
        }
        write_outcome out{*result, {}};
        if (result->_status != apply_status::changed) {
            return out;
        }
        const auto left = [&] {
            return std::max(std::chrono::milliseconds{1},
                            std::chrono::duration_cast<std::chrono::milliseconds>(
                                deadline - std::chrono::steady_clock::now()));
        };
        (void)refresh(result->_version, left());
        if (wait_for_peers && _hooks._peers && _hooks._call) {
            for (const auto& ep : _hooks._peers()) {
                // Half the budget left, so the exchange's own timeout (the
                // whole budget) does not cut the answer off.
                const auto reply = _hooks._call(
                    ep, {"KYTHIRA.DATA", "CATALOG", "REFRESH", std::to_string(result->_version),
                         std::to_string(left().count() / 2)});
                auto a = reply ? parse_reply(*reply) : std::nullopt;
                if (!a || !a->_version || *a->_version < result->_version) {
                    out._unconfirmed.push_back(ep);
                }
            }
        }
        return out;
    }

    /// Founds the replica on each of `voters` (this node directly, the
    /// others through `CREATE`). Returns the voters that did not confirm.
    auto found(const std::vector<std::string>& voters, const std::string& self)
        -> std::vector<std::string> {
        std::vector<std::string> missed;
        for (const auto& v : voters) {
            if (v == self) {
                if (!_hooks._local) {
                    missed.push_back(v);
                    continue;
                }
                try {
                    (void)_hooks._local->create(voters);
                } catch (const std::exception&) {
                    missed.push_back(v);
                }
                continue;
            }
            std::vector<std::string> argv{"CREATE"};
            argv.insert(argv.end(), voters.begin(), voters.end());
            const auto ep = _hooks._endpoint_of ? _hooks._endpoint_of(v) : std::nullopt;
            auto a = ep ? ask(*ep, argv) : std::nullopt;
            if (!a ||
                (a->_status != answer_status::applied && a->_status != answer_status::unchanged)) {
                missed.push_back(v);
            }
        }
        return missed;
    }

    /// `KYTHIRA.DATA CATALOG <args>` on this node: the bulk payload of the
    /// answer, or an error line (`-ERR ...` without CRLF) for a malformed
    /// call.
    auto handle(const std::vector<std::string>& args) -> std::variant<std::string, std::string> {
        using result_type = std::variant<std::string, std::string>;
        auto err = [](std::string e) { return result_type(std::in_place_index<1>, std::move(e)); };
        auto ok = [](const answer& a) { return result_type(std::in_place_index<0>, encode(a)); };
        if (args.empty()) {
            return err("ERR wrong number of arguments for 'kythira.data catalog'");
        }
        std::string sub = args.front();
        for (auto& c : sub) {
            c = static_cast<char>(c >= 'a' && c <= 'z' ? c - 'a' + 'A' : c);
        }
        if (sub == "REFRESH" && (args.size() == 2 || args.size() == 3)) {
            const auto want = number(args[1]);
            const auto wait = args.size() == 3 ? number(args[2]) : std::optional<std::uint64_t>(0);
            if (!want || !wait) {
                return err("ERR KYTHIRA.DATA CATALOG REFRESH needs a version");
            }
            answer a{answer_status::applied, {}, {}, {}, {}};
            a._version = refresh(*want, std::chrono::milliseconds{std::min<std::uint64_t>(
                                            *wait, _hooks._timeout.count())});
            return ok(a);
        }
        if (sub == "CREATE" && args.size() >= 2) {
            if (!_hooks._local) {
                return ok(answer{answer_status::no_replica, {}, {}, {}, {}});
            }
            try {
                const std::vector<std::string> voters(args.begin() + 1, args.end());
                const bool made = _hooks._local->create(voters);
                return ok(answer{
                    made ? answer_status::applied : answer_status::unchanged, {}, {}, {}, {}});
            } catch (const std::exception& e) {
                return err(std::string("ERR ") + e.what());
            }
        }
        if (!holds_replica()) {
            return ok(answer{answer_status::no_replica, {}, {}, {}, {}});
        }
        auto& local = *_hooks._local;
        const auto leader = local.leader().value_or(std::string{});
        if (sub == "SINCE" && (args.size() == 2 || args.size() == 3)) {
            const auto since = number(args[1]);
            const auto wait = args.size() == 3 ? number(args[2]) : std::optional<std::uint64_t>(0);
            if (!since || !wait) {
                return err("ERR KYTHIRA.DATA CATALOG SINCE needs a version");
            }
            const auto w = std::min(std::chrono::milliseconds{*wait}, k_max_since_wait);
            auto s = local.wait_newer(*since, w);
            if (!s) {
                return ok(answer{answer_status::unchanged, leader, {}, {}, {}});
            }
            return ok(answer{answer_status::state, leader, std::move(s), {}, {}});
        }
        if (sub == "PROPOSE" && args.size() == 2) {
            if (!local.leading()) {
                return ok(answer{answer_status::not_leader, leader, {}, {}, {}});
            }
            std::optional<batch> b;
            try {
                b = decode_batch(args[1]);
            } catch (const redis_format_too_new& e) {
                return err(std::string("ERR ") + e.what());
            }
            if (!b) {
                return err("ERR malformed catalog batch");
            }
            auto r = local.propose(*b);
            if (!r) {
                return ok(
                    answer{local.leading() ? answer_status::failed : answer_status::not_leader,
                           local.leader().value_or(std::string{}),
                           {},
                           {},
                           {}});
            }
            return ok(answer{answer_status::applied, leader, {}, r, {}});
        }
        return err("ERR unknown KYTHIRA.DATA CATALOG subcommand or wrong number of arguments");
    }

private:
    static auto number(const std::string& s) -> std::optional<std::uint64_t> {
        std::uint64_t v = 0;
        const auto [end, ec] = std::from_chars(s.data(), s.data() + s.size(), v);
        if (ec != std::errc{} || end != s.data() + s.size() || s.empty()) {
            return std::nullopt;
        }
        return v;
    }

    /// The payload of a bulk-string RESP reply, decoded.
    static auto parse_reply(const std::string& reply) -> std::optional<answer> {
        if (reply.size() < 4 || reply.front() != '$') {
            return std::nullopt;
        }
        const auto eol = reply.find("\r\n");
        std::size_t n = 0;
        const auto [end, ec] = std::from_chars(reply.data() + 1, reply.data() + eol, n);
        if (eol == std::string::npos || ec != std::errc{} || end != reply.data() + eol ||
            reply.size() != eol + 2 + n + 2) {
            return std::nullopt;
        }
        try {
            return decode_answer(std::string_view(reply).substr(eol + 2, n));
        } catch (const redis_format_too_new&) {
            return std::nullopt;
        }
    }

    auto ask(const std::string& node, std::vector<std::string> args) -> std::optional<answer> {
        if (!_hooks._call) {
            return std::nullopt;
        }
        args.insert(args.begin(), {"KYTHIRA.DATA", "CATALOG"});
        const auto reply = _hooks._call(node, args);
        return reply ? parse_reply(*reply) : std::nullopt;
    }

    /// The gateways to ask: the leader's first (this replica's view, else
    /// the last one an answer named), then the data nodes'.
    auto candidates() -> std::vector<std::string> {
        std::vector<std::string> out;
        std::string leader;
        if (_hooks._local) {
            leader = _hooks._local->leader().value_or(std::string{});
        }
        if (leader.empty()) {
            const std::scoped_lock lock(_mu);
            leader = _leader;
        }
        if (!leader.empty() && _hooks._endpoint_of) {
            if (auto ep = _hooks._endpoint_of(leader)) {
                out.push_back(std::move(*ep));
            }
        }
        // The data nodes, then every other node: a data node that joined
        // (task 19) may know no group yet, but a peer that holds a replica
        // names the leader.
        for (const auto* list : {&_hooks._data_nodes, &_hooks._peers}) {
            if (!*list) {
                continue;
            }
            for (auto& n : (*list)()) {
                if (std::find(out.begin(), out.end(), n) == out.end()) {
                    out.push_back(std::move(n));
                }
            }
        }
        return out;
    }

    /// Whether `node`'s answer, naming `leader`, is the leader's own. When
    /// it names another node, that node's gateway is put next in `nodes`
    /// (after `at`) unless it is there already. With no way to find a
    /// leader's gateway every answer counts as the leader's, as before.
    auto from_leader(const std::string& node, const std::string& leader,
                     std::vector<std::string>& nodes, std::size_t at) -> bool {
        if (!_hooks._endpoint_of) {
            return true;
        }
        if (leader.empty()) {
            return false;
        }
        auto ep = _hooks._endpoint_of(leader);
        if (!ep) {
            return false;
        }
        if (*ep == node) {
            return true;
        }
        const auto next = nodes.begin() + static_cast<std::ptrdiff_t>(at + 1);
        if (auto it = std::find(next, nodes.end(), *ep); it != nodes.end()) {
            std::rotate(next, it, it + 1);
        } else if (std::find(nodes.begin(), next, *ep) == next) {
            nodes.insert(next, std::move(*ep));
        }
        return false;
    }

    [[nodiscard]] auto cached_version() -> std::uint64_t {
        const std::scoped_lock lock(_mu);
        return _cache ? _cache->_version : 0;
    }

    void remember(const state& s, const std::string& leader) {
        const std::scoped_lock lock(_mu);
        if (!_cache || s._version >= _cache->_version) {
            _cache = s;
        }
        _fetched = std::chrono::steady_clock::now();
        if (!leader.empty()) {
            _leader = leader;
        }
    }

    void touch(const std::string& leader) {
        const std::scoped_lock lock(_mu);
        if (_cache) {
            _fetched = std::chrono::steady_clock::now();
        }
        if (!leader.empty()) {
            _leader = leader;
        }
    }

    hooks _hooks;
    std::mutex _mu;
    std::optional<state> _cache;
    bool _absent = false;
    std::chrono::steady_clock::time_point _fetched{};
    std::string _leader;
};

}  // namespace kythira::redis_catalog
