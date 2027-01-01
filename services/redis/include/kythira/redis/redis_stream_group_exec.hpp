// Copyright (c) 2027 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file redis_stream_group_exec.hpp
/// Stream consumer groups (.kiro/specs/redis-general-data-types/ task 40,
/// Requirement 40): `XGROUP`, `XREADGROUP`, `XACK`, `XCLAIM` and
/// `XAUTOCLAIM` as writes, and `XPENDING` and `XINFO GROUPS|CONSUMERS` as
/// reads, following Redis 7.4's t_stream.c.
///
/// The front end checks every argument Redis checks before it looks the key
/// up and answers those errors itself. Redis checks some arguments only
/// after the key and group, so an invalid ID on a missing group answers
/// `NOGROUP`; such an error travels in the record as its text (the
/// `deferred` argument, empty when there is none), and `apply()` answers it
/// in Redis's place. The records, in the normal form the front end builds:
///
/// | command      | record arguments                                            |
/// |--------------|-------------------------------------------------------------|
/// | `XGROUP`     | key CREATE group id mkstream entries-read max-bytes max-count deferred |
/// |              | key SETID group id entries-read deferred                    |
/// |              | key DESTROY group                                           |
/// |              | key CREATECONSUMER group consumer max-bytes max-count       |
/// |              | key DELCONSUMER group consumer                              |
/// | `XREADGROUP` | group consumer noack count max-bytes max-count n key... id... |
/// | `XACK`       | key group deferred id...                                    |
/// | `XCLAIM`     | key group consumer max-bytes max-count deferred min-idle delivery-kind delivery
/// retry-count force justid last-id id... | | `XAUTOCLAIM` | key group consumer max-bytes max-count
/// min-idle start count justid |
///
/// An `XGROUP` id is `$` or an ID; an `XREADGROUP` id is `>`, an ID, or
/// an error text for that key (Redis checks each key's ID after its
/// group). `delivery-kind` is `none`, `idle` or `time`, the last of
/// `IDLE`/`TIME` given. Every time is the record's command time
/// (Requirement 40.4): a delivery, a consumer's seen and active times,
/// and the idle tests of `XCLAIM` and `XAUTOCLAIM`; the reads use the
/// serving node's clock.
///
/// A group's entries count toward the stream's bytes limit, so a write
/// that grows one (a new group or consumer, a delivery) answers the limit
/// error when the stream would pass it.

#include <kythira/redis/redis_command_ids.hpp>
#include <kythira/redis/redis_hash_exec.hpp>
#include <kythira/redis/redis_kv_commands.hpp>
#include <kythira/redis/redis_reply.hpp>
#include <kythira/redis/redis_stream_exec.hpp>
#include <kythira/redis/redis_stream_value.hpp>
#include <kythira/redis/redis_string_exec.hpp>
#include <kythira/redis/redis_value.hpp>
#include <kythira/redis/resp_protocol.hpp>

#include <algorithm>
#include <cctype>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <variant>
#include <vector>

namespace kythira {

namespace redis_stream_group_detail {

using namespace redis_stream_detail;

inline constexpr std::string_view k_busygroup = "BUSYGROUP Consumer Group name already exists";
inline constexpr std::string_view k_key_required =
    "ERR The XGROUP subcommand requires the key to exist. Note that for CREATE you may want "
    "to use the MKSTREAM option to create an empty stream automatically.";

[[nodiscard]] inline auto is_group_write(redis_command_id id) noexcept -> bool {
    switch (id) {
        case redis_command_id::xgroup:
        case redis_command_id::xreadgroup:
        case redis_command_id::xack:
        case redis_command_id::xclaim:
        case redis_command_id::xautoclaim:
            return true;
        default:
            return false;
    }
}

[[nodiscard]] inline auto is_group_read(redis_command_id id) noexcept -> bool {
    return id == redis_command_id::xpending;
}

/// `XGROUP HELP`'s lines.
[[nodiscard]] inline auto xgroup_help() -> redis_reply {
    std::vector<redis_reply> lines;
    for (const auto* line : {
             "XGROUP <subcommand> [<arg> [value] [opt] ...]. Subcommands are:",
             "CREATE <key> <groupname> <id|$> [option]",
             "    Create a new consumer group. Options are:",
             "    * MKSTREAM",
             "      Create the empty stream if it does not exist.",
             "    * ENTRIESREAD entries_read",
             "      Set the group's entries_read counter (internal use).",
             "CREATECONSUMER <key> <groupname> <consumer>",
             "    Create a new consumer in the specified group.",
             "DELCONSUMER <key> <groupname> <consumer>",
             "    Remove the specified consumer.",
             "DESTROY <key> <groupname>",
             "    Remove the specified group.",
             "SETID <key> <groupname> <id|$> [ENTRIESREAD entries_read]",
             "    Set the current group ID and entries_read counter.",
             "HELP",
             "    Print this help.",
         }) {
        lines.push_back(redis_reply::simple(line));
    }
    return redis_reply::array(std::move(lines));
}

/// What `XGROUP <sub> ...` answers before its key is looked up: `HELP`, an
/// unknown subcommand or a subcommand's wrong arity (the command table's
/// checks). Nothing when the key is `a[2]`.
[[nodiscard]] inline auto xgroup_precheck(std::span<const std::string> a)
    -> std::optional<redis_reply> {
    const auto sub = upper(a[1]);
    std::string lower = sub;
    std::ranges::transform(lower, lower.begin(),
                           [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    const auto n = a.size();
    const auto arity = [&](bool ok) -> std::optional<redis_reply> {
        if (ok) {
            return std::nullopt;
        }
        return error("ERR wrong number of arguments for 'xgroup|" + lower + "' command");
    };
    if (sub == "HELP") {
        if (auto e = arity(n == 2)) {
            return e;
        }
        return xgroup_help();
    }
    if (sub == "CREATE" || sub == "SETID") {
        return arity(n >= 5);
    }
    if (sub == "DESTROY") {
        return arity(n == 4);
    }
    if (sub == "CREATECONSUMER" || sub == "DELCONSUMER") {
        return arity(n == 5);
    }
    return error("ERR unknown subcommand '" + a[1].substr(0, 128) + "'. Try XGROUP HELP.");
}

/// Builds an `XGROUP` record from the whole command, once `xgroup_precheck`
/// passed, or answers the option error Redis answers before the key.
[[nodiscard]] inline auto xgroup_args(std::span<const std::string> a, std::uint64_t max_bytes,
                                      std::uint64_t max_count)
    -> std::variant<std::vector<std::string>, redis_reply> {
    const auto sub = upper(a[1]);
    bool mkstream = false;
    std::int64_t entries_read = redis_stream_group::k_invalid_entries_read;
    const bool create = sub == "CREATE";
    const bool setid = sub == "SETID";
    for (std::size_t i = 5; i < a.size();) {
        if (create && is(a[i], "mkstream")) {
            mkstream = true;
            ++i;
        } else if ((create || setid) && is(a[i], "entriesread") && i + 1 < a.size()) {
            const auto v = redis_string_detail::parse_int64(a[i + 1]);
            if (!v) {
                return error(redis_string_detail::k_not_integer);
            }
            if (*v < 0 && *v != redis_stream_group::k_invalid_entries_read) {
                return error("ERR value for ENTRIESREAD must be positive or -1");
            }
            entries_read = *v;
            i += 2;
        } else {
            return error(subcommand_syntax(a[1], "XGROUP"));
        }
    }
    std::vector<std::string> out{a[2], sub, a[3]};
    // Errors Redis finds after the key and group checks.
    std::string deferred;
    std::string id = "$";
    if (create || setid) {
        const bool arity_ok = create ? a.size() <= 8 : (a.size() == 5 || a.size() == 7);
        if (!arity_ok) {
            deferred = subcommand_syntax(a[1], "XGROUP");
        } else if (a[4] != "$") {
            if (auto parsed = parse_id(a[4], 0, create)) {
                id = parsed->text();
            } else {
                deferred = std::string(redis_stream_detail::k_invalid_id);
            }
        }
    }
    if (create) {
        out.push_back(id);
        out.push_back(mkstream ? "1" : "0");
        out.push_back(std::to_string(entries_read));
        out.push_back(std::to_string(max_bytes));
        out.push_back(std::to_string(max_count));
        out.push_back(std::move(deferred));
    } else if (setid) {
        out.push_back(id);
        out.push_back(std::to_string(entries_read));
        out.push_back(std::move(deferred));
    } else if (sub == "CREATECONSUMER") {
        out.push_back(a[4]);
        out.push_back(std::to_string(max_bytes));
        out.push_back(std::to_string(max_count));
    } else if (sub == "DELCONSUMER") {
        out.push_back(a[4]);
    }
    return out;
}

/// `XREADGROUP`'s parsed options (xreadCommand's argument loop).
struct xreadgroup_query {
    std::int64_t _count = 0;
    std::optional<std::int64_t> _block;
    bool _noack = false;
    std::string _group;
    std::string _consumer;
    std::vector<std::string> _keys;
    std::vector<std::string> _ids;
};

/// Parses `XREADGROUP GROUP g c [COUNT n] [BLOCK ms] [NOACK] STREAMS key...
/// id...` (the whole command) with Redis's errors in its order.
[[nodiscard]] inline auto parse_xreadgroup(std::span<const std::string> a)
    -> std::variant<xreadgroup_query, redis_reply> {
    xreadgroup_query q;
    bool grouped = false;
    std::size_t streams_at = 0;
    for (std::size_t i = 1; i < a.size(); ++i) {
        const auto more = a.size() - i - 1;
        if (is(a[i], "block") && more > 0) {
            ++i;
            const auto t = redis_string_detail::parse_int64(a[i]);
            if (!t) {
                return error("ERR timeout is not an integer or out of range");
            }
            if (*t < 0) {
                return error("ERR timeout is negative");
            }
            q._block = t;
        } else if (is(a[i], "count") && more > 0) {
            ++i;
            const auto n = redis_string_detail::parse_int64(a[i]);
            if (!n) {
                return error(redis_string_detail::k_not_integer);
            }
            q._count = *n < 0 ? 0 : *n;
        } else if (is(a[i], "streams") && more > 0) {
            streams_at = i + 1;
            if ((a.size() - streams_at) % 2 != 0) {
                return error(
                    "ERR Unbalanced 'xreadgroup' list of streams: for each stream key an ID or "
                    "'>' must be specified.");
            }
            break;
        } else if (is(a[i], "group") && more >= 2) {
            q._group = a[i + 1];
            q._consumer = a[i + 2];
            grouped = true;
            i += 2;
        } else if (is(a[i], "noack")) {
            q._noack = true;
        } else {
            return error(redis_string_detail::k_syntax);
        }
    }
    if (streams_at == 0) {
        return error(redis_string_detail::k_syntax);
    }
    if (!grouped) {
        return error("ERR Missing GROUP option for XREADGROUP");
    }
    const auto n = (a.size() - streams_at) / 2;
    q._keys.assign(a.begin() + static_cast<std::ptrdiff_t>(streams_at),
                   a.begin() + static_cast<std::ptrdiff_t>(streams_at + n));
    q._ids.assign(a.begin() + static_cast<std::ptrdiff_t>(streams_at + n), a.end());
    return q;
}

/// An `XREADGROUP` ID in the record: `>`, the ID, or the error Redis gives
/// for it once its key and group are found.
[[nodiscard]] inline auto xreadgroup_id_arg(std::string_view text) -> std::string {
    if (text == ">") {
        return ">";
    }
    if (text == "$" || text == "+") {
        return "ERR The " + std::string(text) +
               " ID is meaningless in the context of XREADGROUP: you want to read the history "
               "of this consumer by specifying a proper ID, or use the > ID to get new "
               "messages. The " +
               std::string(text) + " ID would just return an empty result set.";
    }
    if (auto id = parse_id(text, 0, true)) {
        return id->text();
    }
    return std::string(redis_stream_detail::k_invalid_id);
}

[[nodiscard]] inline auto xreadgroup_args(const xreadgroup_query& q, std::uint64_t max_bytes,
                                          std::uint64_t max_count) -> std::vector<std::string> {
    std::vector<std::string> out{q._group,
                                 q._consumer,
                                 q._noack ? "1" : "0",
                                 std::to_string(q._count),
                                 std::to_string(max_bytes),
                                 std::to_string(max_count),
                                 std::to_string(q._keys.size())};
    out.insert(out.end(), q._keys.begin(), q._keys.end());
    for (const auto& id : q._ids) {
        out.push_back(xreadgroup_id_arg(id));
    }
    return out;
}

/// The positions of an `XREADGROUP` record's keys.
[[nodiscard]] inline auto xreadgroup_key_positions(const std::vector<std::string>& args)
    -> std::vector<std::size_t> {
    std::vector<std::size_t> out;
    if (args.size() < 7) {
        return out;
    }
    const auto n = redis_string_detail::parse_u64(args[6]);
    for (std::size_t i = 7; n && i < 7 + *n && i < args.size(); ++i) {
        out.push_back(i);
    }
    return out;
}

/// Builds an `XACK` record (`XACK key group id...`).
[[nodiscard]] inline auto xack_args(std::span<const std::string> a) -> std::vector<std::string> {
    std::vector<std::string> out{a[1], a[2], ""};
    for (std::size_t j = 3; j < a.size(); ++j) {
        const auto id = parse_id(a[j], 0, true);
        if (!id) {
            out[2] = std::string(redis_stream_detail::k_invalid_id);
            out.resize(3);
            return out;
        }
        out.push_back(id->text());
    }
    return out;
}

/// Builds an `XCLAIM` record (`XCLAIM key group consumer min-idle id...
/// [options]`); every argument error is Redis's to answer after the group.
[[nodiscard]] inline auto xclaim_args(std::span<const std::string> a, std::uint64_t max_bytes,
                                      std::uint64_t max_count) -> std::vector<std::string> {
    std::string deferred;
    const auto min_idle = redis_string_detail::parse_int64(a[4]);
    if (!min_idle) {
        deferred = "ERR Invalid min-idle-time argument for XCLAIM";
    }
    std::vector<std::string> ids;
    std::size_t j = 5;
    for (; deferred.empty() && j < a.size(); ++j) {
        const auto id = parse_id(a[j], 0, true);
        if (!id) {
            break;
        }
        ids.push_back(id->text());
    }
    std::string kind = "none";
    std::int64_t delivery = 0;
    std::int64_t retry = -1;
    bool force = false;
    bool justid = false;
    redis_stream_id last_id;
    for (; deferred.empty() && j < a.size(); ++j) {
        const bool more = j + 1 < a.size();
        const auto number = [&](std::string_view what) -> std::optional<std::int64_t> {
            const auto v = redis_string_detail::parse_int64(a[j + 1]);
            if (!v) {
                deferred = "ERR Invalid " + std::string(what) + " option argument for XCLAIM";
            }
            return v;
        };
        if (is(a[j], "force")) {
            force = true;
        } else if (is(a[j], "justid")) {
            justid = true;
        } else if (is(a[j], "idle") && more) {
            if (const auto v = number("IDLE")) {
                kind = "idle";
                delivery = *v;
            }
            ++j;
        } else if (is(a[j], "time") && more) {
            if (const auto v = number("TIME")) {
                kind = "time";
                delivery = *v;
            }
            ++j;
        } else if (is(a[j], "retrycount") && more) {
            if (const auto v = number("RETRYCOUNT")) {
                retry = *v;
            }
            ++j;
        } else if (is(a[j], "lastid") && more) {
            if (const auto id = parse_id(a[j + 1], 0, true)) {
                last_id = *id;
            } else {
                deferred = std::string(redis_stream_detail::k_invalid_id);
            }
            ++j;
        } else {
            deferred = "ERR Unrecognized XCLAIM option '" + a[j] + "'";
        }
    }
    std::vector<std::string> out{a[1],
                                 a[2],
                                 a[3],
                                 std::to_string(max_bytes),
                                 std::to_string(max_count),
                                 deferred,
                                 std::to_string(std::max<std::int64_t>(min_idle.value_or(0), 0)),
                                 kind,
                                 std::to_string(delivery),
                                 std::to_string(retry),
                                 force ? "1" : "0",
                                 justid ? "1" : "0",
                                 last_id.text()};
    if (deferred.empty()) {
        out.insert(out.end(), ids.begin(), ids.end());
    }
    return out;
}

/// Builds an `XAUTOCLAIM` record (`XAUTOCLAIM key group consumer min-idle
/// start [COUNT n] [JUSTID]`), or answers the argument error Redis gives
/// before the key.
[[nodiscard]] inline auto xautoclaim_args(std::span<const std::string> a, std::uint64_t max_bytes,
                                          std::uint64_t max_count)
    -> std::variant<std::vector<std::string>, redis_reply> {
    const auto min_idle = redis_string_detail::parse_int64(a[4]);
    if (!min_idle) {
        return error("ERR Invalid min-idle-time argument for XAUTOCLAIM");
    }
    bool exclusive = false;
    auto start = parse_interval(a[5], 0, exclusive);
    if (!start) {
        return error(redis_stream_detail::k_invalid_id);
    }
    if (exclusive && !start->increment()) {
        return error("ERR invalid start ID for the interval");
    }
    std::int64_t count = 100;
    bool justid = false;
    // LONG_MAX / max(sizeof(streamID), attempts factor 10).
    constexpr std::int64_t k_max_count = std::numeric_limits<std::int64_t>::max() / 16;
    for (std::size_t j = 6; j < a.size(); ++j) {
        if (is(a[j], "count") && j + 1 < a.size()) {
            const auto v = redis_string_detail::parse_int64(a[j + 1]);
            if (!v || *v < 1 || *v > k_max_count) {
                return error("ERR COUNT must be > 0");
            }
            count = *v;
            ++j;
        } else if (is(a[j], "justid")) {
            justid = true;
        } else {
            return error(redis_string_detail::k_syntax);
        }
    }
    return std::vector<std::string>{a[1],
                                    a[2],
                                    a[3],
                                    std::to_string(max_bytes),
                                    std::to_string(max_count),
                                    std::to_string(std::max<std::int64_t>(*min_idle, 0)),
                                    start->text(),
                                    std::to_string(count),
                                    justid ? "1" : "0"};
}

}  // namespace redis_stream_group_detail

/// Applies one consumer-group write at command time `t`, or returns
/// nothing for another command.
template<typename Store>
auto apply_redis_stream_group_exec(Store& store, const redis_kv_exec_command& c, std::uint64_t t)
    -> std::optional<redis_reply> {
    using namespace redis_stream_group_detail;
    using redis_stream_detail::entry_reply;
    const auto id = static_cast<redis_command_id>(c._command_id);
    if (!is_group_write(id)) {
        return std::nullopt;
    }
    const auto& a = c._args;
    const auto now = static_cast<std::int64_t>(t);
    const auto malformed = [] { return error(redis_string_detail::k_syntax); };
    const auto live = [&](const std::string& key) {
        auto e = store.find(key);
        if (e && e->_expire_at_ms != 0 && e->_expire_at_ms <= t) {
            e = nullptr;
        }
        return e;
    };
    using handle_type = decltype(live(std::string{}));
    using entry_type = std::remove_cvref_t<decltype(*std::declval<handle_type>())>;
    if constexpr (!requires(entry_type e) { e._stream; }) {
        return error("ERR streams are not supported on this store");
    } else {
        const auto install = [&](const std::string& key, redis_stream next, std::uint64_t expire) {
            auto out = std::make_shared<entry_type>();
            out->_type = redis_value_type::stream;
            out->_expire_at_ms = expire;
            out->_stream = std::make_shared<const redis_stream>(std::move(next));
            store.put_entry(key, std::move(out));
        };
        const auto conflict = [] { return error(redis_string_detail::k_conflict); };
        const auto number = [](const std::string& text) {
            return redis_string_detail::parse_int64(text);
        };
        // The stream under `key` and whether it is one: WRONGTYPE otherwise.
        struct looked {
            handle_type _entry;
            bool _wrongtype = false;
        };
        const auto look = [&](const std::string& key) {
            looked out{live(key)};
            out._wrongtype =
                out._entry && redis_entry_type(*out._entry) != redis_value_type::stream;
            return out;
        };
        // The bytes limit for a stream a write grew.
        const auto over = [](const redis_stream& s, std::int64_t max_bytes,
                             std::int64_t max_count) -> std::optional<redis_reply> {
            if (s.size() > static_cast<std::uint64_t>(max_count)) {
                return redis_hash_detail::limit_error(static_cast<std::uint64_t>(max_count),
                                                      "elements");
            }
            if (s.bytes() > static_cast<std::uint64_t>(max_bytes)) {
                return redis_hash_detail::limit_error(static_cast<std::uint64_t>(max_bytes),
                                                      "bytes");
            }
            return std::nullopt;
        };

        // Delivers one claimed pending entry's reply: its ID, or the entry.
        const auto claimed_reply = [&](const redis_stream& s, redis_stream_id at, bool justid) {
            if (justid) {
                return redis_reply::bulk(at.text());
            }
            return entry_reply(*s.find(at));
        };

        switch (id) {
            case redis_command_id::xgroup: {
                if (a.size() < 3) {
                    return malformed();
                }
                const auto& key = a[0];
                const auto& sub = a[1];
                const auto& name = a[2];
                const bool create = sub == "CREATE";
                if ((create && a.size() != 9) || (sub == "SETID" && a.size() != 6) ||
                    (sub == "DESTROY" && a.size() != 3) ||
                    ((sub == "CREATECONSUMER") && a.size() != 6) ||
                    (sub == "DELCONSUMER" && a.size() != 4)) {
                    return malformed();
                }
                const bool mkstream = create && a[4] == "1";
                const auto found = look(key);
                if (found._wrongtype) {
                    return error(k_redis_wrongtype);
                }
                const auto* s = found._entry ? found._entry->_stream.get() : nullptr;
                const auto* g = s != nullptr ? s->group(name) : nullptr;
                if (!mkstream) {
                    if (s == nullptr) {
                        return error(k_key_required);
                    }
                    if (g == nullptr && sub != "CREATE" && sub != "DESTROY") {
                        return no_group(name, key);
                    }
                }
                const auto expire = found._entry ? found._entry->_expire_at_ms : 0;
                const bool may = !found._entry || redis_string_detail::may_mutate_key(c, 0);
                if (create || sub == "SETID") {
                    const auto& deferred = a.back();
                    if (!deferred.empty()) {
                        return error(deferred);
                    }
                    const auto entries_read = number(a[create ? 5 : 4]);
                    if (!entries_read) {
                        return malformed();
                    }
                    redis_stream_id at;
                    if (a[3] == "$") {
                        at = s != nullptr ? s->meta()._last_id : redis_stream_id{};
                    } else if (auto parsed = parse_id(a[3], 0, true)) {
                        at = *parsed;
                    } else {
                        return malformed();
                    }
                    if (create) {
                        const auto max_bytes = number(a[6]);
                        const auto max_count = number(a[7]);
                        if (!max_bytes || !max_count) {
                            return malformed();
                        }
                        if (g != nullptr) {
                            return error(k_busygroup);
                        }
                        if (!may) {
                            return conflict();
                        }
                        redis_stream next = s != nullptr ? *s : redis_stream{};
                        redis_stream_group fresh;
                        fresh._last_id = at;
                        fresh._entries_read = *entries_read;
                        next.put_group(name, std::move(fresh));
                        if (auto e = over(next, *max_bytes, *max_count)) {
                            return e;
                        }
                        install(key, std::move(next), expire);
                        return redis_reply::simple("OK");
                    }
                    if (!may) {
                        return conflict();
                    }
                    redis_stream next = *s;
                    redis_stream_group changed = *g;
                    changed._last_id = at;
                    changed._entries_read = *entries_read;
                    next.put_group(name, std::move(changed));
                    install(key, std::move(next), expire);
                    return redis_reply::simple("OK");
                }
                if (sub == "DESTROY") {
                    if (g == nullptr) {
                        return redis_reply::integer(0);
                    }
                    if (!may) {
                        return conflict();
                    }
                    redis_stream next = *s;
                    next.erase_group(name);
                    install(key, std::move(next), expire);
                    return redis_reply::integer(1);
                }
                const auto& consumer = a[3];
                if (sub == "CREATECONSUMER") {
                    const auto max_bytes = number(a[4]);
                    const auto max_count = number(a[5]);
                    if (!max_bytes || !max_count) {
                        return malformed();
                    }
                    if (g->_consumers.contains(consumer)) {
                        return redis_reply::integer(0);
                    }
                    if (!may) {
                        return conflict();
                    }
                    redis_stream next = *s;
                    redis_stream_group changed = *g;
                    changed._consumers.emplace(consumer, redis_stream_consumer{now, -1});
                    next.put_group(name, std::move(changed));
                    if (auto e = over(next, *max_bytes, *max_count)) {
                        return e;
                    }
                    install(key, std::move(next), expire);
                    return redis_reply::integer(1);
                }
                if (sub == "DELCONSUMER") {
                    if (!g->_consumers.contains(consumer)) {
                        return redis_reply::integer(0);
                    }
                    if (!may) {
                        return conflict();
                    }
                    redis_stream next = *s;
                    redis_stream_group changed = *g;
                    const auto pending = std::erase_if(changed._pel, [&](const auto& p) {
                        return p.second._consumer == consumer;
                    });
                    changed._consumers.erase(consumer);
                    next.put_group(name, std::move(changed));
                    install(key, std::move(next), expire);
                    return redis_reply::integer(static_cast<std::int64_t>(pending));
                }
                return malformed();
            }

            case redis_command_id::xreadgroup: {
                if (a.size() < 7) {
                    return malformed();
                }
                const auto& group = a[0];
                const auto& consumer = a[1];
                const bool noack = a[2] == "1";
                const auto count = number(a[3]);
                const auto max_bytes = number(a[4]);
                const auto max_count = number(a[5]);
                const auto n = redis_string_detail::parse_u64(a[6]);
                if (!count || !max_bytes || !max_count || !n || a.size() != 7 + 2 * *n || *n == 0) {
                    return malformed();
                }
                // Every key's type, group and ID first, in order, as Redis
                // checks them before it serves any.
                std::vector<looked> found;
                for (std::size_t i = 0; i < *n; ++i) {
                    const auto& key = a[7 + i];
                    auto x = look(key);
                    if (x._wrongtype) {
                        return error(k_redis_wrongtype);
                    }
                    if (!x._entry || x._entry->_stream->group(group) == nullptr) {
                        return no_key_or_group(key, group, " in XREADGROUP with GROUP option");
                    }
                    const auto& given = a[7 + *n + i];
                    if (given != ">" && !parse_id(given, 0, true)) {
                        return error(given);
                    }
                    found.push_back(std::move(x));
                }
                std::vector<redis_reply> out;
                // A key named twice reads what the first part left.
                std::vector<std::pair<std::string, redis_stream>> written;
                for (std::size_t i = 0; i < *n; ++i) {
                    const auto& key = a[7 + i];
                    const auto& given = a[7 + *n + i];
                    auto prior =
                        std::ranges::find(written, key, &decltype(written)::value_type::first);
                    redis_stream next =
                        prior != written.end() ? prior->second : *found[i]._entry->_stream;
                    redis_stream_group g = *next.group(group);
                    const bool history = given != ">";
                    redis_stream_id after;
                    bool serve = history;
                    if (history) {
                        after = *parse_id(given, 0, true);
                    } else if (!next.empty() && next.last()->_id > g._last_id) {
                        serve = true;
                        after = g._last_id;
                    }
                    auto [cit, created] =
                        g._consumers.try_emplace(consumer, redis_stream_consumer{now, -1});
                    cit->second._seen_time = now;
                    std::vector<redis_reply> entries;
                    if (serve) {
                        redis_stream_id start = after;
                        (void)start.increment();
                        if (history) {
                            // The consumer's own pending entries from `start`.
                            for (auto it = g._pel.lower_bound(start); it != g._pel.end(); ++it) {
                                if (*count != 0 && std::cmp_greater_equal(entries.size(), *count)) {
                                    break;
                                }
                                if (it->second._consumer != consumer) {
                                    continue;
                                }
                                if (const auto* e = next.find(it->first)) {
                                    entries.push_back(entry_reply(*e));
                                    it->second._delivery_time = now;
                                    ++it->second._delivery_count;
                                } else {
                                    entries.push_back(
                                        redis_reply::array({redis_reply::bulk(it->first.text()),
                                                            redis_reply::null_array()}));
                                }
                            }
                        } else {
                            std::vector<const redis_stream_entry*> delivered;
                            next.visit(start, redis_stream_id::max(), false,
                                       [&](const redis_stream_entry& e) {
                                           delivered.push_back(&e);
                                           return *count == 0 ||
                                                  std::cmp_less(delivered.size(), *count);
                                       });
                            for (const auto* e : delivered) {
                                if (e->_id > g._last_id) {
                                    if (g._entries_read !=
                                            redis_stream_group::k_invalid_entries_read &&
                                        !has_tombstones(next, &g._last_id, nullptr)) {
                                        ++g._entries_read;
                                    } else if (next.meta()._entries_added != 0) {
                                        g._entries_read = estimate_distance(next, e->_id);
                                    }
                                    g._last_id = e->_id;
                                }
                                entries.push_back(entry_reply(*e));
                                if (!noack) {
                                    // A pending entry another consumer held
                                    // moves here, delivered once.
                                    g._pel.insert_or_assign(e->_id,
                                                            redis_stream_nack{consumer, now, 1});
                                    cit->second._active_time = now;
                                }
                            }
                        }
                        out.push_back(redis_reply::array(
                            {redis_reply::bulk(key), redis_reply::array(std::move(entries))}));
                    }
                    next.put_group(group, std::move(g));
                    if (prior != written.end()) {
                        prior->second = std::move(next);
                    } else {
                        written.emplace_back(key, std::move(next));
                    }
                }
                for (const auto& w : written) {
                    if (auto e = over(w.second, *max_bytes, *max_count)) {
                        return e;
                    }
                }
                for (std::size_t i = 0; i < *n; ++i) {
                    if (!redis_string_detail::may_mutate_key(c, i)) {
                        return conflict();
                    }
                }
                for (std::size_t i = 0; i < *n; ++i) {
                    const auto& key = a[7 + i];
                    auto w = std::ranges::find(written, key, &decltype(written)::value_type::first);
                    if (w != written.end()) {
                        install(key, std::move(w->second), found[i]._entry->_expire_at_ms);
                        written.erase(w);
                    }
                }
                if (out.empty()) {
                    return redis_reply::null_array();
                }
                return redis_reply::array(std::move(out));
            }

            case redis_command_id::xack: {
                if (a.size() < 3) {
                    return malformed();
                }
                const auto found = look(a[0]);
                if (found._wrongtype) {
                    return error(k_redis_wrongtype);
                }
                const auto* s = found._entry ? found._entry->_stream.get() : nullptr;
                const auto* g = s != nullptr ? s->group(a[1]) : nullptr;
                if (g == nullptr) {
                    return redis_reply::integer(0);
                }
                if (!a[2].empty()) {
                    return error(a[2]);
                }
                redis_stream_group changed = *g;
                std::int64_t acked = 0;
                for (std::size_t j = 3; j < a.size(); ++j) {
                    const auto at = parse_id(a[j], 0, true);
                    if (!at) {
                        return malformed();
                    }
                    acked += static_cast<std::int64_t>(changed._pel.erase(*at));
                }
                if (acked == 0) {
                    return redis_reply::integer(0);
                }
                if (!redis_string_detail::may_mutate_key(c, 0)) {
                    return conflict();
                }
                redis_stream next = *s;
                next.put_group(a[1], std::move(changed));
                install(a[0], std::move(next), found._entry->_expire_at_ms);
                return redis_reply::integer(acked);
            }

            case redis_command_id::xclaim: {
                if (a.size() < 13) {
                    return malformed();
                }
                const auto& key = a[0];
                const auto& group = a[1];
                const auto& consumer = a[2];
                const auto found = look(key);
                if (found._wrongtype) {
                    return error(k_redis_wrongtype);
                }
                const auto* s = found._entry ? found._entry->_stream.get() : nullptr;
                const auto* g = s != nullptr ? s->group(group) : nullptr;
                if (g == nullptr) {
                    return no_key_or_group(key, group);
                }
                if (!a[5].empty()) {
                    return error(a[5]);
                }
                const auto max_bytes = number(a[3]);
                const auto max_count = number(a[4]);
                const auto min_idle = number(a[6]);
                const auto delivery = number(a[8]);
                const auto retry = number(a[9]);
                const auto last_id = parse_id(a[12], 0, true);
                if (!max_bytes || !max_count || !min_idle || !delivery || !retry || !last_id) {
                    return malformed();
                }
                const bool force = a[10] == "1";
                const bool justid = a[11] == "1";
                redis_stream_group changed = *g;
                if (*last_id > changed._last_id) {
                    changed._last_id = *last_id;
                }
                std::int64_t at_time = now;
                if (a[7] != "none") {
                    at_time = a[7] == "idle" ? now - *delivery : *delivery;
                    if (at_time < 0 || at_time > now) {
                        at_time = now;
                    }
                }
                auto [cit, created] =
                    changed._consumers.try_emplace(consumer, redis_stream_consumer{now, -1});
                cit->second._seen_time = now;
                std::vector<redis_reply> out;
                for (std::size_t j = 13; j < a.size(); ++j) {
                    const auto at = parse_id(a[j], 0, true);
                    if (!at) {
                        return malformed();
                    }
                    auto nack = changed._pel.find(*at);
                    if (s->find(*at) == nullptr) {
                        if (nack != changed._pel.end()) {
                            changed._pel.erase(nack);
                        }
                        continue;
                    }
                    // A pending entry FORCE makes has no owner yet, so no
                    // idle test.
                    bool owned = true;
                    if (force && nack == changed._pel.end()) {
                        nack = changed._pel.emplace(*at, redis_stream_nack{"", now, 1}).first;
                        owned = false;
                    }
                    if (nack == changed._pel.end()) {
                        continue;
                    }
                    if (owned && *min_idle != 0 && now - nack->second._delivery_time < *min_idle) {
                        continue;
                    }
                    nack->second._consumer = consumer;
                    nack->second._delivery_time = at_time;
                    if (*retry >= 0) {
                        nack->second._delivery_count = static_cast<std::uint64_t>(*retry);
                    } else if (!justid) {
                        ++nack->second._delivery_count;
                    }
                    out.push_back(claimed_reply(*s, *at, justid));
                    cit->second._active_time = now;
                }
                if (!redis_string_detail::may_mutate_key(c, 0)) {
                    return conflict();
                }
                redis_stream next = *s;
                next.put_group(group, std::move(changed));
                if (auto e = over(next, *max_bytes, *max_count)) {
                    return e;
                }
                install(key, std::move(next), found._entry->_expire_at_ms);
                return redis_reply::array(std::move(out));
            }

            case redis_command_id::xautoclaim: {
                if (a.size() != 9) {
                    return malformed();
                }
                const auto& key = a[0];
                const auto& group = a[1];
                const auto& consumer = a[2];
                const auto max_bytes = number(a[3]);
                const auto max_count = number(a[4]);
                const auto min_idle = number(a[5]);
                const auto start = parse_id(a[6], 0, true);
                const auto count_arg = number(a[7]);
                if (!max_bytes || !max_count || !min_idle || !start || !count_arg ||
                    *count_arg < 1) {
                    return malformed();
                }
                const bool justid = a[8] == "1";
                const auto found = look(key);
                if (found._wrongtype) {
                    return error(k_redis_wrongtype);
                }
                const auto* s = found._entry ? found._entry->_stream.get() : nullptr;
                const auto* g = s != nullptr ? s->group(group) : nullptr;
                if (g == nullptr) {
                    return no_key_or_group(key, group);
                }
                redis_stream_group changed = *g;
                auto [cit, created] =
                    changed._consumers.try_emplace(consumer, redis_stream_consumer{now, -1});
                cit->second._seen_time = now;
                auto count = *count_arg;
                // COUNT times 10 entries examined at most (attempts_factor).
                auto attempts = count > std::numeric_limits<std::int64_t>::max() / 10
                                    ? std::numeric_limits<std::int64_t>::max()
                                    : count * 10;
                std::vector<redis_reply> claimed;
                std::vector<redis_reply> deleted;
                auto it = changed._pel.lower_bound(*start);
                while (attempts > 0 && count > 0 && it != changed._pel.end()) {
                    --attempts;
                    const auto at = it->first;
                    if (s->find(at) == nullptr) {
                        it = changed._pel.erase(it);
                        deleted.push_back(redis_reply::bulk(at.text()));
                        --count;
                        continue;
                    }
                    if (*min_idle != 0 && now - it->second._delivery_time < *min_idle) {
                        ++it;
                        continue;
                    }
                    it->second._consumer = consumer;
                    it->second._delivery_time = now;
                    if (!justid) {
                        ++it->second._delivery_count;
                    }
                    claimed.push_back(claimed_reply(*s, at, justid));
                    --count;
                    cit->second._active_time = now;
                    ++it;
                }
                const auto cursor = it == changed._pel.end() ? redis_stream_id{} : it->first;
                if (!redis_string_detail::may_mutate_key(c, 0)) {
                    return conflict();
                }
                redis_stream next = *s;
                next.put_group(group, std::move(changed));
                if (auto e = over(next, *max_bytes, *max_count)) {
                    return e;
                }
                install(key, std::move(next), found._entry->_expire_at_ms);
                return redis_reply::array({redis_reply::bulk(cursor.text()),
                                           redis_reply::array(std::move(claimed)),
                                           redis_reply::array(std::move(deleted))});
            }
            default:
                return std::nullopt;
        }
    }
}

}  // namespace kythira
