// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file redis_notify.hpp
/// @brief Keyspace notifications: Redis's `notify-keyspace-events` flags
///        and the events each committed write raises
///        (.kiro/specs/redis-general-data-types/ task 30, design
///        Component 14, Requirement 32).
///
/// The setting lives in the catalog group (`CONFIG SET
/// notify-keyspace-events`), so every node holds the same flags. The
/// leader of a key's group raises the events once the write has committed
/// there, from the log record and the reply `apply()` returned, which is
/// all a front end needs to name the events Redis would: `events_of` maps
/// one record to them. Events that need the key's state after the write
/// (`del` once a pop empties a list) are named by `may_empty`; the front
/// end looks the key up on its own replica, which has just applied it.
///
/// Delivery is at most once, as for every pub/sub message: an event
/// raised between an old leader's last send and a new leader's first is
/// lost (Redis loses them on failover too).

#include <kythira/redis/redis_command_ids.hpp>
#include <kythira/redis/redis_reply.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace kythira::redis_notify {

/// Redis's flag bits (server.h `NOTIFY_*`), one per letter.
enum flag : std::uint32_t {
    keyspace = 1U << 0,   // K
    keyevent = 1U << 1,   // E
    generic = 1U << 2,    // g
    string = 1U << 3,     // $
    list = 1U << 4,       // l
    set = 1U << 5,        // s
    hash = 1U << 6,       // h
    zset = 1U << 7,       // z
    expired = 1U << 8,    // x
    evicted = 1U << 9,    // e
    stream = 1U << 10,    // t
    key_miss = 1U << 11,  // m
    module = 1U << 13,    // d
    new_key = 1U << 14,   // n
};

/// `A`: every class except key misses and new keys, as in Redis.
inline constexpr std::uint32_t k_all =
    generic | string | list | set | hash | zset | expired | evicted | stream | module;

/// The setting's name in `CONFIG` and in the catalog.
inline constexpr std::string_view k_setting = "notify-keyspace-events";

/// Redis's `keyspaceEventsStringToFlags`: nullopt on a letter it does not
/// know. The empty string turns notifications off.
[[nodiscard]] inline auto parse_flags(std::string_view text) -> std::optional<std::uint32_t> {
    std::uint32_t flags = 0;
    for (const char c : text) {
        switch (c) {
            case 'A':
                flags |= k_all;
                break;
            case 'g':
                flags |= generic;
                break;
            case '$':
                flags |= string;
                break;
            case 'l':
                flags |= list;
                break;
            case 's':
                flags |= set;
                break;
            case 'h':
                flags |= hash;
                break;
            case 'z':
                flags |= zset;
                break;
            case 'x':
                flags |= expired;
                break;
            case 'e':
                flags |= evicted;
                break;
            case 'K':
                flags |= keyspace;
                break;
            case 'E':
                flags |= keyevent;
                break;
            case 't':
                flags |= stream;
                break;
            case 'm':
                flags |= key_miss;
                break;
            case 'd':
                flags |= module;
                break;
            case 'n':
                flags |= new_key;
                break;
            default:
                return std::nullopt;
        }
    }
    return flags;
}

/// Redis's `keyspaceEventsFlagsToString`: what `CONFIG GET` answers. `n`
/// is printed among the classes, so `A` (which does not include it) hides
/// it, and it comes before `K` and `E`.
[[nodiscard]] inline auto format_flags(std::uint32_t flags) -> std::string {
    std::string out;
    if ((flags & k_all) == k_all) {
        out += 'A';
    } else {
        constexpr std::pair<std::uint32_t, char> classes[] = {
            {generic, 'g'}, {string, '$'}, {list, 'l'},    {set, 's'},
            {hash, 'h'},    {zset, 'z'},   {expired, 'x'}, {evicted, 'e'},
            {stream, 't'},  {module, 'd'}, {new_key, 'n'}};
        for (const auto& [bit, letter] : classes) {
            if ((flags & bit) != 0) {
                out += letter;
            }
        }
    }
    if ((flags & keyspace) != 0) {
        out += 'K';
    }
    if ((flags & keyevent) != 0) {
        out += 'E';
    }
    if ((flags & key_miss) != 0) {
        out += 'm';
    }
    return out;
}

/// Whether anything can be emitted: a class and a channel kind.
[[nodiscard]] constexpr auto active(std::uint32_t flags) noexcept -> bool {
    return (flags & (keyspace | keyevent)) != 0 && (flags & ~(keyspace | keyevent)) != 0;
}

/// The channels an event of database `db` is published on (task 44).
[[nodiscard]] inline auto keyspace_channel(std::string_view key, std::uint32_t db = 0)
    -> std::string {
    return "__keyspace@" + std::to_string(db) + "__:" + std::string(key);
}

[[nodiscard]] inline auto keyevent_channel(std::string_view event, std::uint32_t db = 0)
    -> std::string {
    return "__keyevent@" + std::to_string(db) + "__:" + std::string(event);
}

/// The key a shard channel routes by. `__keyspace@<db>__:<key>` routes by
/// its key, so an `SSUBSCRIBE` to it registers with the leader that raises
/// the key's events; every other channel routes by its own name.
[[nodiscard]] inline auto shard_route(const std::string& channel) -> std::string {
    constexpr std::string_view prefix = "__keyspace@";
    if (!channel.starts_with(prefix)) {
        return channel;
    }
    const auto end = channel.find("__:", prefix.size());
    if (end == std::string::npos || end == prefix.size()) {
        return channel;
    }
    for (auto i = prefix.size(); i < end; ++i) {
        if (channel[i] < '0' || channel[i] > '9') {
            return channel;
        }
    }
    return channel.substr(end + 3);
}

/// One event: its class bit, Redis's event name, the key.
struct event {
    std::uint32_t _class = 0;
    std::string _name;
    std::string _key;

    auto operator==(const event&) const -> bool = default;
};

namespace detail {

[[nodiscard]] inline auto is_error(const redis_reply& r) -> bool {
    return r._kind == redis_reply_kind::error;
}

[[nodiscard]] inline auto is_nil(const redis_reply& r) -> bool {
    return r._kind == redis_reply_kind::null || r._kind == redis_reply_kind::null_array ||
           ((r._kind == redis_reply_kind::array || r._kind == redis_reply_kind::set) &&
            r._elements.empty());
}

[[nodiscard]] inline auto positive(const redis_reply& r) -> bool {
    return r._kind == redis_reply_kind::integer && r._integer > 0;
}

[[nodiscard]] inline auto upper_is(std::string_view a, std::string_view b) -> bool {
    if (a.size() != b.size()) {
        return false;
    }
    for (std::size_t i = 0; i < a.size(); ++i) {
        const char c = (a[i] >= 'a' && a[i] <= 'z') ? static_cast<char>(a[i] - 'a' + 'A') : a[i];
        if (c != b[i]) {
            return false;
        }
    }
    return true;
}

[[nodiscard]] inline auto has_word(std::span<const std::string> args, std::size_t from,
                                   std::string_view word) -> bool {
    for (auto i = from; i < args.size(); ++i) {
        if (upper_is(args[i], word)) {
            return true;
        }
    }
    return false;
}

/// The argument after `word`, from position `from` on.
[[nodiscard]] inline auto after_word(std::span<const std::string> args, std::size_t from,
                                     std::string_view word) -> std::optional<std::uint64_t> {
    for (auto i = from; i + 1 < args.size(); ++i) {
        if (upper_is(args[i], word)) {
            std::uint64_t v = 0;
            for (const char c : args[i + 1]) {
                if (c < '0' || c > '9') {
                    return std::nullopt;
                }
                v = v * 10 + static_cast<std::uint64_t>(c - '0');
            }
            return v;
        }
    }
    return std::nullopt;
}

/// The deadline Redis 8's `EX`/`PX`/`EXAT`/`PXAT` `value` names at
/// `now_ms`, for a record apply() already accepted; nullopt for another
/// word.
[[nodiscard]] inline auto field_time_at(std::string_view word, std::string_view value,
                                        std::uint64_t now_ms) -> std::optional<std::uint64_t> {
    std::uint64_t v = 0;
    for (const char c : value) {
        if (c < '0' || c > '9') {
            return std::nullopt;
        }
        v = v * 10 + static_cast<std::uint64_t>(c - '0');
    }
    if (upper_is(word, "EX")) {
        return now_ms + v * 1000;
    }
    if (upper_is(word, "PX")) {
        return now_ms + v;
    }
    if (upper_is(word, "EXAT")) {
        return v * 1000;
    }
    if (upper_is(word, "PXAT")) {
        return v;
    }
    return std::nullopt;
}

/// Whether a reply array holds any value (`HGETDEL`, `HGETEX`).
[[nodiscard]] inline auto any_value(const redis_reply& r) -> bool {
    return r._kind == redis_reply_kind::array &&
           std::ranges::any_of(r._elements, [](const redis_reply& e) { return !is_nil(e); });
}

/// `HSETEX`'s deadline, when it names one: the word before the value is
/// among its options, which end at `FIELDS`.
[[nodiscard]] inline auto hsetex_deadline(std::span<const std::string> args, std::uint64_t now_ms)
    -> std::optional<std::uint64_t> {
    // key max-bytes max-count options... FIELDS n field value...
    for (std::size_t i = 3; i + 1 < args.size(); ++i) {
        if (upper_is(args[i], "FIELDS")) {
            break;
        }
        if (auto at = field_time_at(args[i], args[i + 1], now_ms)) {
            return at;
        }
    }
    return std::nullopt;
}

}  // namespace detail

/// The events Redis raises for one committed `exec` record of command `id`
/// with arguments `args` (the record's normal form, after the name),
/// applied at command time `now_ms`, which answered `reply`. Nothing for
/// an error reply, nor for a reply that says nothing changed.
[[nodiscard]] inline auto events_of(redis_command_id id, std::span<const std::string> args,
                                    std::uint64_t now_ms, const redis_reply& reply)
    -> std::vector<event> {
    using c = redis_command_id;
    std::vector<event> out;
    if (detail::is_error(reply) || args.empty()) {
        return out;
    }
    const auto& key = args[0];
    auto add = [&out](std::uint32_t cls, std::string name, const std::string& k) {
        out.push_back(event{cls, std::move(name), k});
    };
    switch (id) {
        // ---- strings ($), with generic expiry where the command sets it
        case c::set: {
            // A null reply without GET is an NX or XX that did not apply.
            if (detail::is_nil(reply) && !detail::has_word(args, 2, "GET")) {
                break;
            }
            add(string, "set", key);
            if (const auto at = detail::after_word(args, 2, "PXAT")) {
                add(generic, *at <= now_ms ? "del" : "expire", key);
            }
            break;
        }
        case c::setnx:
            if (detail::positive(reply)) {
                add(string, "set", key);
            }
            break;
        case c::mset:
            for (std::size_t i = 0; i + 1 < args.size(); i += 2) {
                add(string, "set", args[i]);
            }
            break;
        case c::msetnx:
            if (detail::positive(reply)) {
                for (std::size_t i = 0; i + 1 < args.size(); i += 2) {
                    add(string, "set", args[i]);
                }
            }
            break;
        case c::incrby:
            add(string, "incrby", key);
            break;
        case c::incrbyfloat:
            add(string, "incrbyfloat", key);
            break;
        case c::append:
            add(string, "append", key);
            break;
        case c::setrange:
            add(string, "setrange", key);
            break;
        case c::setbit:
            // `key offset bit`, answered with the old bit (task 41). Redis
            // also raises `setbit` when the bit kept its value but the
            // string was made or grew; the reply cannot tell that apart
            // from no change, so only a flipped bit raises it here.
            if (args.size() >= 3 && reply._kind == redis_reply_kind::integer &&
                std::to_string(reply._integer) != args[2]) {
                add(string, "setbit", key);
            }
            break;
        case c::bitfield: {
            // `key op...` in the normal form; one answer per GET, SET or
            // INCRBY. A write answered (not nil: no FAIL overflow) raises
            // `setbit`, as Redis does when it changed the string; one that
            // wrote the value already there raises it too.
            if (reply._kind != redis_reply_kind::array) {
                break;
            }
            std::size_t n = 0;
            for (std::size_t i = 1; i < args.size(); ++i) {
                const auto& w = args[i];
                if (w == "OVERFLOW") {
                    ++i;
                    continue;
                }
                const bool write = w == "SET" || w == "INCRBY";
                if (write && n < reply._elements.size() &&
                    reply._elements[n]._kind == redis_reply_kind::integer) {
                    add(string, "setbit", key);
                    break;
                }
                ++n;
                i += write ? 3 : 2;
            }
            break;
        }
        case c::pfadd:
            if (reply._kind == redis_reply_kind::integer && reply._integer == 1) {
                add(string, "pfadd", key);
            }
            break;
        case c::pfmerge:
            // Redis raises pfadd for a merge, "a mass-add of elements".
            if (!reply.is_error()) {
                add(string, "pfadd", key);
            }
            break;
        case c::bitop:
            // `dst OP src...`: an empty result deletes the destination.
            if (reply._kind == redis_reply_kind::integer) {
                add(reply._integer == 0 ? generic : string, reply._integer == 0 ? "del" : "set",
                    key);
            }
            break;
        case c::getdel:
            if (!detail::is_nil(reply)) {
                add(generic, "del", key);
            }
            break;
        case c::getex:
            if (detail::is_nil(reply)) {
                break;
            }
            if (const auto at = detail::after_word(args, 1, "PXAT")) {
                add(generic, *at <= now_ms ? "del" : "expire", key);
            } else if (detail::has_word(args, 1, "PERSIST")) {
                add(generic, "persist", key);
            }
            break;

        // ---- generic (g)
        case c::del:
        case c::unlink:
            // A multi-key DEL counts removals without naming them; one that
            // removed some of its keys notifies every key it named.
            if (detail::positive(reply)) {
                for (const auto& k : args) {
                    add(generic, "del", k);
                }
            }
            break;
        case c::rename:
        case c::renamenx:
            if (args.size() >= 2 &&
                (reply._kind == redis_reply_kind::simple || detail::positive(reply))) {
                add(generic, "rename_from", args[0]);
                add(generic, "rename_to", args[1]);
            }
            break;
        case c::copy:
            if (args.size() >= 2 && detail::positive(reply)) {
                add(generic, "copy_to", args[1]);
            }
            break;
        case c::pexpireat:
            if (args.size() >= 2 && detail::positive(reply)) {
                std::uint64_t deadline = 0;
                bool number = !args[1].empty();
                for (const char ch : args[1]) {
                    if (ch < '0' || ch > '9') {
                        number = false;
                        break;
                    }
                    deadline = deadline * 10 + static_cast<std::uint64_t>(ch - '0');
                }
                add(generic, number && deadline <= now_ms ? "del" : "expire", key);
            }
            break;
        case c::persist:
            if (detail::positive(reply)) {
                add(generic, "persist", key);
            }
            break;

        // ---- lists (l)
        case c::lpush:
        case c::lpushx:
            if (detail::positive(reply)) {
                add(list, "lpush", key);
            }
            break;
        case c::rpush:
        case c::rpushx:
            if (detail::positive(reply)) {
                add(list, "rpush", key);
            }
            break;
        case c::lpop:
            if (!detail::is_nil(reply)) {
                add(list, "lpop", key);
            }
            break;
        case c::rpop:
            if (!detail::is_nil(reply)) {
                add(list, "rpop", key);
            }
            break;
        case c::lset:
            add(list, "lset", key);
            break;
        case c::linsert:
            if (detail::positive(reply)) {
                add(list, "linsert", key);
            }
            break;
        case c::lrem:
            if (detail::positive(reply)) {
                add(list, "lrem", key);
            }
            break;
        case c::ltrim:
            add(list, "ltrim", key);
            break;
        case c::lmove:
            if (args.size() >= 4 && !detail::is_nil(reply)) {
                add(list, detail::upper_is(args[2], "LEFT") ? "lpop" : "rpop", args[0]);
                add(list, detail::upper_is(args[3], "LEFT") ? "lpush" : "rpush", args[1]);
            }
            break;
        case c::lmpop:
            // [key, elements]; the direction follows the keys.
            if (reply._kind == redis_reply_kind::array && reply._elements.size() == 2) {
                const bool left = detail::has_word(args, 1, "LEFT");
                add(list, left ? "lpop" : "rpop", reply._elements[0]._text);
            }
            break;

        // ---- hashes (h)
        case c::hset:
        case c::hmset:
            add(hash, "hset", key);
            break;
        case c::hsetnx:
            if (detail::positive(reply)) {
                add(hash, "hset", key);
            }
            break;
        case c::hincrby:
            add(hash, "hincrby", key);
            break;
        case c::hincrbyfloat:
            add(hash, "hincrbyfloat", key);
            break;
        case c::hdel:
            if (detail::positive(reply)) {
                add(hash, "hdel", key);
            }
            break;
        case c::hexpire:
        case c::hpexpire:
        case c::hexpireat:
        case c::hpexpireat:
        case c::hpersist: {
            // Per field: 1 set (or persisted), 2 deleted by a past time
            // (task 42). Redis names a deletion hdel, else hexpire or
            // hpersist.
            if (reply._kind != redis_reply_kind::array) {
                break;
            }
            const auto has = [&](std::int64_t code) {
                return std::ranges::any_of(reply._elements, [&](const redis_reply& r) {
                    return r._kind == redis_reply_kind::integer && r._integer == code;
                });
            };
            if (id == c::hpersist) {
                if (has(1)) {
                    add(hash, "hpersist", key);
                }
            } else if (has(2)) {
                add(hash, "hdel", key);
            } else if (has(1)) {
                add(hash, "hexpire", key);
            }
            break;
        }
        case c::hgetdel:
            if (detail::any_value(reply)) {
                add(hash, "hdel", key);
            }
            break;
        case c::hgetex: {
            // A field found is given the deadline (hexpire), or deleted by
            // a past one (hdel); PERSIST raises hpersist. Redis raises
            // hpersist only when a field had a deadline, which the reply
            // does not tell (the guide lists this).
            if (!detail::any_value(reply) || args.size() < 2) {
                break;
            }
            if (detail::upper_is(args[1], "PERSIST")) {
                add(hash, "hpersist", key);
            } else if (const auto at = args.size() > 2
                                           ? detail::field_time_at(args[1], args[2], now_ms)
                                           : std::nullopt) {
                add(hash, *at <= now_ms ? "hdel" : "hexpire", key);
            }
            break;
        }
        case c::hsetex:
            if (detail::positive(reply)) {
                add(hash, "hset", key);
                if (const auto at = detail::hsetex_deadline(args, now_ms)) {
                    add(hash, *at <= now_ms ? "hdel" : "hexpire", key);
                }
            }
            break;

        // ---- sets (s)
        case c::sadd:
            if (detail::positive(reply)) {
                add(set, "sadd", key);
            }
            break;
        case c::srem:
            if (detail::positive(reply)) {
                add(set, "srem", key);
            }
            break;
        case c::spop:
            if (!detail::is_nil(reply)) {
                add(set, "spop", key);
            }
            break;
        case c::smove:
            if (args.size() >= 2 && detail::positive(reply)) {
                add(set, "srem", args[0]);
                add(set, "sadd", args[1]);
            }
            break;
        case c::sinterstore:
        case c::sunionstore:
        case c::sdiffstore: {
            // Storing nothing deletes the destination.
            if (reply._kind != redis_reply_kind::integer) {
                break;
            }
            if (reply._integer == 0) {
                add(generic, "del", key);
            } else {
                add(set,
                    id == c::sinterstore   ? "sinterstore"
                    : id == c::sunionstore ? "sunionstore"
                                           : "sdiffstore",
                    key);
            }
            break;
        }

        // ---- sorted sets (z)
        case c::zadd: {
            // `key max-bytes max-count flags ...`; with INCR the reply is the
            // score (nil when nothing changed). Without CH the reply counts
            // only additions, so a ZADD that only changed scores raises no
            // event here, where Redis raises `zadd`.
            std::uint64_t flags = 0;
            if (args.size() > 3) {
                for (const char ch : args[3]) {
                    flags =
                        ch >= '0' && ch <= '9' ? flags * 10 + static_cast<unsigned>(ch - '0') : 0;
                }
            }
            const bool incr = (flags & 32U) != 0;
            if (incr ? !detail::is_nil(reply) : detail::positive(reply)) {
                add(zset, incr ? "zincr" : "zadd", key);
            }
            break;
        }
        case c::zincrby:
            add(zset, "zincr", key);
            break;
        case c::zrem:
            if (detail::positive(reply)) {
                add(zset, "zrem", key);
            }
            break;
        case c::zpopmin:
        case c::zpopmax:
            if (reply._kind == redis_reply_kind::array && !reply._elements.empty()) {
                add(zset, id == c::zpopmin ? "zpopmin" : "zpopmax", key);
            }
            break;
        case c::sort:
            // SORT … STORE (task 42): Redis's sortstore, a list event, or
            // del when the result was empty.
            if (reply._kind != redis_reply_kind::integer) {
                break;
            }
            if (reply._integer == 0) {
                add(generic, "del", key);
            } else {
                add(list, "sortstore", key);
            }
            break;
        case c::geosearchstore:
        case c::georadius:
        case c::georadiusbymember:
            // Storing nothing deletes the destination.
            if (reply._kind != redis_reply_kind::integer) {
                break;
            }
            if (reply._integer == 0) {
                add(generic, "del", key);
            } else {
                add(zset, id == c::geosearchstore ? "geosearchstore" : "georadiusstore", key);
            }
            break;
        case c::zremrangebyrank:
        case c::zremrangebyscore:
        case c::zremrangebylex:
            if (detail::positive(reply)) {
                add(zset,
                    id == c::zremrangebyrank    ? "zremrangebyrank"
                    : id == c::zremrangebyscore ? "zremrangebyscore"
                                                : "zremrangebylex",
                    key);
            }
            break;

        // ---- streams (t)
        case c::xadd:
            // A null reply is NOMKSTREAM on a missing key. The trim an XADD
            // did raises no `xtrim` here: the reply does not say.
            if (!detail::is_nil(reply)) {
                add(stream, "xadd", key);
            }
            break;
        case c::xtrim:
        case c::xdel:
            if (detail::positive(reply)) {
                add(stream, id == c::xtrim ? "xtrim" : "xdel", key);
            }
            break;
        case c::xsetid:
            add(stream, "xsetid", key);
            break;
        case c::xgroup: {
            // `key SUB group ...` (task 40). DESTROY answers 1 when it
            // removed the group and CREATECONSUMER 1 when it made the
            // consumer. DELCONSUMER answers the consumer's pending count,
            // which is 0 both for a consumer with nothing pending and for
            // no such consumer, so it raises no event here.
            const std::string sub = args.size() > 1 ? args[1] : std::string{};
            if (sub == "CREATE") {
                add(stream, "xgroup-create", key);
            } else if (sub == "SETID") {
                add(stream, "xgroup-setid", key);
            } else if (sub == "DESTROY" && detail::positive(reply)) {
                add(stream, "xgroup-destroy", key);
            } else if (sub == "CREATECONSUMER" && detail::positive(reply)) {
                add(stream, "xgroup-createconsumer", key);
            }
            break;
        }

        // ---- JSON (d, the module's class; task 49): `json.<command>`
        // when something changed, `JSON.FORGET` raising `json.del`.
        case c::json_set:
        case c::json_merge:
            if (reply._kind == redis_reply_kind::simple) {
                add(module, id == c::json_set ? "json.set" : "json.merge", key);
            }
            break;
        case c::json_mset:
            // `max-bytes key path value ...`: one event per triple.
            for (std::size_t i = 1; i < args.size(); i += 3) {
                add(module, "json.mset", args[i]);
            }
            break;
        case c::json_del:
        case c::json_forget:
        case c::json_clear:
            if (detail::positive(reply)) {
                add(module, id == c::json_clear ? "json.clear" : "json.del", key);
            }
            break;
        case c::json_numincrby:
        case c::json_nummultby:
            // RESP2's JSON text: a number, or an array of them and nulls.
            if (reply._kind == redis_reply_kind::bulk &&
                std::ranges::any_of(reply._text, [](char ch) { return ch >= '0' && ch <= '9'; })) {
                add(module, id == c::json_numincrby ? "json.numincrby" : "json.nummultby", key);
            }
            break;
        case c::json_strappend:
        case c::json_arrappend:
        case c::json_arrinsert:
        case c::json_arrpop:
        case c::json_arrtrim:
        case c::json_toggle: {
            const bool changed =
                reply._kind == redis_reply_kind::array
                    ? std::ranges::any_of(
                          reply._elements,
                          [](const redis_reply& r) { return r._kind != redis_reply_kind::null; })
                    : reply._kind != redis_reply_kind::null;
            if (changed) {
                add(module,
                    id == c::json_strappend   ? "json.strappend"
                    : id == c::json_arrappend ? "json.arrappend"
                    : id == c::json_arrinsert ? "json.arrinsert"
                    : id == c::json_arrpop    ? "json.arrpop"
                    : id == c::json_arrtrim   ? "json.arrtrim"
                                              : "json.toggle",
                    key);
            }
            break;
        }
        default:
            break;
    }
    return out;
}

/// The keys a committed record may have emptied, so deleted: Redis raises
/// `del` (generic) after the command's own event when it removed a
/// container's last element. The front end checks each on its replica.
[[nodiscard]] inline auto may_empty(redis_command_id id, std::span<const std::string> args,
                                    const redis_reply& reply) -> std::vector<std::string> {
    using c = redis_command_id;
    if (detail::is_error(reply) || args.empty()) {
        return {};
    }
    switch (id) {
        case c::lpop:
        case c::rpop:
        case c::spop:
            return detail::is_nil(reply) ? std::vector<std::string>{}
                                         : std::vector<std::string>{args[0]};
        case c::lrem:
        case c::hdel:
        case c::srem:
        case c::zrem:
        case c::zremrangebyrank:
        case c::zremrangebyscore:
        case c::zremrangebylex:
            return detail::positive(reply) ? std::vector<std::string>{args[0]}
                                           : std::vector<std::string>{};
        case c::zpopmin:
        case c::zpopmax:
            return reply._kind == redis_reply_kind::array && !reply._elements.empty()
                       ? std::vector<std::string>{args[0]}
                       : std::vector<std::string>{};
        case c::hexpire:
        case c::hpexpire:
        case c::hexpireat:
        case c::hpexpireat:
            // A field deleted by a past time may have been the last.
            return reply._kind == redis_reply_kind::array &&
                           std::ranges::any_of(reply._elements,
                                               [](const redis_reply& r) {
                                                   return r._kind == redis_reply_kind::integer &&
                                                          r._integer == 2;
                                               })
                       ? std::vector<std::string>{args[0]}
                       : std::vector<std::string>{};
        case c::hgetdel:
        case c::hgetex:
            // A deletion, or a past deadline, may have taken the last
            // field; the front end looks.
            return detail::any_value(reply) ? std::vector<std::string>{args[0]}
                                            : std::vector<std::string>{};
        case c::hsetex:
            return detail::positive(reply) ? std::vector<std::string>{args[0]}
                                           : std::vector<std::string>{};
        case c::ltrim:
            return {args[0]};
        case c::lmove:
            return detail::is_nil(reply) ? std::vector<std::string>{}
                                         : std::vector<std::string>{args[0]};
        case c::smove:
            return detail::positive(reply) ? std::vector<std::string>{args[0]}
                                           : std::vector<std::string>{};
        case c::lmpop:
            if (reply._kind == redis_reply_kind::array && reply._elements.size() == 2) {
                return {reply._elements[0]._text};
            }
            return {};
        default:
            return {};
    }
}

}  // namespace kythira::redis_notify
