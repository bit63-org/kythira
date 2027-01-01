// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file redis_hash_exec.hpp
/// Hashes as `exec` records apply them and as reads see them
/// (.kiro/specs/redis-general-data-types/ task 7, Requirements 9 and 10).
///
/// Writes, decided in `apply()` like the string family:
///
/// | command id     | arguments after the name                      | reply          |
/// |----------------|-----------------------------------------------|----------------|
/// | `HSET`         | key max-bytes max-count field value [...]     | fields added   |
/// | `HMSET`        | key max-bytes max-count field value [...]     | OK             |
/// | `HSETNX`       | key max-bytes max-count field value           | 1 or 0         |
/// | `HINCRBY`      | key max-bytes max-count field delta           | new integer    |
/// | `HINCRBYFLOAT` | key max-bytes max-count field increment       | new value      |
/// | `HDEL`         | key field [field ...]                         | fields removed |
///
/// `max-bytes` and `max-count` are the front end's configured collection
/// limits (Requirement 9.4), carried in the record so every replica refuses
/// the same write. A write that would leave the hash above either answers
/// `ERR collection exceeds the configured maximum of N bytes` (or
/// `elements`) and changes nothing. A hash emptied by `HDEL` deletes its key
/// (Requirement 9.2); a field change keeps the key's deadline
/// (Requirement 4.4).
///
/// A key holding another type answers `WRONGTYPE` and changes nothing
/// (Requirement 9.1). Under the immutable-value rule a write that changes an
/// existing hash needs the key's mutable bit; creating a hash, and a write
/// that changes nothing, stay allowed.
///
/// Reads are a pure function of the entry, so the front end takes the entry
/// handle under the node lock and evaluates after releasing it: the hash is
/// immutable once published, and `HGETALL` never copies it under the lock
/// (Requirement 10.2). `evaluate_redis_read` is the one entry point for a
/// typed read: it answers `TYPE`, `OBJECT ENCODING` and the expiry reads for
/// every type, sends string reads to `evaluate_redis_string_read`, and
/// answers `WRONGTYPE` for a read of the wrong type.

#include <kythira/redis/redis_command_ids.hpp>
#include <kythira/redis/redis_float128.hpp>
#include <kythira/redis/redis_kv_commands.hpp>
#include <kythira/redis/redis_reply.hpp>
#include <kythira/redis/redis_string_exec.hpp>
#include <kythira/redis/redis_string_read.hpp>
#include <kythira/redis/redis_value.hpp>

#include <algorithm>
#include <cctype>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <memory>
#include <optional>
#include <random>
#include <span>
#include <string>
#include <type_traits>
#include <variant>
#include <vector>

namespace kythira {

namespace redis_hash_detail {

[[nodiscard]] inline auto is_hash_write(redis_command_id id) noexcept -> bool {
    switch (id) {
        case redis_command_id::hset:
        case redis_command_id::hmset:
        case redis_command_id::hsetnx:
        case redis_command_id::hincrby:
        case redis_command_id::hincrbyfloat:
        case redis_command_id::hdel:
            return true;
        default:
            return false;
    }
}

[[nodiscard]] inline auto is_hash_read(redis_command_id id) noexcept -> bool {
    switch (id) {
        case redis_command_id::hget:
        case redis_command_id::hmget:
        case redis_command_id::hexists:
        case redis_command_id::hlen:
        case redis_command_id::hstrlen:
        case redis_command_id::hkeys:
        case redis_command_id::hvals:
        case redis_command_id::hgetall:
        case redis_command_id::hrandfield:
        case redis_command_id::httl:
        case redis_command_id::hpttl:
        case redis_command_id::hexpiretime:
        case redis_command_id::hpexpiretime:
            return true;
        default:
            return false;
    }
}

/// The field expiry writes (task 42) whose record carries the client's
/// arguments from the key on: `HEXPIRE`, `HPEXPIRE`, `HEXPIREAT`,
/// `HPEXPIREAT`, `HPERSIST`, and Redis 8's `HGETDEL` and `HGETEX`.
/// `HSETEX` (is_hash_setex) puts the collection limits after the key, as
/// `HSET` does.
[[nodiscard]] inline auto is_hash_field_expiry_write(redis_command_id id) noexcept -> bool {
    switch (id) {
        case redis_command_id::hexpire:
        case redis_command_id::hpexpire:
        case redis_command_id::hexpireat:
        case redis_command_id::hpexpireat:
        case redis_command_id::hpersist:
        case redis_command_id::hgetdel:
        case redis_command_id::hgetex:
            return true;
        default:
            return false;
    }
}

/// `HSETEX` (task 42): `key max-bytes max-count` then the client's
/// arguments after the key.
[[nodiscard]] inline auto is_hash_setex(redis_command_id id) noexcept -> bool {
    return id == redis_command_id::hsetex;
}

/// The latest field deadline a command may set: Redis's
/// `HFE_MAX_ABS_TIME_MSEC`, a quarter of its `EB_EXPIRE_TIME_MAX`
/// (2^48 - 1 ms), which its store keeps for later use.
inline constexpr std::int64_t k_max_field_deadline = ((std::int64_t{1} << 48) - 1) >> 2;

/// `HEXPIRE`'s codes per field, and `HPERSIST`'s and the TTL reads'.
inline constexpr std::int64_t k_no_field = -2;
inline constexpr std::int64_t k_no_ttl = -1;

[[nodiscard]] inline auto equals_ignoring_case(std::string_view a, std::string_view b) -> bool {
    return std::ranges::equal(a, b, [](char x, char y) {
        return std::tolower(static_cast<unsigned char>(x)) ==
               std::tolower(static_cast<unsigned char>(y));
    });
}

/// `FIELDS numfields field...` at `a[at]`, as Redis reads it: the fields,
/// or the error (`count_error` when the count is not a positive integer).
[[nodiscard]] inline auto fields_at(std::span<const std::string> a, std::size_t at,
                                    std::string_view count_error)
    -> std::variant<std::span<const std::string>, redis_reply> {
    if (at >= a.size() || !equals_ignoring_case(a[at], "FIELDS")) {
        return redis_reply::error(
            "ERR Mandatory argument FIELDS is missing or not at the right position");
    }
    const auto n = at + 1 < a.size() ? redis_string_detail::parse_int64(a[at + 1]) : std::nullopt;
    if (!n || *n < 1) {
        return redis_reply::error("ERR " + std::string(count_error));
    }
    if (static_cast<std::uint64_t>(*n) != a.size() - at - 2) {
        return redis_reply::error(
            "ERR The `numfields` parameter must match the number of arguments");
    }
    return a.subspan(at + 2);
}

}  // namespace redis_hash_detail

/// The field-expiry reads (task 42) on `h` (null: no key) at `now`:
/// `HTTL`, `HPTTL`, `HEXPIRETIME`, `HPEXPIRETIME`. `args` follow the key.
[[nodiscard]] inline auto evaluate_redis_hash_ttl_read(const redis_hash* h, redis_command_id id,
                                                       std::span<const std::string> args,
                                                       std::uint64_t now) -> redis_reply {
    using namespace redis_hash_detail;
    auto parsed = fields_at(args, 0, "Number of fields must be a positive integer");
    if (auto* error = std::get_if<redis_reply>(&parsed)) {
        return std::move(*error);
    }
    const auto fields = std::get<std::span<const std::string>>(parsed);
    const bool seconds = id == redis_command_id::httl || id == redis_command_id::hexpiretime;
    const bool relative = id == redis_command_id::httl || id == redis_command_id::hpttl;
    const auto base = relative ? static_cast<std::int64_t>(now) : 0;
    std::vector<redis_reply> out;
    out.reserve(fields.size());
    for (const auto& f : fields) {
        if (h == nullptr || h->find(f) == nullptr) {
            out.push_back(redis_reply::integer(k_no_field));
            continue;
        }
        const auto at = static_cast<std::int64_t>(h->deadline(f));
        if (at == 0) {
            out.push_back(redis_reply::integer(k_no_ttl));
        } else if (at <= static_cast<std::int64_t>(now)) {
            out.push_back(redis_reply::integer(k_no_field));
        } else {
            out.push_back(redis_reply::integer(seconds ? (at + 999 - base) / 1000 : at - base));
        }
    }
    return redis_reply::array(std::move(out));
}

namespace redis_hash_detail {

[[nodiscard]] inline auto limit_error(std::uint64_t limit, std::string_view unit) -> redis_reply {
    return redis_reply::error("ERR collection exceeds the configured maximum of " +
                              std::to_string(limit) + " " + std::string(unit));
}

/// The node-local generator `HRANDFIELD` picks with (Requirement 9.5: never
/// in `apply()`).
[[nodiscard]] inline auto random_engine() -> std::mt19937_64& {
    thread_local std::mt19937_64 engine{std::random_device{}()};
    return engine;
}

}  // namespace redis_hash_detail

namespace redis_hash_detail {

/// `HEXPIRE`, `HPEXPIRE`, `HEXPIREAT`, `HPEXPIREAT` (`a`: key then the
/// command's own arguments) and `HPERSIST` (key, `FIELDS n field...`) on
/// `current` (what a reader at `t` sees; `exists` false for no key), as
/// Redis 7.4's hexpireGenericCommand and hpersistCommand decide them, with
/// `t` as the command time. `install` writes the next hash (or deletes the
/// key when it emptied) and answers a refusal.
template<typename Install>
auto apply_field_expiry(const redis_hash& current, bool exists, redis_command_id id,
                        const std::vector<std::string>& a, std::uint64_t t, Install&& install)
    -> redis_reply {
    const std::span<const std::string> args(a);
    const auto now = static_cast<std::int64_t>(t);
    if (id == redis_command_id::hpersist) {
        auto parsed = fields_at(args, 1, "Number of fields must be a positive integer");
        if (auto* error = std::get_if<redis_reply>(&parsed)) {
            return std::move(*error);
        }
        const auto fields = std::get<std::span<const std::string>>(parsed);
        std::vector<redis_reply> out;
        redis_hash next = current;
        bool changed = false;
        for (const auto& f : fields) {
            if (!exists || next.find(f) == nullptr) {
                out.push_back(redis_reply::integer(k_no_field));
            } else if (next.deadline(f) == 0) {
                out.push_back(redis_reply::integer(k_no_ttl));
            } else {
                next = next.with_deadline(f, 0);
                changed = true;
                out.push_back(redis_reply::integer(1));
            }
        }
        if (changed) {
            if (auto refused = install(std::move(next))) {
                return *refused;
            }
        }
        return redis_reply::array(std::move(out));
    }

    // key expire [NX|XX|GT|LT] FIELDS numfields field...
    const bool seconds = id == redis_command_id::hexpire || id == redis_command_id::hexpireat;
    const bool relative = id == redis_command_id::hexpire || id == redis_command_id::hpexpire;
    const std::string name(id == redis_command_id::hexpire     ? "hexpire"
                           : id == redis_command_id::hpexpire  ? "hpexpire"
                           : id == redis_command_id::hexpireat ? "hexpireat"
                                                               : "hpexpireat");
    const auto time_error = [&] {
        return redis_reply::error("ERR invalid expire time in '" + name + "' command");
    };
    if (args.size() < 2) {
        return redis_reply::error("ERR syntax error");
    }
    auto expire = redis_string_detail::parse_int64(args[1]);
    if (!expire) {
        return redis_reply::error(std::string(redis_string_detail::k_not_integer));
    }
    if (*expire < 0) {
        return redis_reply::error("ERR invalid expire time, must be >= 0");
    }
    if (seconds) {
        if (*expire > k_max_field_deadline / 1000) {
            return time_error();
        }
        *expire *= 1000;
    }
    const auto base = relative ? now : 0;
    if (*expire > k_max_field_deadline - base) {
        return time_error();
    }
    const auto at = *expire + base;
    // The condition, when the third argument names one.
    char cond = 0;
    std::size_t fields_from = 2;
    if (args.size() > 2) {
        for (const auto* word : {"NX", "XX", "GT", "LT"}) {
            if (equals_ignoring_case(args[2], word)) {
                cond = word[0];
                fields_from = 3;
            }
        }
    }
    auto parsed = fields_at(args, fields_from, "Parameter `numFields` should be greater than 0");
    if (auto* error = std::get_if<redis_reply>(&parsed)) {
        return std::move(*error);
    }
    const auto fields = std::get<std::span<const std::string>>(parsed);
    std::vector<redis_reply> out;
    out.reserve(fields.size());
    if (!exists) {
        for (std::size_t i = 0; i < fields.size(); ++i) {
            out.push_back(redis_reply::integer(k_no_field));
        }
        return redis_reply::array(std::move(out));
    }
    redis_hash next = current;
    bool changed = false;
    for (const auto& f : fields) {
        if (next.find(f) == nullptr) {
            out.push_back(redis_reply::integer(k_no_field));
            continue;
        }
        const auto prev = static_cast<std::int64_t>(next.deadline(f));
        if (prev == 0) {
            // A field without a deadline meets LT and NX, not XX or GT.
            if (cond == 'X' || cond == 'G') {
                out.push_back(redis_reply::integer(0));
                continue;
            }
        } else if ((cond == 'G' && prev >= at) || (cond == 'L' && prev <= at) || cond == 'N') {
            out.push_back(redis_reply::integer(0));
            continue;
        }
        changed = true;
        if (at <= now) {
            // A time already past deletes the field.
            bool removed = false;
            next = next.without(f, removed);
            out.push_back(redis_reply::integer(2));
        } else {
            next = next.with_deadline(f, static_cast<std::uint64_t>(at));
            out.push_back(redis_reply::integer(1));
        }
    }
    if (changed) {
        if (auto refused = install(std::move(next))) {
            return *refused;
        }
    }
    return redis_reply::array(std::move(out));
}

/// An `EX`, `PX`, `EXAT` or `PXAT` value as Redis 8's parseExpireTime reads
/// it for `command` (lowercase) at command time `now`: the deadline in
/// milliseconds, or the error.
[[nodiscard]] inline auto field_time(char unit, const std::string& value, std::int64_t now,
                                     std::string_view command)
    -> std::variant<std::int64_t, redis_reply> {
    auto v = redis_string_detail::parse_int64(value);
    if (!v) {
        return redis_reply::error(std::string(redis_string_detail::k_not_integer));
    }
    if (*v < 0) {
        return redis_reply::error("ERR invalid expire time, must be >= 0");
    }
    const auto time_error = [&] {
        return redis_reply::error("ERR invalid expire time in '" + std::string(command) +
                                  "' command");
    };
    const bool seconds = unit == 'E' || unit == 'e';
    const bool relative = unit == 'E' || unit == 'P';
    if (seconds) {
        if (*v > k_max_field_deadline / 1000) {
            return time_error();
        }
        *v *= 1000;
    }
    const auto base = relative ? now : 0;
    if (*v > k_max_field_deadline - base) {
        return time_error();
    }
    return *v + base;
}

/// The time option at `word`: `E` EX, `P` PX, `e` EXAT, `p` PXAT, else 0.
[[nodiscard]] inline auto time_unit(std::string_view word) -> char {
    if (equals_ignoring_case(word, "EX")) {
        return 'E';
    }
    if (equals_ignoring_case(word, "PX")) {
        return 'P';
    }
    if (equals_ignoring_case(word, "EXAT")) {
        return 'e';
    }
    if (equals_ignoring_case(word, "PXAT")) {
        return 'p';
    }
    return 0;
}

/// `HSETEX`'s options, as Redis 8's hsetexParseArgs reads them.
struct hsetex_options {
    char _condition = 0;                  ///< `N` FNX, `X` FXX, else 0
    bool _keep_ttl = false;               ///< KEEPTTL
    bool _timed = false;                  ///< EX, PX, EXAT or PXAT
    std::int64_t _at = 0;                 ///< the deadline when `_timed`
    std::span<const std::string> _pairs;  ///< field value ...
};

/// Parses `HSETEX`'s arguments after the key (`rest`) at command time
/// `now`, in Redis's order: options one by one until `FIELDS`.
[[nodiscard]] inline auto parse_hsetex(std::span<const std::string> rest, std::int64_t now)
    -> std::variant<hsetex_options, redis_reply> {
    const auto arity = [] {
        return redis_reply::error("ERR wrong number of arguments for 'hsetex' command");
    };
    hsetex_options o;
    bool time_set = false;
    for (std::size_t j = 0; j < rest.size(); ++j) {
        const auto& word = rest[j];
        if (equals_ignoring_case(word, "FIELDS")) {
            if (j + 1 >= rest.size() || rest.size() - j - 1 < 3) {
                return arity();
            }
            const auto n = redis_string_detail::parse_int64(rest[j + 1]);
            if (!n || *n < 1 || *n > std::numeric_limits<std::int32_t>::max()) {
                return redis_reply::error("ERR invalid number of fields");
            }
            const auto remaining = rest.size() - j - 2;
            if (remaining % 2 != 0 || static_cast<std::uint64_t>(*n) != remaining / 2) {
                return arity();
            }
            o._pairs = rest.subspan(j + 2);
            return o;
        }
        if (const auto unit = time_unit(word); unit != 0) {
            if (time_set) {
                return redis_reply::error(
                    "ERR Only one of EX, PX, EXAT, PXAT or KEEPTTL arguments can be specified");
            }
            if (j + 1 >= rest.size()) {
                return redis_reply::error("ERR missing expire time");
            }
            ++j;
            auto at = field_time(unit, rest[j], now, "hsetex");
            if (auto* error = std::get_if<redis_reply>(&at)) {
                return std::move(*error);
            }
            o._timed = true;
            o._at = std::get<std::int64_t>(at);
            time_set = true;
        } else if (equals_ignoring_case(word, "KEEPTTL")) {
            if (time_set) {
                return redis_reply::error(
                    "ERR Only one of EX, PX, EXAT, PXAT or KEEPTTL arguments can be specified");
            }
            o._keep_ttl = true;
            time_set = true;
        } else if (equals_ignoring_case(word, "FXX") || equals_ignoring_case(word, "FNX")) {
            if (o._condition != 0) {
                return redis_reply::error("ERR Only one of FXX or FNX arguments can be specified");
            }
            o._condition = equals_ignoring_case(word, "FXX") ? 'X' : 'N';
        } else {
            return redis_reply::error("ERR unknown argument: " + word);
        }
    }
    // Redis asserts here; its arity keeps a client from reaching it.
    return arity();
}

/// `HGETDEL key FIELDS n field...` and `HGETEX key [EX s|PX ms|EXAT t|
/// PXAT t|PERSIST] FIELDS n field...` (`a`: key then the client's
/// arguments) on `current`, as Redis 8 decides them at command time `t`:
/// each field's value (null when absent), deleting it (`HGETDEL`) or
/// setting its deadline. A past deadline deletes the field.
template<typename Install>
auto apply_hash_get_ex(const redis_hash& current, bool exists, redis_command_id id,
                       const std::vector<std::string>& a, std::uint64_t t, Install&& install)
    -> redis_reply {
    const std::span<const std::string> args(a);
    const auto now = static_cast<std::int64_t>(t);
    std::size_t fields_from = 1;
    char unit = 0;
    bool persist = false;
    std::int64_t at = 0;
    if (id == redis_command_id::hgetex) {
        if (args.size() < 2) {
            return redis_reply::error("ERR wrong number of arguments for 'hgetex' command");
        }
        unit = time_unit(args[1]);
        persist = unit == 0 && equals_ignoring_case(args[1], "PERSIST");
        if (unit != 0) {
            fields_from = 3;
            if (args.size() < 3) {
                return redis_reply::error("ERR wrong number of arguments for 'hgetex' command");
            }
            auto parsed = field_time(unit, args[2], now, "hgetex");
            if (auto* error = std::get_if<redis_reply>(&parsed)) {
                return std::move(*error);
            }
            at = std::get<std::int64_t>(parsed);
        } else if (persist) {
            fields_from = 2;
        }
        // Redis: the count must exist past FIELDS.
        if (fields_from + 1 >= args.size()) {
            return redis_reply::error("ERR wrong number of arguments for 'hgetex' command");
        }
    }
    auto parsed = fields_at(args, fields_from, "Number of fields must be a positive integer");
    if (auto* error = std::get_if<redis_reply>(&parsed)) {
        return std::move(*error);
    }
    const auto fields = std::get<std::span<const std::string>>(parsed);
    std::vector<redis_reply> out;
    out.reserve(fields.size());
    if (!exists) {
        for (std::size_t i = 0; i < fields.size(); ++i) {
            out.push_back(redis_reply::null());
        }
        return redis_reply::array(std::move(out));
    }
    redis_hash next = current;
    bool changed = false;
    for (const auto& f : fields) {
        const auto* value = next.find(f);
        if (value == nullptr) {
            out.push_back(redis_reply::null());
            continue;
        }
        out.push_back(redis_reply::bulk(*value));
        if (id == redis_command_id::hgetdel || (unit != 0 && at <= now)) {
            bool removed = false;
            next = next.without(f, removed);
            changed = true;
        } else if (unit != 0) {
            next = next.with_deadline(f, static_cast<std::uint64_t>(at));
            changed = true;
        } else if (persist && next.deadline(f) != 0) {
            next = next.with_deadline(f, 0);
            changed = true;
        }
    }
    if (changed) {
        if (auto refused = install(std::move(next))) {
            return *refused;
        }
    }
    return redis_reply::array(std::move(out));
}

}  // namespace redis_hash_detail

/// Applies one hash `exec` record at command time `t`. `Store` is the
/// interface `apply_redis_string_exec` takes plus
/// `put_entry(key, std::shared_ptr<entry>)`, which installs a whole entry.
/// Returns `nullopt` for a command id this file does not apply.
template<typename Store>
auto apply_redis_hash_exec(Store& store, const redis_kv_exec_command& c, std::uint64_t t)
    -> std::optional<redis_reply> {
    using namespace redis_string_detail;
    using namespace redis_hash_detail;
    const auto id = static_cast<redis_command_id>(c._command_id);
    if (!is_hash_write(id) && !is_hash_field_expiry_write(id) && !is_hash_setex(id) &&
        id != redis_command_id::kythira_hexpired) {
        return std::nullopt;
    }
    const auto& a = c._args;
    const auto syntax = [] { return redis_reply::error(std::string(k_syntax)); };
    if (a.empty()) {
        return syntax();
    }
    // HSETEX reads its arguments before it looks at the key (Redis 8).
    std::optional<hsetex_options> setex;
    if (is_hash_setex(id)) {
        if (a.size() < 3 || !parse_u64(a[1]) || !parse_u64(a[2])) {
            return syntax();
        }
        auto parsed =
            parse_hsetex(std::span<const std::string>(a).subspan(3), static_cast<std::int64_t>(t));
        if (auto* error = std::get_if<redis_reply>(&parsed)) {
            return std::move(*error);
        }
        setex = std::get<hsetex_options>(parsed);
    }
    const std::string& key = a[0];
    auto live = store.find(key);
    if (live && live->_expire_at_ms != 0 && live->_expire_at_ms <= t) {
        live = nullptr;
    }
    using entry_type = std::remove_cvref_t<decltype(*live)>;
    if (live && redis_entry_type(*live) != redis_value_type::hash) {
        // The sweep's key was replaced by another type: nothing to reclaim.
        return id == redis_command_id::kythira_hexpired
                   ? redis_reply::integer(0)
                   : redis_reply::error(std::string(k_redis_wrongtype));
    }
    if (id == redis_command_id::kythira_hexpired) {
        // The leader's sweep: `key deadline field [deadline field ...]`.
        // A field goes only if its deadline still is the one the sweep
        // saw, and has passed: an HSET or a new deadline that landed in
        // between keeps it. Fields past their deadline are already gone to
        // every reader, so only the stored hash changes.
        if (a.size() < 3 || (a.size() - 1) % 2 != 0) {
            return syntax();
        }
        if (!live) {
            return redis_reply::integer(0);
        }
        redis_hash next = *live->_hash;
        std::int64_t removed = 0;
        for (std::size_t i = 1; i + 1 < a.size(); i += 2) {
            const auto at = parse_u64(a[i]);
            if (!at || *at == 0 || *at > t || next.deadline(a[i + 1]) != *at) {
                continue;
            }
            bool gone = false;
            next = next.without(a[i + 1], gone);
            removed += gone ? 1 : 0;
        }
        if (removed == 0) {
            return redis_reply::integer(0);
        }
        if (next.empty()) {
            (void)store.erase(key);
        } else {
            auto e = std::make_shared<entry_type>();
            e->_type = redis_value_type::hash;
            e->_expire_at_ms = live->_expire_at_ms;
            e->_hash = std::make_shared<const redis_hash>(std::move(next));
            store.put_entry(key, std::move(e));
        }
        return redis_reply::integer(removed);
    }
    // The fields a reader at `t` sees: one past its deadline is gone, and
    // this write drops it for good. A hash with none left is no key.
    const redis_hash current = live ? live->_hash->visible_at(t) : redis_hash{};
    if (live && current.empty()) {
        live = nullptr;
    }
    // Installs `next` (or deletes the key when it emptied), keeping the
    // deadline; refuses a change the immutable rule forbids.
    const auto install = [&](redis_hash next) -> std::optional<redis_reply> {
        if (live && !may_mutate_key(c, 0)) {
            return redis_reply::error(std::string(k_conflict));
        }
        if (next.empty()) {
            (void)store.erase(key);
            return std::nullopt;
        }
        auto e = std::make_shared<entry_type>();
        e->_type = redis_value_type::hash;
        e->_expire_at_ms = live ? live->_expire_at_ms : 0;
        e->_hash = std::make_shared<const redis_hash>(std::move(next));
        store.put_entry(key, std::move(e));
        return std::nullopt;
    };

    if (id == redis_command_id::hgetdel || id == redis_command_id::hgetex) {
        return apply_hash_get_ex(current, live != nullptr, id, a, t,
                                 [&](redis_hash next) { return install(std::move(next)); });
    }
    if (is_hash_field_expiry_write(id)) {
        return apply_field_expiry(current, live != nullptr, id, a, t,
                                  [&](redis_hash next) { return install(std::move(next)); });
    }

    if (id == redis_command_id::hdel) {
        if (a.size() < 2) {
            return syntax();
        }
        redis_hash next = current;
        std::int64_t removed = 0;
        for (std::size_t i = 1; i < a.size(); ++i) {
            bool gone = false;
            next = next.without(a[i], gone);
            removed += gone ? 1 : 0;
        }
        if (removed != 0) {
            if (auto refused = install(std::move(next))) {
                return refused;
            }
        }
        return redis_reply::integer(removed);
    }

    // Every other write: key max-bytes max-count field value [...]
    // (HSETEX's options were read above).
    if (!setex && (a.size() < 5 || (a.size() - 3) % 2 != 0)) {
        return syntax();
    }
    const auto max_bytes = parse_u64(a[1]);
    const auto max_count = parse_u64(a[2]);
    if (!max_bytes || !max_count) {
        return syntax();
    }
    const auto within_limits = [&](const redis_hash& h) -> std::optional<redis_reply> {
        if (h.size() > *max_count) {
            return limit_error(*max_count, "elements");
        }
        if (h.bytes() > *max_bytes) {
            return limit_error(*max_bytes, "bytes");
        }
        return std::nullopt;
    };
    // Commits `next` when it differs from the current hash; `reply` is the
    // answer on success.
    const auto commit = [&](redis_hash next, bool changed, redis_reply reply) -> redis_reply {
        if (!changed) {
            return reply;
        }
        if (auto over = within_limits(next)) {
            return *over;
        }
        if (auto refused = install(std::move(next))) {
            return *refused;
        }
        return reply;
    };

    if (setex) {
        // FXX: every field exists; FNX: none does. Redis stops looking at
        // the first that decides it.
        if (setex->_condition == 'X' && !live) {
            return redis_reply::integer(0);
        }
        if (setex->_condition != 0) {
            for (std::size_t i = 0; i < setex->_pairs.size(); i += 2) {
                const bool there = current.find(setex->_pairs[i]) != nullptr;
                if (there != (setex->_condition == 'X')) {
                    return redis_reply::integer(0);
                }
            }
        }
        const auto now = static_cast<std::int64_t>(t);
        redis_hash next = current;
        for (std::size_t i = 0; i + 1 < setex->_pairs.size(); i += 2) {
            const auto& f = setex->_pairs[i];
            bool is_new = false;
            next = next.with(f, setex->_pairs[i + 1], is_new, setex->_keep_ttl || setex->_timed);
            if (setex->_timed) {
                if (setex->_at <= now) {
                    bool removed = false;
                    next = next.without(f, removed);
                } else {
                    next = next.with_deadline(f, static_cast<std::uint64_t>(setex->_at));
                }
            }
        }
        return commit(std::move(next), true, redis_reply::integer(1));
    }

    switch (id) {
        case redis_command_id::hset:
        case redis_command_id::hmset: {
            redis_hash next = current;
            std::int64_t added = 0;
            bool changed = false;
            for (std::size_t i = 3; i < a.size(); i += 2) {
                const auto* old = next.find(a[i]);
                // The same value still clears a deadline, as HSET does.
                if (old && *old == a[i + 1] && next.deadline(a[i]) == 0) {
                    continue;
                }
                bool is_new = false;
                next = next.with(a[i], a[i + 1], is_new);
                added += is_new ? 1 : 0;
                changed = true;
            }
            return commit(std::move(next), changed,
                          id == redis_command_id::hmset ? redis_reply::simple("OK")
                                                        : redis_reply::integer(added));
        }
        case redis_command_id::hsetnx: {
            if (a.size() != 5) {
                return syntax();
            }
            if (current.find(a[3]) != nullptr) {
                return redis_reply::integer(0);
            }
            bool is_new = false;
            return commit(current.with(a[3], a[4], is_new), true, redis_reply::integer(1));
        }
        case redis_command_id::hincrby: {
            if (a.size() != 5) {
                return syntax();
            }
            const auto delta = parse_int64(a[4]);
            if (!delta) {
                return redis_reply::error(std::string(k_not_integer));
            }
            std::int64_t value = 0;
            if (const auto* old = current.find(a[3])) {
                const auto parsed = parse_int64(*old);
                if (!parsed) {
                    return redis_reply::error("ERR hash value is not an integer");
                }
                value = *parsed;
            }
            if ((*delta > 0 && value > std::numeric_limits<std::int64_t>::max() - *delta) ||
                (*delta < 0 && value < std::numeric_limits<std::int64_t>::min() - *delta)) {
                return redis_reply::error(std::string(k_overflow));
            }
            const auto result = value + *delta;
            auto text = std::to_string(result);
            const auto* old = current.find(a[3]);
            const bool changed = old == nullptr || *old != text;
            bool is_new = false;
            return commit(changed ? current.with(a[3], std::move(text), is_new, true) : current,
                          changed, redis_reply::integer(result));
        }
        case redis_command_id::hincrbyfloat: {
            if (a.size() != 5) {
                return syntax();
            }
            const auto incr = parse_redis_float128(a[4]);
            if (!incr) {
                return redis_reply::error(std::string(k_not_float));
            }
            redis_float128_native value{};
            const auto* old = current.find(a[3]);
            if (old) {
                const auto parsed = parse_redis_float128(*old);
                if (!parsed) {
                    return redis_reply::error("ERR hash value is not a float");
                }
                value = *parsed;
            }
            const redis_float128_native result = value + *incr;
            if (!is_finite_redis_float128(result)) {
                return redis_reply::error("ERR increment would produce NaN or Infinity");
            }
            auto text = format_redis_float128(result);
            const bool changed = old == nullptr || *old != text;
            bool is_new = false;
            return commit(changed ? current.with(a[3], text, is_new, true) : current, changed,
                          redis_reply::bulk(text));
        }
        default:
            return std::nullopt;
    }
}

/// The read of `id` on a hash entry (`entry->_hash` set) or an absent key
/// (`hash` null). `args` are the arguments after the key, already checked
/// for arity and integers by the front end.
[[nodiscard]] inline auto evaluate_redis_hash_read(const redis_hash* hash, redis_command_id id,
                                                   std::span<const std::string> args,
                                                   std::uint64_t now = 0)
    -> std::optional<redis_reply> {
    // A field past its deadline is gone (task 42), as is a hash left with
    // none.
    std::optional<redis_hash> visible;
    if (hash != nullptr && hash->expired_at(now)) {
        visible = hash->visible_at(now);
        hash = visible->empty() ? nullptr : &*visible;
    }
    const redis_hash empty;
    const redis_hash& h = hash != nullptr ? *hash : empty;
    switch (id) {
        case redis_command_id::httl:
        case redis_command_id::hpttl:
        case redis_command_id::hexpiretime:
        case redis_command_id::hpexpiretime:
            return evaluate_redis_hash_ttl_read(hash, id, args, now);
        case redis_command_id::hget: {
            if (args.size() != 1) {
                return redis_reply::error("ERR syntax error");
            }
            const auto* v = h.find(args[0]);
            return v != nullptr ? redis_reply::bulk(*v) : redis_reply::null();
        }
        case redis_command_id::hmget: {
            std::vector<redis_reply> out;
            out.reserve(args.size());
            for (const auto& f : args) {
                const auto* v = h.find(f);
                out.push_back(v != nullptr ? redis_reply::bulk(*v) : redis_reply::null());
            }
            return redis_reply::array(std::move(out));
        }
        case redis_command_id::hexists:
            return redis_reply::integer(!args.empty() && h.find(args[0]) != nullptr ? 1 : 0);
        case redis_command_id::hlen:
            return redis_reply::integer(static_cast<std::int64_t>(h.size()));
        case redis_command_id::hstrlen: {
            const auto* v = args.empty() ? nullptr : h.find(args[0]);
            return redis_reply::integer(v != nullptr ? static_cast<std::int64_t>(v->size()) : 0);
        }
        case redis_command_id::hkeys:
        case redis_command_id::hvals:
        case redis_command_id::hgetall: {
            std::vector<redis_reply> out;
            out.reserve(id == redis_command_id::hgetall ? h.size() * 2 : h.size());
            h.for_each([&](const std::string& f, const std::string& v) {
                if (id != redis_command_id::hvals) {
                    out.push_back(redis_reply::bulk(f));
                }
                if (id != redis_command_id::hkeys) {
                    out.push_back(redis_reply::bulk(v));
                }
            });
            return id == redis_command_id::hgetall ? redis_reply::map(std::move(out))
                                                   : redis_reply::array(std::move(out));
        }
        case redis_command_id::hrandfield: {
            // HRANDFIELD key [count [WITHVALUES]]. With values, each pick is a
            // [field, value] pair (RESP3's shape); the front end flattens it
            // for RESP2, as Redis does.
            if (args.empty()) {
                if (h.empty()) {
                    return redis_reply::null();
                }
                std::uniform_int_distribution<std::size_t> pick(0, h.size() - 1);
                auto n = pick(redis_hash_detail::random_engine());
                for (const auto& c : h.chunks()) {
                    if (n < c->size()) {
                        return redis_reply::bulk((*c)[n].first);
                    }
                    n -= c->size();
                }
                return redis_reply::null();
            }
            const auto count = redis_string_detail::parse_int64(args[0]);
            const bool with_values = args.size() > 1;
            if (!count || (args.size() > 1 && args[1] != "WITHVALUES") || args.size() > 2) {
                return redis_reply::error("ERR syntax error");
            }
            if (*count < -(std::numeric_limits<std::int64_t>::max() / 2)) {
                return redis_reply::error("ERR value is out of range");
            }
            std::vector<const redis_hash::entry*> all;
            all.reserve(h.size());
            for (const auto& c : h.chunks()) {
                for (const auto& e : *c) {
                    all.push_back(&e);
                }
            }
            std::vector<const redis_hash::entry*> picked;
            auto& engine = redis_hash_detail::random_engine();
            if (*count < 0) {
                if (!all.empty()) {
                    std::uniform_int_distribution<std::size_t> pick(0, all.size() - 1);
                    const auto n = static_cast<std::size_t>(-*count);
                    picked.reserve(n);
                    for (std::size_t i = 0; i < n; ++i) {
                        picked.push_back(all[pick(engine)]);
                    }
                }
            } else if (static_cast<std::uint64_t>(*count) >= all.size()) {
                picked = std::move(all);
            } else {
                std::ranges::sample(all, std::back_inserter(picked),
                                    static_cast<std::ptrdiff_t>(*count), engine);
                std::ranges::shuffle(picked, engine);
            }
            std::vector<redis_reply> out;
            out.reserve(picked.size());
            for (const auto* e : picked) {
                if (with_values) {
                    out.push_back(redis_reply::array(
                        {redis_reply::bulk(e->first), redis_reply::bulk(e->second)}));
                } else {
                    out.push_back(redis_reply::bulk(e->first));
                }
            }
            return redis_reply::array(std::move(out));
        }
        default:
            return std::nullopt;
    }
}

/// `OBJECT ENCODING` of a hash: what Redis 7 would choose under its
/// compiled-in `hash-max-listpack-entries 512` / `hash-max-listpack-value
/// 64` (redis.conf's example says 128, but a server started without it, as
/// the reference images are, uses 512: the RDB goldens' 200-field hash is a
/// listpack on every version).
[[nodiscard]] inline auto redis_hash_encoding(const redis_hash& h) -> std::string {
    if (h.size() > 512) {
        return "hashtable";
    }
    bool small = true;
    h.for_each([&](const std::string& f, const std::string& v) {
        small = small && f.size() <= 64 && v.size() <= 64;
    });
    // Redis 7.4 keeps a small hash with field deadlines as a listpackex.
    if (small && h.deadlines() != nullptr) {
        return "listpackex";
    }
    return small ? "listpack" : "hashtable";
}

/// `HRANDFIELD ... WITHVALUES` for RESP2: the [field, value] pairs
/// flattened into one array, as Redis replies to a RESP2 client.
[[nodiscard]] inline auto redis_flatten_pairs(redis_reply r) -> redis_reply {
    if (r._kind != redis_reply_kind::array) {
        return r;
    }
    std::vector<redis_reply> flat;
    flat.reserve(r._elements.size() * 2);
    for (auto& e : r._elements) {
        if (e._kind == redis_reply_kind::array) {
            for (auto& x : e._elements) {
                flat.push_back(std::move(x));
            }
        } else {
            flat.push_back(std::move(e));
        }
    }
    return redis_reply::array(std::move(flat));
}

}  // namespace kythira
