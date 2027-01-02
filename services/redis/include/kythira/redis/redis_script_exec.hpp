// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file redis_script_exec.hpp
/// @brief Scripts on the shared command evaluator
///        (.kiro/specs/redis-general-data-types/ task 26, Requirement 28,
///        design Component 13).
///
/// - `redis_script_runner<Store>` answers one `redis.call`: it checks the
///   command against Redis's rules for scripts and the declared-key rule
///   (Requirement 28.2), brings its arguments into the normal form a front
///   end gives an `exec` record (relative TTLs made absolute, limits
///   appended), and runs it with the appliers `apply()` runs
///   (redis_exec_appliers.hpp) or the reads a data node answers
///   (redis_typed_read.hpp). `Store` is the interface the appliers take:
///   `find`, `put`, `put_entry`, `erase`. Nothing here reads a clock or a
///   random source, so the same calls on the same state give the same
///   replies on every replica.
/// - `redis_script_overlay<Store>` buffers a script's writes over a store
///   and commits them in key order when the run is over.
/// - `apply_redis_script` is what a store's `apply()` does with a `script`
///   record: a fresh sandbox (lua_sandbox.hpp) in replicated mode, the
///   record's limits, `redis.call` bound to a runner over an overlay.
///
/// What a script keeps when it fails. As in Redis, a script that raises an
/// error keeps the writes it made before the error: they are part of the
/// entry's deterministic outcome. A script stopped by its instruction
/// budget or allocation cap changes nothing, because a write a client could
/// never have seen acknowledged is better dropped than half-applied (Redis
/// cannot stop a script that has written at all; it waits for it).
///
/// Commands a script cannot call here, each answered with an error the
/// script sees: anything flagged `noscript`, commands that reach every
/// shard (`KEYS`, `SCAN`, `DBSIZE`, `RANDOMKEY`, `FLUSHALL`, ...), node-local
/// state (`INFO`, `CLIENT`, `COMMAND`, `SELECT`, ...), the member scans
/// (`HSCAN`, `SSCAN`), and the commands whose result is random (`SPOP`,
/// `SRANDMEMBER`, `HRANDFIELD`), since every replica must reach the same
/// result without a shared random source. Blocking commands behave as their
/// non-blocking forms, as in Redis.

#include <kythira/redis/redis_bitmap.hpp>
#include <kythira/redis/redis_blocking.hpp>
#include <kythira/redis/redis_command_ids.hpp>
#include <kythira/redis/redis_exec_appliers.hpp>
#include <kythira/redis/redis_format_level.hpp>
#include <kythira/redis/redis_hyperloglog.hpp>
#include <kythira/redis/redis_json_exec.hpp>
#include <kythira/redis/redis_lcs.hpp>
#include <kythira/redis/redis_sort.hpp>
#include <kythira/redis/redis_kv_commands.hpp>
#include <kythira/redis/redis_reply.hpp>
#include <kythira/redis/redis_server_identity.hpp>
#include <kythira/redis/redis_typed_read.hpp>
#include <kythira/redis/redis_geo.hpp>
#include <kythira/redis/redis_stream_exec.hpp>
#include <kythira/redis/redis_stream_group_exec.hpp>
#include <kythira/redis/redis_zset_exec.hpp>

#if defined(KYTHIRA_REDIS_SCRIPTING) && KYTHIRA_REDIS_SCRIPTING
#include <kythira/redis/lua_sandbox.hpp>
#endif

#include <openssl/evp.h>

#include <algorithm>
#include <cctype>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <limits>
#include <map>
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

/// Redis Cluster's refusal of a key the script did not declare.
inline constexpr std::string_view k_redis_script_undeclared_key =
    "ERR Script attempted to access a non local key in a cluster node script";
inline constexpr std::string_view k_redis_script_not_allowed =
    "ERR This Redis command is not allowed from script";
inline constexpr std::string_view k_redis_script_read_only =
    "ERR Write commands are not allowed from read-only scripts.";
inline constexpr std::string_view k_redis_script_unknown =
    "ERR Unknown Redis command called from script";
inline constexpr std::string_view k_redis_script_arity =
    "ERR Wrong number of args calling Redis command from script";
inline constexpr std::string_view k_redis_noscript =
    "NOSCRIPT No matching script. Please use EVAL.";

/// The default budgets of a script (design Component 13): fixed numbers,
/// carried in each `script` record so replicas never disagree on them.
inline constexpr std::uint64_t k_redis_script_instruction_budget = 500'000'000;
inline constexpr std::uint64_t k_redis_script_memory_cap = std::uint64_t{64} << 20;

/// The lower-case hex SHA-1 of a script body, as `SCRIPT LOAD` answers it.
[[nodiscard]] inline auto redis_script_sha1(std::string_view body) -> std::string {
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int len = 0;
    if (EVP_Digest(body.data(), body.size(), digest, &len, EVP_sha1(), nullptr) != 1) {
        return {};
    }
    static constexpr char k_hex[] = "0123456789abcdef";
    std::string out;
    out.reserve(len * 2);
    for (unsigned int i = 0; i < len; ++i) {
        out.push_back(k_hex[digest[i] >> 4U]);
        out.push_back(k_hex[digest[i] & 0x0FU]);
    }
    return out;
}

/// A script's `#!lua flags=...` line (Redis 7).
struct redis_script_shebang {
    bool _present = false;
    bool _no_writes = false;
    bool _allow_oom = false;
    bool _allow_stale = false;
    bool _no_cluster = false;
    bool _allow_cross_slot_keys = false;
    /// The body the interpreter compiles: the shebang line's text removed
    /// and its line break kept, so error line numbers match the source.
    std::string _body;
};

/// The shebang of `body`, or Redis's error for a malformed one.
[[nodiscard]] inline auto parse_redis_script_shebang(std::string_view body)
    -> std::variant<redis_script_shebang, std::string> {
    redis_script_shebang out;
    if (body.substr(0, 2) != "#!") {
        out._body = std::string(body);
        return out;
    }
    const auto eol = body.find('\n');
    if (eol == std::string_view::npos) {
        return std::string("ERR Invalid script shebang");
    }
    out._present = true;
    std::vector<std::string_view> parts;
    const auto line = body.substr(0, eol);
    for (std::size_t i = 0; i < line.size();) {
        while (i < line.size() && std::isspace(static_cast<unsigned char>(line[i])) != 0) {
            ++i;
        }
        const auto start = i;
        while (i < line.size() && std::isspace(static_cast<unsigned char>(line[i])) == 0) {
            ++i;
        }
        if (i > start) {
            parts.push_back(line.substr(start, i - start));
        }
    }
    if (parts.empty()) {
        return std::string("ERR Invalid engine in script shebang");
    }
    if (parts[0] != "#!lua") {
        return "ERR Unexpected engine in script shebang: " + std::string(parts[0].substr(2));
    }
    for (std::size_t j = 1; j < parts.size(); ++j) {
        if (parts[j].substr(0, 6) != "flags=") {
            return "ERR Unknown lua shebang option: " + std::string(parts[j]);
        }
        auto list = parts[j].substr(6);
        while (true) {
            const auto comma = list.find(',');
            const auto flag = list.substr(0, comma);
            if (flag == "no-writes") {
                out._no_writes = true;
            } else if (flag == "allow-oom") {
                out._allow_oom = true;
            } else if (flag == "allow-stale") {
                out._allow_stale = true;
            } else if (flag == "no-cluster") {
                out._no_cluster = true;
            } else if (flag == "allow-cross-slot-keys") {
                out._allow_cross_slot_keys = true;
            } else if (!flag.empty() || comma != std::string_view::npos) {
                return "ERR Unexpected flag in script shebang: " + std::string(flag);
            }
            if (comma == std::string_view::npos) {
                break;
            }
            list.remove_prefix(comma + 1);
        }
    }
    out._body = std::string(body.substr(eol));
    return out;
}

/// The flags a function declares (task 28), as `redis.register_function`
/// takes them; the same bits as `lua_function_flag`.
namespace redis_function_flag {
inline constexpr std::uint8_t no_writes = 1U << 0;
inline constexpr std::uint8_t allow_oom = 1U << 1;
inline constexpr std::uint8_t allow_stale = 1U << 2;
inline constexpr std::uint8_t no_cluster = 1U << 3;
inline constexpr std::uint8_t allow_cross_slot_keys = 1U << 4;
}  // namespace redis_function_flag

/// The flag names, in the order `FUNCTION LIST` reports them.
[[nodiscard]] inline auto redis_function_flag_names(std::uint8_t flags)
    -> std::vector<std::string> {
    std::vector<std::string> out;
    if ((flags & redis_function_flag::no_writes) != 0) {
        out.emplace_back("no-writes");
    }
    if ((flags & redis_function_flag::allow_oom) != 0) {
        out.emplace_back("allow-oom");
    }
    if ((flags & redis_function_flag::allow_stale) != 0) {
        out.emplace_back("allow-stale");
    }
    if ((flags & redis_function_flag::no_cluster) != 0) {
        out.emplace_back("no-cluster");
    }
    if ((flags & redis_function_flag::allow_cross_slot_keys) != 0) {
        out.emplace_back("allow-cross-slot-keys");
    }
    return out;
}

/// One function of a loaded library.
struct redis_function_info {
    std::string _name;
    std::uint8_t _flags = 0;
    auto operator==(const redis_function_info&) const -> bool = default;
};

/// A library as a front end indexes it: its code as loaded, the body the
/// interpreter runs, and its functions in registration order.
struct redis_function_library {
    std::string _name;
    std::string _code;
    std::string _body;
    std::vector<redis_function_info> _functions;
};

/// A function library's metadata line (task 28): `#!lua name=<library>`.
struct redis_function_library_header {
    std::string _name;
    /// The code the interpreter loads: the metadata line's text removed
    /// and its line break kept, as for a script's shebang.
    std::string _body;
};

/// The metadata of library `code`, or Redis's error for missing or
/// malformed metadata.
[[nodiscard]] inline auto parse_redis_function_library(std::string_view code)
    -> std::variant<redis_function_library_header, std::string> {
    if (code.substr(0, 2) != "#!") {
        return std::string("ERR Missing library metadata");
    }
    const auto eol = code.find('\n');
    if (eol == std::string_view::npos) {
        return std::string("ERR Invalid library metadata");
    }
    const auto line = code.substr(0, eol);
    std::vector<std::string_view> parts;
    for (std::size_t i = 0; i < line.size();) {
        while (i < line.size() && std::isspace(static_cast<unsigned char>(line[i])) != 0) {
            ++i;
        }
        const auto start = i;
        while (i < line.size() && std::isspace(static_cast<unsigned char>(line[i])) == 0) {
            ++i;
        }
        if (i > start) {
            parts.push_back(line.substr(start, i - start));
        }
    }
    if (parts.empty() || parts[0].size() <= 2) {
        return std::string("ERR Invalid library metadata");
    }
    if (parts[0] != "#!lua") {
        return "ERR Engine '" + std::string(parts[0].substr(2)) + "' not found";
    }
    redis_function_library_header out;
    bool named = false;
    for (std::size_t j = 1; j < parts.size(); ++j) {
        if (parts[j].substr(0, 5) != "name=") {
            return "ERR Invalid metadata value given: " + std::string(parts[j]);
        }
        if (named) {
            return std::string(
                "ERR Invalid metadata value, name argument was given multiple "
                "times");
        }
        named = true;
        out._name = std::string(parts[j].substr(5));
    }
    if (!named) {
        return std::string("ERR Library name was not given");
    }
    const bool valid =
        !out._name.empty() && std::all_of(out._name.begin(), out._name.end(), [](char c) {
            return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
                   c == '_';
        });
    if (!valid) {
        return std::string(
            "ERR Library names can only contain letters, numbers, or "
            "underscores(_) and must be at least one character long");
    }
    out._body = std::string(code.substr(eol));
    return out;
}

/// What one run of a script may do, beside its store.
struct redis_script_env {
    /// `KEYS`: the only keys `redis.call` may name.
    std::vector<std::string> _keys;
    /// The command time every call runs at.
    std::uint64_t _now_ms = 0;
    /// Requirement 5's immutable-value rule, and one bit per declared key
    /// (least significant first) set when that key is in a mutable prefix.
    bool _immutable_rule = false;
    std::vector<std::byte> _mutable_keys;
    std::uint64_t _max_value_bytes = std::numeric_limits<std::uint64_t>::max();
    std::uint64_t _max_collection_bytes = std::numeric_limits<std::uint64_t>::max();
    std::uint64_t _max_collection_elements = std::numeric_limits<std::uint64_t>::max();
    /// `EVAL_RO`, or a `no-writes` script: write commands are refused.
    bool _read_only = false;
};

/// The environment a `script` record runs in, at command time `t`.
[[nodiscard]] inline auto redis_script_env_of(const redis_kv_script_command& c, std::uint64_t t)
    -> redis_script_env {
    redis_script_env env;
    env._keys = c._keys;
    env._now_ms = t;
    env._immutable_rule = (c._policy & redis_kv_exec_policy::immutable_rule) != 0;
    env._mutable_keys = c._mutable_keys;
    env._max_value_bytes = c._max_value_bytes;
    env._max_collection_bytes = c._max_collection_bytes;
    env._max_collection_elements = c._max_collection_elements;
    return env;
}

/// A store with a script's writes on top, committed only when asked.
template<typename Store> class redis_script_overlay {
public:
    using entry_handle = decltype(std::declval<Store&>().find(std::declval<const std::string&>()));

    explicit redis_script_overlay(Store& store) : _store(store) {}

    [[nodiscard]] auto find(const std::string& key) -> entry_handle {
        if (auto it = _mine.find(key); it != _mine.end()) {
            return it->second;
        }
        return _store.find(key);
    }
    auto put(const std::string& key, std::vector<std::byte> value, std::uint64_t expire_at_ms)
        -> void {
        auto e = std::make_shared<std::remove_const_t<typename entry_handle::element_type>>();
        e->_value = std::move(value);
        e->_expire_at_ms = expire_at_ms;
        _mine.insert_or_assign(key, std::move(e));
    }
    auto put_entry(const std::string& key, entry_handle e) -> void {
        _mine.insert_or_assign(key, std::move(e));
    }
    auto erase(const std::string& key) -> bool {
        if (!find(key)) {
            return false;
        }
        _mine.insert_or_assign(key, nullptr);
        return true;
    }
    /// The store's format level, where it has one.
    [[nodiscard]] auto format_level() const noexcept -> std::uint16_t
    requires requires(const Store& s) { s.format_level(); }
    {
        return _store.format_level();
    }

    /// Each key the script changed (null: deleted), in key order.
    [[nodiscard]] auto writes() const -> const std::map<std::string, entry_handle>& {
        return _mine;
    }

    /// Writes every buffered change to the store, in key order.
    auto commit() -> void {
        for (auto& [key, entry] : _mine) {
            if (entry) {
                _store.put_entry(key, std::move(entry));
            } else {
                (void)_store.erase(key);
            }
        }
        _mine.clear();
    }

private:
    Store& _store;
    std::map<std::string, entry_handle> _mine;
};

/// A store of a few entries read beforehand: what a read-only script runs
/// against on a front end, which reads each declared key once at the
/// connection's consistency.
template<typename Entry> class redis_script_snapshot {
public:
    using entry_handle = std::shared_ptr<const Entry>;

    auto add(const std::string& key, entry_handle e) -> void { _keys.insert_or_assign(key, e); }
    [[nodiscard]] auto find(const std::string& key) const -> entry_handle {
        auto it = _keys.find(key);
        return it == _keys.end() ? nullptr : it->second;
    }
    auto put(const std::string& key, std::vector<std::byte> value, std::uint64_t expire_at_ms)
        -> void {
        auto e = std::make_shared<Entry>();
        e->_value = std::move(value);
        e->_expire_at_ms = expire_at_ms;
        _keys.insert_or_assign(key, std::move(e));
    }
    auto put_entry(const std::string& key, entry_handle e) -> void {
        _keys.insert_or_assign(key, std::move(e));
    }
    auto erase(const std::string& key) -> bool { return _keys.erase(key) != 0; }

private:
    std::map<std::string, entry_handle> _keys;
};

/// The mutable-key bitmap of a record from one `0`/`1` per key.
[[nodiscard]] inline auto redis_mutable_bitmap(std::string_view bits) -> std::vector<std::byte> {
    std::vector<std::byte> out;
    if (bits.find('1') == std::string_view::npos) {
        return out;
    }
    out.assign((bits.size() + 7) / 8, std::byte{0});
    for (std::size_t i = 0; i < bits.size(); ++i) {
        if (bits[i] == '1') {
            out[i / 8] |= static_cast<std::byte>(1U << (i % 8));
        }
    }
    return out;
}

namespace redis_script_detail {

[[nodiscard]] inline auto upper(std::string_view v) -> std::string {
    std::string out(v);
    for (auto& c : out) {
        c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    }
    return out;
}

[[nodiscard]] inline auto lower(std::string_view v) -> std::string {
    std::string out(v);
    for (auto& c : out) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return out;
}

[[nodiscard]] inline auto not_integer() -> redis_reply {
    return redis_reply::error("ERR value is not an integer or out of range");
}

[[nodiscard]] inline auto syntax() -> redis_reply {
    return redis_reply::error("ERR syntax error");
}

/// A positive expiry in `unit_ms` units as an absolute ms deadline from
/// `now` (the front end's rule, redis_front_end_impl.hpp).
[[nodiscard]] inline auto absolute_deadline(std::string_view text, std::uint64_t unit_ms,
                                            bool absolute, std::uint64_t now)
    -> std::optional<std::uint64_t> {
    const auto v = redis_string_detail::parse_int64(text);
    if (!v || *v <= 0) {
        return std::nullopt;
    }
    const auto u = static_cast<std::uint64_t>(*v);
    if (u > std::numeric_limits<std::uint64_t>::max() / unit_ms / 2) {
        return std::nullopt;
    }
    const auto ms = u * unit_ms;
    if (absolute) {
        return ms;
    }
    if (ms > std::numeric_limits<std::uint64_t>::max() / 2 - now) {
        return std::nullopt;
    }
    return now + ms;
}

/// The keys `argv` names, by the registry's key specification and the
/// movable-key commands' `numkeys`.
[[nodiscard]] inline auto command_keys(const redis_command_info& info,
                                       std::span<const std::string> argv)
    -> std::vector<std::string> {
    std::vector<std::string> out;
    const auto id = static_cast<redis_command_id>(info.id);
    const auto numkeys_at = [&](std::size_t at) {
        if (argv.size() <= at) {
            return;
        }
        const auto n = redis_string_detail::parse_u64(argv[at]);
        for (std::size_t i = at + 1; n && i <= at + *n && i < argv.size(); ++i) {
            out.push_back(argv[i]);
        }
    };
    switch (id) {
        case redis_command_id::lmpop:
        case redis_command_id::sintercard:
        case redis_command_id::zmpop:
        case redis_command_id::zunion:
        case redis_command_id::zinter:
        case redis_command_id::zdiff:
        case redis_command_id::zintercard:
            numkeys_at(1);
            return out;
        case redis_command_id::zunionstore:
        case redis_command_id::zinterstore:
        case redis_command_id::zdiffstore:
            if (argv.size() > 1) {
                out.push_back(argv[1]);
            }
            numkeys_at(2);
            return out;
        case redis_command_id::blmpop:
        case redis_command_id::bzmpop:
            numkeys_at(2);
            return out;
        case redis_command_id::georadius:
        case redis_command_id::georadiusbymember:
            if (argv.size() > 1) {
                out.push_back(argv[1]);
            }
            if (const auto at = redis_geo::radius_store_key(argv)) {
                out.push_back(argv[*at]);
            }
            return out;
        default:
            break;
    }
    if (info.first_key <= 0) {
        return out;
    }
    const auto argc = static_cast<std::int64_t>(argv.size());
    std::int64_t last = info.last_key < 0 ? argc + info.last_key : info.last_key;
    last = std::min(last, argc - 1);
    const std::int64_t step = info.step <= 0 ? 1 : info.step;
    for (auto i = std::int64_t{info.first_key}; i <= last; i += step) {
        out.push_back(argv[static_cast<std::size_t>(i)]);
    }
    return out;
}

/// A reply that means "nothing there" to a blocking command's attempt.
[[nodiscard]] inline auto is_empty_reply(const redis_reply& r) -> bool {
    return r._kind == redis_reply_kind::null || r._kind == redis_reply_kind::null_array ||
           (r._kind == redis_reply_kind::array && r._elements.empty());
}

}  // namespace redis_script_detail

/// Answers a script's `redis.call`s against `Store` (see the file comment).
template<typename Store> class redis_script_runner {
public:
    redis_script_runner(Store& store, const redis_script_env& env) : _store(store), _env(env) {}

    /// The reply to one `redis.call(argv...)`. Never throws for a bad
    /// command; an exception from the store itself propagates.
    auto call(std::span<const std::string> argv) -> redis_reply {
        using namespace redis_script_detail;
        if (argv.empty()) {
            return redis_reply::error(
                "ERR Please specify at least one argument for this redis "
                "lib call");
        }
        const auto name = upper(argv[0]);
        const auto* info = find_redis_command(name);
        if (info == nullptr || info->status != redis_command_status::shipped) {
            return redis_reply::error(std::string(k_redis_script_unknown));
        }
        const auto argc = static_cast<std::int64_t>(argv.size());
        if ((info->arity > 0 && argc != info->arity) || (info->arity < 0 && argc < -info->arity)) {
            return redis_reply::error(std::string(k_redis_script_arity));
        }
        if ((info->flags & redis_command_flag::noscript) != 0) {
            return redis_reply::error(std::string(k_redis_script_not_allowed));
        }
        if (_env._read_only && (info->flags & redis_command_flag::write) != 0) {
            return redis_reply::error(std::string(k_redis_script_read_only));
        }
        for (const auto& key : command_keys(*info, argv)) {
            if (declared_index(key) == std::nullopt) {
                return redis_reply::error(std::string(k_redis_script_undeclared_key));
            }
        }
        return dispatch(*info, argv);
    }

private:
    [[nodiscard]] auto declared_index(const std::string& key) const -> std::optional<std::size_t> {
        for (std::size_t i = 0; i < _env._keys.size(); ++i) {
            if (_env._keys[i] == key) {
                return i;
            }
        }
        return std::nullopt;
    }

    [[nodiscard]] auto key_is_mutable(const std::string& key) const -> bool {
        const auto i = declared_index(key);
        if (!i || *i / 8 >= _env._mutable_keys.size()) {
            return false;
        }
        return (static_cast<unsigned>(_env._mutable_keys[*i / 8]) >> (*i % 8)) & 1U;
    }

    [[nodiscard]] auto now() const -> std::uint64_t { return _env._now_ms; }

    [[nodiscard]] auto max_value() const -> std::string {
        return std::to_string(_env._max_value_bytes);
    }
    [[nodiscard]] auto max_bytes() const -> std::string {
        return std::to_string(_env._max_collection_bytes);
    }
    [[nodiscard]] auto max_count() const -> std::string {
        return std::to_string(_env._max_collection_elements);
    }

    [[nodiscard]] auto oversize(std::size_t n) const -> std::optional<redis_reply> {
        if (n > _env._max_value_bytes) {
            return redis_reply::error("ERR value exceeds the configured maximum of " +
                                      std::to_string(_env._max_value_bytes) + " bytes");
        }
        return std::nullopt;
    }

    /// One `exec` record against the store, as `apply()` runs it.
    auto exec(redis_command_id id, std::vector<std::string> args) -> redis_reply {
        const auto keys = redis_exec_keys(id, args);
        std::string bits;
        for (const auto& k : keys) {
            bits += key_is_mutable(k) ? '1' : '0';
        }
        const auto record = make_redis_exec_record(keys.empty() ? std::string{} : keys.front(),
                                                   static_cast<std::uint16_t>(id), std::move(args),
                                                   now(), _env._immutable_rule, bits);
        auto reply = apply_redis_exec(_store, record, now());
        if (!reply) {
            return redis_reply::error(std::string(k_redis_script_unknown));
        }
        return std::move(*reply);
    }

    /// One read of `key`, as a data node answers it.
    auto read(redis_command_id id, const std::string& key, std::span<const std::string> args)
        -> redis_reply {
        auto entry = _store.find(key);
        auto reply = evaluate_redis_read(entry.get(), id, args, now());
        if (!reply) {
            return redis_reply::error(std::string(k_redis_script_unknown));
        }
        return std::move(*reply);
    }

    [[nodiscard]] auto live(const auto& e) const -> bool {
        return e && (e->_expire_at_ms == 0 || e->_expire_at_ms > now());
    }

    auto dispatch(const redis_command_info& info, std::span<const std::string> a) -> redis_reply {
        using namespace redis_script_detail;
        using redis_string_detail::parse_int64;
        const auto id = static_cast<redis_command_id>(info.id);
        const std::string name(info.name);
        switch (info.path) {
            case redis_command_path::local:
                if (id == redis_command_id::ping) {
                    return a.size() == 1 ? redis_reply::simple("PONG") : redis_reply::bulk(a[1]);
                }
                if (id == redis_command_id::echo) {
                    return redis_reply::bulk(a[1]);
                }
                return redis_reply::error(std::string(k_redis_script_not_allowed));
            case redis_command_path::fan_out:
                // JSON.MGET reads declared keys, as MGET does.
                if (info.group == "json") {
                    break;
                }
                return redis_reply::error(std::string(k_redis_script_not_allowed));
            case redis_command_path::admin:
                return redis_reply::error(std::string(k_redis_script_not_allowed));
            default:
                break;
        }
        // XREAD and XREADGROUP block only with BLOCK, and answer as without
        // it here.
        if ((info.flags & redis_command_flag::blocking) != 0 && id != redis_command_id::xread &&
            id != redis_command_id::xreadgroup) {
            return blocking(id, a);
        }
        switch (id) {
            case redis_command_id::spop:
            case redis_command_id::srandmember:
            case redis_command_id::hrandfield:
                return redis_reply::error("ERR " + name +
                                          " is not allowed in a script: its result is random, "
                                          "and every replica must reach the same one");
            case redis_command_id::hscan:
            case redis_command_id::sscan:
            case redis_command_id::memory:
                return redis_reply::error(std::string(k_redis_script_not_allowed));
            default:
                break;
        }
        if (auto r = below_level(info)) {
            return std::move(*r);
        }
        if (auto r = stream(info, a)) {
            return std::move(*r);
        }
        if (auto r = json(info, a)) {
            return std::move(*r);
        }
        if (auto r = zset(info, a)) {
            return std::move(*r);
        }
        if (auto r = geo(info, a)) {
            return std::move(*r);
        }
        if (auto r = bits(info, a)) {
            return std::move(*r);
        }
        if (auto r = hll(info, a)) {
            return std::move(*r);
        }
        if (auto r = sort(info, a)) {
            return std::move(*r);
        }
        if (auto r = string_write(id, name, a)) {
            return std::move(*r);
        }
        if (auto r = multi_key(id, a)) {
            return std::move(*r);
        }
        if (auto r = collection_write(id, a)) {
            return std::move(*r);
        }
        return key_read(info, a);
    }

    /// `BLPOP` and friends: each attempt once, never waiting.
    auto blocking(redis_command_id id, std::span<const std::string> a) -> redis_reply {
        const std::vector<std::string> argv(a.begin(), a.end());
        auto parsed = redis_blocking::parse(id, argv);
        if (auto* error = std::get_if<std::string>(&parsed)) {
            return redis_reply::error(std::move(*error));
        }
        const auto& request = std::get<redis_blocking::request>(parsed);
        for (const auto& attempt : request._attempts) {
            const auto* info = find_redis_command(redis_script_detail::upper(attempt[0]));
            if (info == nullptr) {
                return redis_reply::error(std::string(k_redis_script_unknown));
            }
            auto reply = dispatch(*info, attempt);
            if (reply.is_error()) {
                return reply;
            }
            if (redis_script_detail::is_empty_reply(reply)) {
                continue;
            }
            if (request._splice && reply._kind == redis_reply_kind::array) {
                // [member, score] becomes [key, member, score].
                std::vector<redis_reply> out{redis_reply::bulk(attempt[1])};
                for (auto& e : reply._elements) {
                    out.push_back(std::move(e));
                }
                return redis_reply::array(std::move(out));
            }
            if (request._wrap_key) {
                return redis_reply::array({redis_reply::bulk(attempt[1]), std::move(reply)});
            }
            return reply;
        }
        return request._null_array ? redis_reply::null_array() : redis_reply::null();
    }

    auto string_write(redis_command_id id, const std::string& name, std::span<const std::string> a)
        -> std::optional<redis_reply> {
        using namespace redis_script_detail;
        using redis_string_detail::parse_int64;
        const auto& key = a[1];
        const auto bad_expire = [&] {
            return redis_reply::error("ERR invalid expire time in '" + lower(name) + "' command");
        };
        switch (id) {
            case redis_command_id::set: {
                bool nx = false;
                bool xx = false;
                bool get = false;
                bool keepttl = false;
                bool expiry_given = false;
                std::optional<std::uint64_t> pxat;
                for (std::size_t i = 3; i < a.size(); ++i) {
                    const auto opt = upper(a[i]);
                    if (opt == "NX" && !xx) {
                        nx = true;
                    } else if (opt == "XX" && !nx) {
                        xx = true;
                    } else if (opt == "GET") {
                        get = true;
                    } else if (opt == "KEEPTTL" && !expiry_given) {
                        keepttl = true;
                    } else if ((opt == "EX" || opt == "PX" || opt == "EXAT" || opt == "PXAT") &&
                               !keepttl && !expiry_given && i + 1 < a.size()) {
                        expiry_given = true;
                        const bool seconds = opt == "EX" || opt == "EXAT";
                        const bool absolute = opt == "EXAT" || opt == "PXAT";
                        pxat = absolute_deadline(a[++i], seconds ? 1000 : 1, absolute, now());
                        if (!pxat) {
                            return bad_expire();
                        }
                    } else {
                        return syntax();
                    }
                }
                if (auto e = oversize(a[2].size())) {
                    return e;
                }
                std::vector<std::string> args{key, a[2]};
                if (nx) {
                    args.emplace_back("NX");
                }
                if (xx) {
                    args.emplace_back("XX");
                }
                if (get) {
                    args.emplace_back("GET");
                }
                if (pxat) {
                    args.emplace_back("PXAT");
                    args.push_back(std::to_string(*pxat));
                } else if (keepttl) {
                    args.emplace_back("KEEPTTL");
                }
                return exec(redis_command_id::set, std::move(args));
            }
            case redis_command_id::setnx:
                if (auto e = oversize(a[2].size())) {
                    return e;
                }
                return exec(redis_command_id::setnx, {key, a[2]});
            case redis_command_id::getset:
                if (auto e = oversize(a[2].size())) {
                    return e;
                }
                return exec(redis_command_id::set, {key, a[2], "GET"});
            case redis_command_id::setex:
            case redis_command_id::psetex: {
                const auto pxat =
                    absolute_deadline(a[2], id == redis_command_id::setex ? 1000 : 1, false, now());
                if (!pxat) {
                    return bad_expire();
                }
                if (auto e = oversize(a[3].size())) {
                    return e;
                }
                return exec(redis_command_id::set, {key, a[3], "PXAT", std::to_string(*pxat)});
            }
            case redis_command_id::incr:
            case redis_command_id::decr:
            case redis_command_id::incrby:
            case redis_command_id::decrby: {
                std::int64_t delta = id == redis_command_id::decr ? -1 : 1;
                if (id == redis_command_id::incrby || id == redis_command_id::decrby) {
                    const auto v = parse_int64(a[2]);
                    if (!v) {
                        return not_integer();
                    }
                    if (id == redis_command_id::decrby) {
                        if (*v == std::numeric_limits<std::int64_t>::min()) {
                            return redis_reply::error("ERR decrement would overflow");
                        }
                        delta = -*v;
                    } else {
                        delta = *v;
                    }
                }
                return exec(redis_command_id::incrby, {key, std::to_string(delta)});
            }
            case redis_command_id::incrbyfloat: {
                const auto incr = parse_redis_float128(a[2]);
                if (!incr || !is_finite_redis_float128(*incr)) {
                    return redis_reply::error(incr ? "ERR increment would produce NaN or Infinity"
                                                   : "ERR value is not a valid float");
                }
                return exec(redis_command_id::incrbyfloat, {key, a[2]});
            }
            case redis_command_id::getdel:
                return exec(redis_command_id::getdel, {key});
            case redis_command_id::getex: {
                std::vector<std::string> args{key};
                if (a.size() >= 3) {
                    const auto opt = upper(a[2]);
                    if (opt == "PERSIST" && a.size() == 3) {
                        args.emplace_back("PERSIST");
                    } else if ((opt == "EX" || opt == "PX" || opt == "EXAT" || opt == "PXAT") &&
                               a.size() == 4) {
                        const bool seconds = opt == "EX" || opt == "EXAT";
                        const bool absolute = opt == "EXAT" || opt == "PXAT";
                        const auto pxat =
                            absolute_deadline(a[3], seconds ? 1000 : 1, absolute, now());
                        if (!pxat) {
                            return bad_expire();
                        }
                        args.emplace_back("PXAT");
                        args.push_back(std::to_string(*pxat));
                    } else {
                        return syntax();
                    }
                }
                return exec(redis_command_id::getex, std::move(args));
            }
            case redis_command_id::append:
                if (auto e = oversize(a[2].size())) {
                    return e;
                }
                return exec(redis_command_id::append, {key, a[2], max_value()});
            case redis_command_id::expire:
            case redis_command_id::pexpire:
            case redis_command_id::expireat:
            case redis_command_id::pexpireat: {
                unsigned flags = 0;
                std::vector<std::string> names;
                for (std::size_t i = 3; i < a.size(); ++i) {
                    const auto f = redis_expiry_detail::parse_expire_flag(a[i]);
                    if (!f) {
                        return redis_reply::error("ERR Unsupported option " + a[i]);
                    }
                    flags |= *f;
                    names.push_back(upper(a[i]));
                }
                if (const auto conflict = redis_expiry_detail::expire_flags_conflict(flags);
                    !conflict.empty()) {
                    return redis_reply::error(std::string(conflict));
                }
                const auto v = parse_int64(a[2]);
                if (!v) {
                    return not_integer();
                }
                constexpr auto k_max = std::numeric_limits<std::int64_t>::max();
                constexpr auto k_min = std::numeric_limits<std::int64_t>::min();
                auto when = *v;
                if (id == redis_command_id::expire || id == redis_command_id::expireat) {
                    if (when > k_max / 1000 || when < k_min / 1000) {
                        return bad_expire();
                    }
                    when *= 1000;
                }
                if (id == redis_command_id::expire || id == redis_command_id::pexpire) {
                    const auto t = static_cast<std::int64_t>(now());
                    if (when > k_max - t) {
                        return bad_expire();
                    }
                    when += t;
                }
                std::vector<std::string> args{key, std::to_string(when)};
                args.insert(args.end(), names.begin(), names.end());
                return exec(redis_command_id::pexpireat, std::move(args));
            }
            case redis_command_id::persist:
                return exec(redis_command_id::persist, {key});
            case redis_command_id::setrange: {
                const auto offset = parse_int64(a[2]);
                if (!offset) {
                    return not_integer();
                }
                if (*offset < 0) {
                    return redis_reply::error("ERR offset is out of range");
                }
                if (static_cast<std::uint64_t>(*offset) + a[3].size() >
                    std::min<std::uint64_t>(_env._max_value_bytes, k_redis_max_string_bytes)) {
                    return redis_reply::error(std::string(redis_string_detail::k_too_big));
                }
                return exec(redis_command_id::setrange,
                            {key, std::to_string(*offset), a[3], max_value()});
            }
            default:
                return std::nullopt;
        }
    }

    auto multi_key(redis_command_id id, std::span<const std::string> a)
        -> std::optional<redis_reply> {
        using namespace redis_script_detail;
        switch (id) {
            case redis_command_id::del:
            case redis_command_id::unlink:
                return exec(id, std::vector<std::string>(a.begin() + 1, a.end()));
            case redis_command_id::rename:
            case redis_command_id::renamenx:
                return exec(id, {a[1], a[2]});
            case redis_command_id::copy: {
                std::vector<std::string> args{a[1], a[2]};
                bool replace = false;
                for (std::size_t i = 3; i < a.size(); ++i) {
                    const auto opt = upper(a[i]);
                    if (opt == "REPLACE") {
                        replace = true;
                    } else if (opt == "DB" && i + 1 < a.size()) {
                        const auto db = redis_string_detail::parse_int64(a[++i]);
                        if (!db) {
                            return not_integer();
                        }
                        if (*db != 0) {
                            return redis_reply::error("ERR DB index is out of range");
                        }
                    } else {
                        return syntax();
                    }
                }
                if (replace) {
                    args.emplace_back("REPLACE");
                }
                return exec(id, std::move(args));
            }
            case redis_command_id::msetnx: {
                if (a.size() % 2 == 0) {
                    return redis_reply::error("ERR wrong number of arguments for 'msetnx' command");
                }
                for (std::size_t i = 2; i < a.size(); i += 2) {
                    if (auto e = oversize(a[i].size())) {
                        return e;
                    }
                }
                return exec(id, std::vector<std::string>(a.begin() + 1, a.end()));
            }
            case redis_command_id::mset: {
                if (a.size() % 2 == 0) {
                    return redis_reply::error("ERR wrong number of arguments for 'mset' command");
                }
                for (std::size_t i = 2; i < a.size(); i += 2) {
                    if (auto e = oversize(a[i].size())) {
                        return e;
                    }
                }
                if (_env._immutable_rule) {
                    for (std::size_t i = 1; i < a.size(); i += 2) {
                        if (key_is_mutable(a[i])) {
                            continue;
                        }
                        auto e = _store.find(a[i]);
                        if (live(e) && (redis_entry_type(*e) != redis_value_type::string ||
                                        !redis_string_detail::same_bytes(e->_value, a[i + 1]))) {
                            return redis_reply::error("ERR value conflict for an existing key");
                        }
                    }
                }
                for (std::size_t i = 1; i < a.size(); i += 2) {
                    _store.put(a[i], redis_string_detail::to_bytes(a[i + 1]), 0);
                }
                return redis_reply::simple("OK");
            }
            case redis_command_id::mget: {
                std::vector<redis_reply> out;
                for (std::size_t i = 1; i < a.size(); ++i) {
                    auto e = _store.find(a[i]);
                    if (live(e) && redis_entry_type(*e) == redis_value_type::string) {
                        out.push_back(redis_reply::bulk(redis_string_detail::to_string(e->_value)));
                    } else {
                        out.push_back(redis_reply::null());
                    }
                }
                return redis_reply::array(std::move(out));
            }
            case redis_command_id::lmove:
            case redis_command_id::rpoplpush: {
                std::string from = "RIGHT";
                std::string to = "LEFT";
                if (id == redis_command_id::lmove) {
                    from = upper(a[3]);
                    to = upper(a[4]);
                    if ((from != "LEFT" && from != "RIGHT") || (to != "LEFT" && to != "RIGHT")) {
                        return syntax();
                    }
                }
                return exec(redis_command_id::lmove,
                            {a[1], a[2], from, to, max_bytes(), max_count()});
            }
            case redis_command_id::lmpop: {
                const auto n = redis_string_detail::parse_int64(a[1]);
                if (!n) {
                    return not_integer();
                }
                if (*n <= 0) {
                    return redis_reply::error("ERR numkeys should be greater than 0");
                }
                const auto numkeys = static_cast<std::size_t>(*n);
                if (a.size() < numkeys + 3) {
                    return syntax();
                }
                const auto dir = upper(a[numkeys + 2]);
                if (dir != "LEFT" && dir != "RIGHT") {
                    return syntax();
                }
                std::string count = "1";
                if (a.size() == numkeys + 5 && upper(a[numkeys + 3]) == "COUNT") {
                    const auto c = redis_string_detail::parse_int64(a[numkeys + 4]);
                    if (!c || *c <= 0) {
                        return redis_reply::error("ERR count should be greater than 0");
                    }
                    count = a[numkeys + 4];
                } else if (a.size() != numkeys + 3) {
                    return syntax();
                }
                std::vector<std::string> args{a[1]};
                args.insert(args.end(), a.begin() + 2,
                            a.begin() + 2 + static_cast<std::ptrdiff_t>(numkeys));
                args.push_back(dir);
                args.push_back(count);
                return exec(id, std::move(args));
            }
            case redis_command_id::smove:
                return exec(id, {a[1], a[2], max_bytes(), max_count(), a[3]});
            case redis_command_id::sinterstore:
            case redis_command_id::sunionstore:
            case redis_command_id::sdiffstore: {
                std::vector<std::string> args{a[1], max_bytes(), max_count()};
                args.insert(args.end(), a.begin() + 2, a.end());
                return exec(id, std::move(args));
            }
            case redis_command_id::sinter:
            case redis_command_id::sunion:
            case redis_command_id::sdiff:
            case redis_command_id::sintercard:
                return set_algebra(id, a);
            default:
                return std::nullopt;
        }
    }

    auto set_algebra(redis_command_id id, std::span<const std::string> a) -> redis_reply {
        std::size_t first = 1;
        std::size_t last = a.size();
        std::size_t limit = 0;
        if (id == redis_command_id::sintercard) {
            const auto n = redis_string_detail::parse_int64(a[1]);
            if (!n || *n <= 0) {
                return redis_reply::error("ERR numkeys should be greater than 0");
            }
            if (static_cast<std::uint64_t>(*n) > a.size() - 2) {
                return redis_reply::error(
                    "ERR Number of keys can't be greater than number of args");
            }
            first = 2;
            last = 2 + static_cast<std::size_t>(*n);
            for (std::size_t i = last; i < a.size(); i += 2) {
                if (redis_script_detail::upper(a[i]) != "LIMIT" || i + 1 >= a.size()) {
                    return redis_script_detail::syntax();
                }
                const auto v = redis_string_detail::parse_int64(a[i + 1]);
                if (!v) {
                    return redis_script_detail::not_integer();
                }
                if (*v < 0) {
                    return redis_reply::error("ERR LIMIT can't be negative");
                }
                limit = static_cast<std::size_t>(*v);
            }
        }
        std::vector<decltype(_store.find(std::string{}))> held;
        std::vector<const redis_set*> views;
        for (std::size_t i = first; i < last; ++i) {
            auto e = _store.find(a[i]);
            if (!live(e)) {
                views.push_back(nullptr);
                continue;
            }
            if (redis_entry_type(*e) != redis_value_type::set) {
                return redis_reply::error(std::string(k_redis_wrongtype));
            }
            views.push_back(e->_set.get());
            held.push_back(std::move(e));
        }
        auto result = redis_set_detail::combine(id, views, limit);
        if (id == redis_command_id::sintercard) {
            return redis_reply::integer(static_cast<std::int64_t>(result.size()));
        }
        std::vector<redis_reply> out;
        out.reserve(result.size());
        for (auto& m : result) {
            out.push_back(redis_reply::bulk(std::move(m)));
        }
        return redis_reply::set(std::move(out));
    }

    /// Sorted sets (task 37): writes built as the gateway builds them,
    /// reads evaluated on this group's entries, replies flattened to the
    /// RESP2 form a script sees from Redis (`ZMPOP` nests in both).
    /// `nullopt` for a command of another group.
    auto zset(const redis_command_info& info, std::span<const std::string> a)
        -> std::optional<redis_reply> {
        using namespace redis_zset_detail;
        if (info.group != "sortedset") {
            return std::nullopt;
        }
        const auto id = static_cast<redis_command_id>(info.id);
        const auto flat = [&](redis_reply r) {
            return id == redis_command_id::zmpop ? r : redis_flatten_pairs(std::move(r));
        };
        std::string lower(info.name);
        std::ranges::transform(lower, lower.begin(), [](unsigned char ch) {
            return static_cast<char>(std::tolower(ch));
        });
        if (is_zset_write(id) || is_zset_multi_key_write(id)) {
            auto built =
                is_zset_write(id)
                    ? write_args(id, a, _env._max_collection_bytes, _env._max_collection_elements)
                    : multi_key_write_args(id, a, lower, _env._max_collection_bytes,
                                           _env._max_collection_elements);
            if (auto* refusal = std::get_if<redis_reply>(&built)) {
                return std::move(*refusal);
            }
            return flat(exec(id, std::get<std::vector<std::string>>(std::move(built))));
        }
        switch (id) {
            case redis_command_id::zunion:
            case redis_command_id::zinter:
            case redis_command_id::zdiff:
            case redis_command_id::zintercard: {
                auto parsed = parse_combine(id, a.subspan(1), lower);
                if (auto* refusal = std::get_if<redis_reply>(&parsed)) {
                    return std::move(*refusal);
                }
                const auto& q = std::get<combine_query>(parsed);
                std::vector<decltype(_store.find(std::string{}))> held;
                std::vector<zset_operand> src;
                for (std::size_t k = 0; k < q._keys.size(); ++k) {
                    auto e = _store.find(q._keys[k]);
                    zset_operand o;
                    o._weight = q._weights[k];
                    if (live(e)) {
                        const auto type = redis_entry_type(*e);
                        if (type == redis_value_type::zset) {
                            o._zset = e->_zset.get();
                        } else if (type == redis_value_type::set) {
                            o._set = e->_set.get();
                        } else {
                            return redis_reply::error(std::string(k_redis_wrongtype));
                        }
                    }
                    held.push_back(std::move(e));
                    src.push_back(o);
                }
                return flat(
                    combine_reply(q, id, zset_combine(q._op, std::move(src), q._how, q._limit)));
            }
            case redis_command_id::zrandmember:
                return redis_reply::error(
                    "ERR ZRANDMEMBER is not allowed in a script: its result "
                    "is random, and every replica must reach the same one");
            case redis_command_id::zscan:
                return redis_reply::error(std::string(k_redis_script_not_allowed));
            default:
                break;
        }
        if (is_zset_read(id)) {
            const std::vector<std::string> args(a.begin() + 2, a.end());
            auto parsed = parse_zset_read(id, args);
            if (auto* refusal = std::get_if<redis_reply>(&parsed)) {
                return std::move(*refusal);
            }
            return flat(read(id, a[1], args));
        }
        return redis_reply::error(std::string(k_redis_script_not_allowed));
    }

    /// The format refusal for a command whose values this group's level
    /// cannot hold yet: a sorted set or geo command below level 8, a
    /// stream command below 9, a consumer-group command below 10, a bit
    /// command below 11. A
    /// script record only needs level 5, so
    /// without this a script could write a value an older replica of the
    /// same group cannot apply or snapshot. Every replica of a group
    /// shares its level, so they all refuse alike.
    auto below_level(const redis_command_info& info) -> std::optional<redis_reply> {
        if constexpr (requires { _store.format_level(); }) {
            const auto needs =
                redis_command_needs_hash_ttl_level(info.id)        ? k_redis_hash_ttl_level
                : redis_command_needs_bits_level(info.id)          ? k_redis_bits_level
                : redis_command_needs_stream_group_level(info.id)  ? k_redis_stream_group_level
                : info.group == "json"                             ? k_redis_json_level
                : redis_command_needs_probabilistic_level(info.id) ? k_redis_probabilistic_level
                : info.group == "stream"                           ? k_redis_stream_level
                : info.group == "sortedset" || info.group == "geo" ? k_redis_zset_level
                                                                   : std::uint16_t{0};
            if (needs != 0 && _store.format_level() < needs) {
                return redis_reply::error(std::string(k_redis_format_gate_error));
            }
        }
        return std::nullopt;
    }

    /// Streams (task 39): the writes as the front end's normal form, with
    /// `*` IDs from the record's command time like every replica's, and
    /// the reads on this group's entries. `nullopt` for a command of
    /// another group.
    auto stream(const redis_command_info& info, std::span<const std::string> a)
        -> std::optional<redis_reply> {
        using namespace redis_stream_detail;
        if (info.group != "stream") {
            return std::nullopt;
        }
        const auto id = static_cast<redis_command_id>(info.id);
        if (is_stream_write(id)) {
            auto built =
                write_args(id, a, _env._max_collection_bytes, _env._max_collection_elements);
            if (auto* refusal = std::get_if<redis_reply>(&built)) {
                return std::move(*refusal);
            }
            return exec(id, std::get<std::vector<std::string>>(std::move(built)));
        }
        if (id == redis_command_id::xread) {
            return xread(a);
        }
        // Consumer groups (task 40): the same records the front end
        // builds. A script never blocks, so XREADGROUP's BLOCK is ignored.
        if (redis_stream_group_detail::is_group_write(id)) {
            auto built = group_args(id, a);
            if (auto* refusal = std::get_if<redis_reply>(&built)) {
                return std::move(*refusal);
            }
            return exec(id, std::get<std::vector<std::string>>(std::move(built)));
        }
        if (id == redis_command_id::xinfo) {
            if (auto answered = xinfo_precheck(a)) {
                return answered;
            }
            const std::vector<std::string> args(a.begin() + 1, a.end());
            return read(id, a[2], args);
        }
        if (id == redis_command_id::xpending) {
            auto parsed = parse_xpending(std::span<const std::string>(a).subspan(2));
            if (auto* refusal = std::get_if<redis_reply>(&parsed)) {
                return std::move(*refusal);
            }
            const std::vector<std::string> args(a.begin() + 1, a.end());
            return read(id, a[1], args);
        }
        if (is_stream_read(id)) {
            const std::vector<std::string> args(a.begin() + 2, a.end());
            if (id == redis_command_id::xrange || id == redis_command_id::xrevrange) {
                auto parsed = parse_range(id == redis_command_id::xrevrange, args);
                if (auto* refusal = std::get_if<redis_reply>(&parsed)) {
                    return std::move(*refusal);
                }
            }
            return read(id, a[1], args);
        }
        return redis_reply::error(std::string(k_redis_script_not_allowed));
    }

    /// JSON (task 49): the writes as the front end's records, the reads on
    /// this group's documents, in RESP2's shapes, as a module command
    /// answers a script that has not asked for RESP3. `nullopt` for a
    /// command of another group.
    auto json(const redis_command_info& info, std::span<const std::string> a)
        -> std::optional<redis_reply> {
        using namespace redis_json_detail;
        if (info.group != "json") {
            return std::nullopt;
        }
        const auto id = static_cast<redis_command_id>(info.id);
        const std::vector<std::string> argv(a.begin(), a.end());
        if (is_json_write(id)) {
            auto built = write_args(id, argv, _env._max_collection_bytes);
            if (auto* refusal = std::get_if<redis_reply>(&built)) {
                return std::move(*refusal);
            }
            return exec(id, std::get<std::vector<std::string>>(std::move(built)));
        }
        if (auto refusal = read_precheck(id, argv, 2)) {
            return refusal;
        }
        const auto keys = read_keys(id, argv);
        if (id == redis_command_id::json_debug && keys.empty()) {
            return redis_reply::array(
                {redis_reply::bulk(std::string(redis_json_cmd::k_debug_help_memory)),
                 redis_reply::bulk(std::string(redis_json_cmd::k_debug_help_help))});
        }
        if (id == redis_command_id::json_mget) {
            const std::vector<std::string> path{argv.back()};
            std::vector<redis_reply> out;
            for (const auto key : keys) {
                auto one = read(id, std::string(key), path);
                if (one.is_error()) {
                    return one;
                }
                out.push_back(std::move(one));
            }
            return redis_reply::array(std::move(out));
        }
        const bool debug = id == redis_command_id::json_debug;
        const std::vector<std::string> args(argv.begin() + (debug ? 3 : 2), argv.end());
        return read(id, argv[debug ? 2 : 1], args);
    }

    /// A consumer-group write's record arguments, or the reply that
    /// refuses it before the key (redis_stream_group_exec.hpp).
    auto group_args(redis_command_id id, std::span<const std::string> a)
        -> std::variant<std::vector<std::string>, redis_reply> {
        using namespace redis_stream_group_detail;
        const auto bytes = _env._max_collection_bytes;
        const auto count = _env._max_collection_elements;
        switch (id) {
            case redis_command_id::xgroup:
                if (auto answered = xgroup_precheck(a)) {
                    return std::move(*answered);
                }
                return xgroup_args(a, bytes, count);
            case redis_command_id::xreadgroup: {
                auto parsed = parse_xreadgroup(a);
                if (auto* refusal = std::get_if<redis_reply>(&parsed)) {
                    return std::move(*refusal);
                }
                return xreadgroup_args(std::get<xreadgroup_query>(parsed), bytes, count);
            }
            case redis_command_id::xack:
                return xack_args(a);
            case redis_command_id::xclaim:
                return xclaim_args(a, bytes, count);
            default:
                return xautoclaim_args(a, bytes, count);
        }
    }

    /// `XREAD` on this group's streams. A script never blocks, so `BLOCK`
    /// answers as without it (nothing new: a null array).
    auto xread(std::span<const std::string> a) -> redis_reply {
        using namespace redis_stream_detail;
        auto parsed = parse_xread(a);
        if (auto* refusal = std::get_if<redis_reply>(&parsed)) {
            return std::move(*refusal);
        }
        const auto& q = std::get<xread_query>(parsed);
        std::vector<decltype(_store.find(std::string{}))> held;
        std::vector<const redis_stream*> streams;
        std::vector<redis_stream_id> after;
        for (std::size_t i = 0; i < q._keys.size(); ++i) {
            auto e = _store.find(q._keys[i]);
            const redis_stream* st = nullptr;
            if (live(e)) {
                if constexpr (requires { e->_stream; }) {
                    if (redis_entry_type(*e) != redis_value_type::stream) {
                        return redis_reply::error(std::string(k_redis_wrongtype));
                    }
                    st = e->_stream.get();
                } else {
                    return redis_reply::error(std::string(k_redis_wrongtype));
                }
            }
            redis_stream_id at{};
            if (q._ids[i] == "$") {
                if (st != nullptr) {
                    at = st->meta()._last_id;
                }
            } else if (q._ids[i] == "+") {
                // The last entry, if there is one (Redis 7.4.12).
                if (st != nullptr && st->last() != nullptr) {
                    at = st->last()->_id;
                    at.decrement();
                } else {
                    at = redis_stream_id::max();
                }
            } else {
                auto id = parse_xread_id(q._ids[i]);
                if (auto* refusal = std::get_if<redis_reply>(&id)) {
                    return std::move(*refusal);
                }
                at = std::get<redis_stream_id>(id);
            }
            held.push_back(std::move(e));
            streams.push_back(st);
            after.push_back(at);
        }
        std::vector<redis_reply> out;
        for (std::size_t i = 0; i < streams.size(); ++i) {
            auto from = after[i];
            if (streams[i] == nullptr || !from.increment()) {
                continue;
            }
            const range_query r{from, redis_stream_id::max(), false, q._count > 0 ? q._count : -1};
            auto entries = range_reply(*streams[i], r);
            if (entries._elements.empty()) {
                continue;
            }
            out.push_back(redis_reply::array({redis_reply::bulk(q._keys[i]), std::move(entries)}));
        }
        return out.empty() ? redis_reply::null_array() : redis_reply::array(std::move(out));
    }

    /// Geo (task 38): `GEOADD` as the `ZADD` it stands for, and `GEOPOS`
    /// and `GEOHASH`, which are plain arithmetic on the score. The rest
    /// measure distances with `libm` trigonometry, which may differ in its
    /// last bit between platforms, and a script runs on every replica, so
    /// they are refused here (deviation D12). `nullopt` for a command of
    /// another group.
    auto geo(const redis_command_info& info, std::span<const std::string> a)
        -> std::optional<redis_reply> {
        if (info.group != "geo") {
            return std::nullopt;
        }
        const auto id = static_cast<redis_command_id>(info.id);
        if (id == redis_command_id::geoadd) {
            auto zadd = redis_geo::zadd_argv_of_geoadd(a);
            if (auto* refusal = std::get_if<redis_reply>(&zadd)) {
                return std::move(*refusal);
            }
            auto built = redis_zset_detail::write_args(
                redis_command_id::zadd, std::get<std::vector<std::string>>(zadd),
                _env._max_collection_bytes, _env._max_collection_elements);
            if (auto* refusal = std::get_if<redis_reply>(&built)) {
                return std::move(*refusal);
            }
            return exec(redis_command_id::zadd,
                        std::get<std::vector<std::string>>(std::move(built)));
        }
        if (id != redis_command_id::geopos && id != redis_command_id::geohash) {
            return redis_reply::error("ERR " + std::string(info.name) +
                                      " is not allowed in a script: it measures distances, "
                                      "and every replica must reach the same result");
        }
        auto e = _store.find(a[1]);
        const redis_zset* z = nullptr;
        if (live(e)) {
            if constexpr (requires { e->_zset; }) {
                if (redis_entry_type(*e) != redis_value_type::zset) {
                    return redis_reply::error(std::string(k_redis_wrongtype));
                }
                z = e->_zset.get();
            } else {
                return redis_reply::error(std::string(k_redis_wrongtype));
            }
        }
        return id == redis_command_id::geopos ? redis_geo::geopos_reply(z, a.subspan(2))
                                              : redis_geo::geohash_reply(z, a.subspan(2));
    }

    /// The bit writes (task 41) as the front end's normal form; the reads
    /// go through key_read like a string read.
    auto bits(const redis_command_info& info, std::span<const std::string> a)
        -> std::optional<redis_reply> {
        const auto id = static_cast<redis_command_id>(info.id);
        if (!redis_bitmap_detail::is_bit_write(id)) {
            return std::nullopt;
        }
        auto built = redis_bitmap_detail::write_args(id, a, _env._max_value_bytes);
        if (auto* refusal = std::get_if<redis_reply>(&built)) {
            return std::move(*refusal);
        }
        return exec(id, std::get<std::vector<std::string>>(std::move(built)));
    }

    /// The HyperLogLog commands (task 41): PFADD and PFMERGE as records of
    /// their arguments, PFCOUNT over the keys' values here.
    auto hll(const redis_command_info& info, std::span<const std::string> a)
        -> std::optional<redis_reply> {
        const auto id = static_cast<redis_command_id>(info.id);
        if (redis_hll_detail::is_hll_write(id)) {
            return exec(id, std::vector<std::string>(a.begin() + 1, a.end()));
        }
        if (id != redis_command_id::pfcount) {
            return std::nullopt;
        }
        // Copies, reserved so each view stays put.
        std::vector<std::string> bytes;
        std::vector<std::optional<redis_pfcount_operand>> operands;
        bytes.reserve(a.size());
        for (std::size_t i = 1; i < a.size(); ++i) {
            auto e = _store.find(a[i]);
            if (!live(e)) {
                operands.emplace_back();
                continue;
            }
            if (redis_entry_type(*e) != redis_value_type::string) {
                operands.emplace_back(redis_pfcount_operand{false, {}});
                continue;
            }
            bytes.push_back(redis_hll_detail::text_of(e->_value));
            operands.emplace_back(redis_pfcount_operand{true, bytes.back()});
        }
        return evaluate_redis_pfcount(operands);
    }

    /// `SORT` and `SORT_RO` (task 42) on the script's view. A `BY` or
    /// `GET` pattern names keys the script did not declare, which this
    /// group may not hold, so a script refuses them (`GET #` and a
    /// constant `BY` name none). A set sorted by a constant `BY` is sorted
    /// `ALPHA`, as Redis does in a script. `STORE` is the record the front
    /// end proposes, at level 12.
    auto sort(const redis_command_info& info, std::span<const std::string> a)
        -> std::optional<redis_reply> {
        const auto id = static_cast<redis_command_id>(info.id);
        if (id != redis_command_id::sort && id != redis_command_id::sort_ro) {
            return std::nullopt;
        }
        auto parsed = parse_redis_sort(a, id == redis_command_id::sort_ro, true);
        if (auto* error = std::get_if<redis_reply>(&parsed)) {
            return std::move(*error);
        }
        const auto& q = std::get<redis_sort_query>(parsed);
        const bool by_pattern = q._by && !q._dontsort;
        const bool get_pattern =
            std::ranges::any_of(q._gets, [](const std::string& g) { return g != "#"; });
        if (by_pattern || get_pattern) {
            return redis_reply::error(
                "ERR SORT's BY and GET patterns are not allowed in a script on this gateway: the "
                "keys they name are not declared");
        }
        if (q._store) {
            if constexpr (requires { _store.format_level(); }) {
                if (_store.format_level() < k_redis_sort_level) {
                    return redis_reply::error(std::string(k_redis_format_gate_error));
                }
            }
        }
        redis_sort_source source;
        if (auto e = _store.find(a[1]); live(e)) {
            auto found = redis_sort_source_of(*e);
            if (!found) {
                return redis_reply::error(std::string(k_redis_wrongtype));
            }
            source = std::move(*found);
        }
        auto result = evaluate_redis_sort(
            q, source, true,
            [](const std::string&, const std::string*) -> std::optional<std::string> {
                return std::nullopt;
            });
        if (result._error || !q._store) {
            return redis_sort_reply(result);
        }
        auto args = redis_sort_store_args(*q._store, result, 0, 0);
        args[1] = max_bytes();
        args[2] = max_count();
        return exec(redis_command_id::sort, std::move(args));
    }

    auto collection_write(redis_command_id id, std::span<const std::string> a)
        -> std::optional<redis_reply> {
        using redis_string_detail::parse_int64;
        const auto& key = a[1];
        switch (id) {
            case redis_command_id::lpush:
            case redis_command_id::rpush:
            case redis_command_id::lpushx:
            case redis_command_id::rpushx:
            case redis_command_id::sadd: {
                std::vector<std::string> args{key, max_bytes(), max_count()};
                args.insert(args.end(), a.begin() + 2, a.end());
                return exec(id, std::move(args));
            }
            case redis_command_id::srem:
                return exec(id, std::vector<std::string>(a.begin() + 1, a.end()));
            case redis_command_id::lpop:
            case redis_command_id::rpop:
                if (a.size() == 3) {
                    const auto c = parse_int64(a[2]);
                    if (!c || *c < 0) {
                        return redis_reply::error("ERR value is out of range, must be positive");
                    }
                    return exec(id, {key, "1", a[2]});
                }
                if (a.size() != 2) {
                    return redis_script_detail::syntax();
                }
                return exec(id, {key, "0", "1"});
            case redis_command_id::lset:
                if (!parse_int64(a[2])) {
                    return redis_script_detail::not_integer();
                }
                return exec(id, {key, a[2], a[3], max_bytes()});
            case redis_command_id::linsert: {
                const auto where = redis_script_detail::upper(a[2]);
                if (where != "BEFORE" && where != "AFTER") {
                    return redis_script_detail::syntax();
                }
                return exec(id, {key, where, a[3], a[4], max_bytes(), max_count()});
            }
            case redis_command_id::lrem:
                if (!parse_int64(a[2])) {
                    return redis_script_detail::not_integer();
                }
                return exec(id, {key, a[2], a[3]});
            case redis_command_id::ltrim:
                if (!parse_int64(a[2]) || !parse_int64(a[3])) {
                    return redis_script_detail::not_integer();
                }
                return exec(id, {key, a[2], a[3]});
            default:
                break;
        }
        if (redis_hash_detail::is_hash_field_expiry_write(id)) {
            return exec(id, std::vector<std::string>(a.begin() + 1, a.end()));
        }
        if (redis_hash_detail::is_hash_setex(id)) {
            std::vector<std::string> args{key, max_bytes(), max_count()};
            args.insert(args.end(), a.begin() + 2, a.end());
            return exec(id, std::move(args));
        }
        if (redis_hash_detail::is_hash_write(id)) {
            std::vector<std::string> args{key};
            if (id != redis_command_id::hdel) {
                args.push_back(max_bytes());
                args.push_back(max_count());
            }
            if (id == redis_command_id::hincrby && !parse_int64(a[3])) {
                return redis_script_detail::not_integer();
            }
            if (id == redis_command_id::hincrbyfloat && !parse_redis_float128(a[3])) {
                return redis_reply::error("ERR value is not a valid float");
            }
            args.insert(args.end(), a.begin() + 2, a.end());
            return exec(id, std::move(args));
        }
        return std::nullopt;
    }

    auto key_read(const redis_command_info& info, std::span<const std::string> a) -> redis_reply {
        using namespace redis_script_detail;
        const auto id = static_cast<redis_command_id>(info.id);
        switch (id) {
            case redis_command_id::exists:
            case redis_command_id::touch: {
                std::int64_t n = 0;
                for (std::size_t i = 1; i < a.size(); ++i) {
                    n += live(_store.find(a[i])) ? 1 : 0;
                }
                return redis_reply::integer(n);
            }
            case redis_command_id::object: {
                if (upper(a[1]) != "ENCODING" || a.size() != 3) {
                    return redis_reply::error(
                        "ERR unknown subcommand or wrong number of arguments for '" + a[1] +
                        "'. Try OBJECT HELP.");
                }
                return read(id, a[2], {});
            }
            case redis_command_id::lcs: {
                // Copies, reserved so each view stays put.
                std::vector<std::string> bytes;
                bytes.reserve(2);
                std::optional<redis_lcs_operand> operands[2];
                for (std::size_t i = 0; i < 2; ++i) {
                    auto e = _store.find(a[i + 1]);
                    if (!live(e)) {
                        continue;
                    }
                    if (redis_entry_type(*e) != redis_value_type::string) {
                        operands[i] = redis_lcs_operand{false, {}};
                        continue;
                    }
                    bytes.push_back(redis_hll_detail::text_of(e->_value));
                    operands[i] = redis_lcs_operand{true, bytes.back()};
                }
                return evaluate_redis_lcs(operands[0], operands[1], a.subspan(3));
            }
            case redis_command_id::substr:
                // GETRANGE under its old name.
                return read(redis_command_id::getrange, a[1],
                            std::vector<std::string>(a.begin() + 2, a.end()));
            default:
                break;
        }
        if (info.path != redis_command_path::read) {
            return redis_reply::error(std::string(k_redis_script_not_allowed));
        }
        std::vector<std::string> args(a.begin() + 2, a.end());
        if (id == redis_command_id::lindex || id == redis_command_id::lrange) {
            for (const auto& v : args) {
                if (!redis_string_detail::parse_int64(v)) {
                    return not_integer();
                }
            }
        }
        if (id == redis_command_id::lpos) {
            std::string rank = "1";
            std::string count = "0";
            std::string maxlen = "0";
            bool with_count = false;
            for (std::size_t i = 1; i < args.size(); i += 2) {
                const auto opt = upper(args[i]);
                if (i + 1 >= args.size() || (opt != "RANK" && opt != "COUNT" && opt != "MAXLEN")) {
                    return syntax();
                }
                const auto v = redis_string_detail::parse_int64(args[i + 1]);
                if (!v) {
                    return not_integer();
                }
                if (opt == "RANK") {
                    if (*v == 0) {
                        return redis_reply::error(
                            "ERR RANK can't be zero: use 1 to start from the first match, 2 from "
                            "the second ... or use negative to start from the end of the list");
                    }
                    if (*v == std::numeric_limits<std::int64_t>::min()) {
                        return redis_reply::error("ERR value is out of range");
                    }
                    rank = args[i + 1];
                } else if (opt == "COUNT") {
                    if (*v < 0) {
                        return redis_reply::error("ERR COUNT can't be negative");
                    }
                    count = args[i + 1];
                    with_count = true;
                } else {
                    if (*v < 0) {
                        return redis_reply::error("ERR MAXLEN can't be negative");
                    }
                    maxlen = args[i + 1];
                }
            }
            args = {args[0], rank, count, maxlen, with_count ? "1" : "0"};
        }
        return read(id, a[1], args);
    }

    Store& _store;
    const redis_script_env& _env;
};

#if defined(KYTHIRA_REDIS_SCRIPTING) && KYTHIRA_REDIS_SCRIPTING

/// A command's reply as a script sees it, in RESP2 terms (Redis's own
/// conversion for a script that has not called `redis.setresp(3)`): a map
/// flattens, a set is an array, a double is its text, a boolean is 1 or 0.
[[nodiscard]] inline auto redis_reply_to_lua(const redis_reply& r) -> lua_reply {
    switch (r._kind) {
        case redis_reply_kind::simple:
            return lua_reply::status(r._text);
        case redis_reply_kind::error:
            return lua_reply::error(r._text);
        case redis_reply_kind::integer:
            return lua_reply::from_integer(r._integer);
        case redis_reply_kind::boolean:
            return lua_reply::from_integer(r._integer != 0 ? 1 : 0);
        case redis_reply_kind::bulk:
        case redis_reply_kind::double_value:
        case redis_reply_kind::verbatim:
        case redis_reply_kind::big_number:
            return lua_reply::bulk(r._text);
        case redis_reply_kind::array:
        case redis_reply_kind::set:
        case redis_reply_kind::map: {
            std::vector<lua_reply> out;
            out.reserve(r._elements.size());
            for (const auto& e : r._elements) {
                out.push_back(redis_reply_to_lua(e));
            }
            return lua_reply::array(std::move(out));
        }
        case redis_reply_kind::null:
        case redis_reply_kind::null_array:
            return lua_reply::nil();
    }
    return lua_reply::nil();
}

/// A script's return value as the reply its client gets.
[[nodiscard]] inline auto lua_reply_to_redis(const lua_reply& r) -> redis_reply {
    switch (r.type) {
        case lua_reply::kind::nil:
            return redis_reply::null();
        case lua_reply::kind::integer:
            return redis_reply::integer(r.integer);
        case lua_reply::kind::bulk:
            return redis_reply::bulk(r.text);
        case lua_reply::kind::status:
            return redis_reply::simple(r.text);
        case lua_reply::kind::error:
            return redis_reply::error(r.text);
        case lua_reply::kind::array: {
            std::vector<redis_reply> out;
            out.reserve(r.elements.size());
            for (const auto& e : r.elements) {
                out.push_back(lua_reply_to_redis(e));
            }
            return redis_reply::array(std::move(out));
        }
    }
    return redis_reply::null();
}

/// Runs a script against `store` with `redis.call` bound to a runner over
/// it. `commit` decides, from the run's status, whether the caller keeps
/// the writes (an overlay's caller commits them itself). An exception the
/// store raised inside a call is rethrown after the run, so a failing
/// replica stops rather than applying a script whose reads it could not do.
template<typename Store>
auto run_redis_script(Store& store, const redis_script_env& env, const lua_sandbox_config& config,
                      const lua_script_call& call, const std::atomic<bool>* kill = nullptr)
    -> lua_script_result {
    redis_script_runner<Store> runner(store, env);
    std::exception_ptr failure;
    const lua_command_handler handler = [&](std::span<const std::string> argv) -> lua_reply {
        if (failure) {
            return lua_reply::error("ERR the store failed during this script");
        }
        try {
            return redis_reply_to_lua(runner.call(argv));
        } catch (...) {
            failure = std::current_exception();
            return lua_reply::error("ERR the store failed during this script");
        }
    };
    auto result = run_lua_script(config, call, handler, kill);
    if (failure) {
        std::rethrow_exception(failure);
    }
    return result;
}

/// Whether a run's writes stand: a script that returned or raised an error
/// keeps them (Redis); one stopped by a limit keeps none.
[[nodiscard]] inline auto redis_script_keeps_writes(lua_script_status status) noexcept -> bool {
    return status == lua_script_status::ok || status == lua_script_status::error;
}

/// Loads library `code` once in a front-end sandbox under `limits` and
/// returns what it registers (`FUNCTION LOAD`'s check, Requirement 29.1),
/// or Redis's error.
[[nodiscard]] inline auto load_redis_function_library(std::string_view code,
                                                      const lua_script_limits& limits,
                                                      std::string_view redis_version)
    -> std::variant<redis_function_library, std::string> {
    auto header = parse_redis_function_library(code);
    if (auto* e = std::get_if<std::string>(&header)) {
        return std::move(*e);
    }
    auto& h = std::get<redis_function_library_header>(header);
    lua_sandbox_config config;
    config.mode = lua_script_mode::front_end;
    config.limits = limits;
    config.redis_version = redis_version;
    lua_script_call call{h._body, {}, {}, 0};
    call.load_library = true;
    const lua_command_handler none = [](std::span<const std::string>) {
        return lua_reply::error("ERR redis.call is not allowed while a function library loads");
    };
    auto result = run_lua_script(config, call, none);
    if (result.status != lua_script_status::ok) {
        auto text = result.reply.text;
        if (text.rfind("ERR", 0) != 0) {
            text = "ERR Error registering functions: " + text;
        }
        return text;
    }
    redis_function_library out;
    out._name = std::move(h._name);
    out._code = std::string(code);
    out._body = std::move(h._body);
    for (auto& f : result.functions) {
        out._functions.push_back(redis_function_info{std::move(f.name), f.flags});
    }
    return out;
}

/// What a store's `apply()` does with a `script` record at command time `t`.
template<typename Store>
auto apply_redis_script(Store& store, const redis_kv_script_command& c, std::uint64_t t)
    -> redis_reply {
    redis_script_overlay<Store> overlay(store);
    const auto env = redis_script_env_of(c, t);
    lua_sandbox_config config;
    config.mode = lua_script_mode::replicated;
    config.limits.instruction_budget = c._instruction_budget;
    config.limits.memory_cap = static_cast<std::size_t>(
        std::min<std::uint64_t>(c._memory_cap, std::numeric_limits<std::size_t>::max()));
    config.redis_version = k_redis_compat_version;
    lua_script_call call{c._body, c._keys, c._args, c._seed};
    // A function call (task 28): the body is the library's code.
    call.function = c._function;
    const auto result = run_redis_script(overlay, env, config, call);
    if (redis_script_keeps_writes(result.status)) {
        overlay.commit();
    }
    return lua_reply_to_redis(result.reply);
}

#else

/// A build without Lua reads up to format level 4, so a `script` record is
/// from a newer format: the group halts rather than skipping it.
template<typename Store>
auto apply_redis_script(Store&, const redis_kv_script_command&, std::uint64_t) -> redis_reply {
    throw redis_format_too_new(k_redis_scripts_level);
}

#endif

}  // namespace kythira
