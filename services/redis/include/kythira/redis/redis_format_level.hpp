// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file redis_format_level.hpp
/// The Redis format level and the format gate
/// (.kiro/specs/redis-general-data-types/ task 2, design Component 8,
/// Requirement 14.3-14.5).
///
/// A binary's format level is the newest log and snapshot format it reads:
/// level 2 is records `0x01`-`0x07`, level 3 adds the format-`0x03` records
/// (`exec`, `range_delete`, `format_gate`, `remove_members`), level 4 the
/// catalog group, level 5 the format-`0x05` `script` record and level 6 the
/// format-`0x06` stream fence (redis_stream_fence.hpp), level 7 the
/// multi-version snapshot that shares chunks between a key's versions
/// (redis_kv_mvcc_state_machine.hpp) and level 8 sorted sets. A group writes
/// the newer formats only after a `format_gate{level}` entry has applied on
/// it, and `KYTHIRA.FORMAT UPGRADE` proposes that gate only once every node
/// reports a level at least as high, so no replica is ever handed an entry it
/// cannot read.
///
/// What a state machine does with each record, shared by every store:
///
/// - a record whose version byte is above this binary's level, or a gate
///   naming a higher level, throws `redis_format_too_new`. The Raft core's
///   default `halt` policy then stops applying the group's log, with the
///   message in its log, rather than skipping the entry: an old binary
///   started on a new data directory fails loudly (Requirement 14.4);
/// - a gate raises the group's level, one way (Requirement 14.5);
/// - a format-`0x03` record other than a gate, met before the group's gate,
///   is refused: it changes nothing and its apply result says so. Only a bug
///   can propose one, since front ends check the level first.

#include <kythira/redis/redis_command_ids.hpp>
#include <kythira/redis/redis_kv_commands.hpp>
#include <kythira/redis/redis_reply.hpp>

#include <charconv>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <variant>
#include <vector>

namespace kythira {

/// The level single-shard scripts need (the `script` record, task 26).
inline constexpr std::uint16_t k_redis_scripts_level = 5;

/// Whether this build applies `script` records: it needs the Lua sandbox,
/// which the build defines KYTHIRA_REDIS_SCRIPTING for module-wide
/// (services/redis/CMakeLists.txt), so every translation unit of a binary
/// agrees.
#if defined(KYTHIRA_REDIS_SCRIPTING) && KYTHIRA_REDIS_SCRIPTING
inline constexpr bool k_redis_has_scripting = true;
#else
inline constexpr bool k_redis_has_scripting = false;
#endif

/// The level a stream fence needs (redis-migration-tooling: inbound
/// replication applies each command of the primary's stream once, however
/// often a retry proposes it).
inline constexpr std::uint16_t k_redis_fence_level = 6;

/// The level whose multi-version snapshots write a collection's chunks once
/// per key, however many versions share them. Before it every version
/// carried its whole body, so a hot list's snapshot, split or move grew
/// with the square of its length, and a replica that installed one held
/// every version in full. It adds no log record.
inline constexpr std::uint16_t k_redis_shared_versions_level = 7;

/// The level sorted sets need (task 37): the `zset` value in snapshots,
/// engine rows and `KYTHIRA.INSTALL`, and the sorted-set `exec` records. It
/// adds no record format (the records are format `0x03` execs), so a level
/// 7 replica could decode a sorted-set record but not apply it; the gate
/// keeps every one away from such a replica.
inline constexpr std::uint16_t k_redis_zset_level = 8;

/// The level streams need (task 39): the `stream` value in snapshots,
/// engine rows and `KYTHIRA.INSTALL`, and the stream `exec` records. Like
/// level 8 it adds no record format.
inline constexpr std::uint16_t k_redis_stream_level = 9;

/// The level stream consumer groups need (task 40): a stream's groups in
/// snapshots, engine rows and `KYTHIRA.INSTALL`, and the group `exec`
/// records (`XGROUP`, `XREADGROUP`, `XACK`, `XCLAIM`, `XAUTOCLAIM`). A level
/// 9 replica refuses a stream that carries groups, so the gate keeps them
/// away from one; like level 9 it adds no record format.
inline constexpr std::uint16_t k_redis_stream_group_level = 10;

/// The level the bit commands need (task 41): the `exec` records of
/// `SETBIT`, `BITOP`, `BITFIELD`, `PFADD` and `PFMERGE`. Their values stay
/// `string` values in Redis's own byte formats (design Component 17), so
/// the level changes no value encoding; it keeps records a level 10
/// replica cannot apply away from one. Like level 8 it adds no record
/// format.
inline constexpr std::uint16_t k_redis_bits_level = 11;

/// The level `SORT … STORE` needs (task 42): its `exec` record, which
/// writes the list the front end sorted. The list is an ordinary list
/// value, so like level 11 the level changes no encoding and adds no
/// record format; it keeps a record a level 11 replica cannot apply away
/// from one. `SORT` without `STORE`, `SORT_RO`, `LCS` and `SUBSTR` write
/// nothing and need no level.
inline constexpr std::uint16_t k_redis_sort_level = 12;

/// The level hash field deadlines need (task 42, Redis 7.4's hash field
/// expiry): the deadline section of a hash's snapshot body and its engine
/// rows, the `hashttl` install type, and the records of `HEXPIRE`,
/// `HPEXPIRE`, `HEXPIREAT`, `HPEXPIREAT` and `HPERSIST`. A hash without
/// deadlines keeps the encoding it had, so only a hash that has one is
/// new to an older replica. The TTL reads need no level.
inline constexpr std::uint16_t k_redis_hash_ttl_level = 13;

/// The level a group's `noeviction` budget needs (task 47): the
/// `KYTHIRA.MAXMEMORY` record that sets it and the budget in the group's
/// snapshot head, which `apply()` refuses growing writes against. A
/// replica below it would accept writes the others refuse.
inline constexpr std::uint16_t k_redis_memory_level = 14;

/// The level databases 1-15 need (task 44): each is a key space of its
/// own whose groups the catalog's `keyspace` section lists, and a command
/// in one reaches a peer wrapped in `KYTHIRA.INDB`. A node below it knows
/// neither, so `SELECT` of any database but 0 waits for every node to
/// have it. It adds no record to any data group.
inline constexpr std::uint16_t k_redis_database_level = 15;

/// The level JSON needs (task 49): the `json` value in snapshots, engine
/// rows and `KYTHIRA.INSTALL`, and the JSON `exec` records (registry ids
/// 340-369). A replica below it could not hold a document.
inline constexpr std::uint16_t k_redis_json_level = 16;

/// The level the probabilistic types need (task 50): Bloom and cuckoo
/// filters, count-min sketches, top-k and t-digests as values in
/// snapshots, engine rows and `KYTHIRA.INSTALL`, and their `exec`
/// records (registry ids 370-421). One level for all five, as one
/// module (RedisBloom) brings them to Redis.
inline constexpr std::uint16_t k_redis_probabilistic_level = 17;

/// The newest Redis format level this binary reads and writes. Level 4
/// (redis-general-data-types task 23) adds the catalog group; it changes no
/// data group's records. Level 5 (task 26) adds the `script` record, so a
/// build without Lua stops at 4: `KYTHIRA.FORMAT UPGRADE 5` then waits for
/// it, and a script record reaching it halts the group as too new. Level 6
/// adds the stream fence, level 7 the shared-chunk snapshot, level 8
/// sorted sets, level 9 streams, level 10 their consumer groups, level
/// 11 the bit commands, level 12 `SORT … STORE`, level 13 hash field
/// deadlines, level 14 the `noeviction` budget, level 15 databases
/// 1-15, level 16 JSON and level 17 the probabilistic types. Levels
/// are one line, so a build without Lua stops at 4 for them too: its
/// inbound replication goes unfenced, its snapshots write every version
/// whole, and it has no sorted sets or streams.
inline constexpr std::uint16_t k_redis_format_level =
    k_redis_has_scripting ? k_redis_probabilistic_level : 4;

/// The newest version byte of a data group's log record this build decodes.
/// A record's version byte is the level it needs. Levels 4 (the catalog
/// group), 7 (shared-chunk snapshots), 8 (sorted sets), 9 (streams), 10
/// (consumer groups), 11 (bit commands), 12 (`SORT … STORE`), 13 (hash
/// field deadlines), 14 (the `noeviction` budget), 15 (databases) and 16
/// (JSON) added no data record format, so no record carries version byte 4
/// or 7 to 16.
inline constexpr std::uint16_t k_redis_newest_record_version =
    k_redis_has_scripting ? k_redis_fence_level : 3;

/// The level the format-`0x03` records and the typed-value commands need.
inline constexpr std::uint16_t k_redis_typed_values_level = 3;

/// The level before any gate: records `0x01`-`0x07`, which every binary
/// since the redis-compatible-kv spec reads.
inline constexpr std::uint16_t k_redis_base_format_level = 2;
/// The phase 1 task that shipped `KYTHIRA.FORMAT`: commands of this task
/// and earlier are served also by a node built without the data types.
inline constexpr std::uint8_t k_redis_format_gate_task = 2;

/// The reply a front end gives a command that needs a level the cluster has
/// not reached (Requirement 14.3).
inline constexpr std::string_view k_redis_format_gate_error =
    "ERR this cluster has not enabled typed values yet (KYTHIRA.FORMAT)";

/// The same for a script that would be logged before the scripts gate.
inline constexpr std::string_view k_redis_scripts_gate_error =
    "ERR this cluster has not enabled scripts yet (KYTHIRA.FORMAT UPGRADE 5)";

/// The reply on a store that holds only strings, the disk-backed build
/// cache (`KYTHIRA_CACHE_PERSISTENCE=file`), to every command that needs
/// more than a plain string write (Requirement 13.3). That store never
/// passes the gate, so its log and snapshot formats never change.
inline constexpr std::string_view k_redis_string_only_store_error =
    "ERR this command needs KYTHIRA_CACHE_PERSISTENCE=memory or engine";

/// A log entry or snapshot this binary is too old to read.
class redis_format_too_new : public std::runtime_error {
public:
    explicit redis_format_too_new(std::uint16_t needed)
        : std::runtime_error("this log needs Redis format level " + std::to_string(needed) +
                             "; run a newer build (this one reads up to level " +
                             std::to_string(k_redis_format_level) + ")"),
          _needed(needed) {}

    [[nodiscard]] auto needed() const noexcept -> std::uint16_t { return _needed; }

private:
    std::uint16_t _needed;
};

/// An `exec` record naming a command this build does not apply. Like a
/// newer format it halts the group's apply instead of being skipped, since
/// a replica that skipped it would diverge from one that applied it.
class redis_unknown_command_id : public std::runtime_error {
public:
    explicit redis_unknown_command_id(std::uint16_t id)
        : std::runtime_error("this log has an exec record for command id " + std::to_string(id) +
                             ", which this build does not apply; run a newer build"),
          _id(id) {}

    [[nodiscard]] auto id() const noexcept -> std::uint16_t { return _id; }

private:
    std::uint16_t _id;
};

/// The format level a log record needs, from its version byte: 2 for
/// `0x01`/`0x02`, otherwise the version byte itself (`0x03` is level 3).
/// An empty buffer needs nothing.
[[nodiscard]] constexpr auto redis_record_level(std::span<const std::byte> record) noexcept
    -> std::uint16_t {
    if (record.empty()) {
        return 0;
    }
    const auto version = static_cast<std::uint8_t>(record[0]);
    return version <= redis_kv_format_version_2 ? k_redis_base_format_level : version;
}

/// Throws `redis_format_too_new` when `record` needs a level above this
/// binary's. Every store calls it before decoding an entry.
inline auto require_redis_record_level(std::span<const std::byte> record) -> void {
    if (const auto needed = redis_record_level(record); needed > k_redis_newest_record_version) {
        throw redis_format_too_new(needed);
    }
}

/// Whether an `exec` record of command `id` can make or change a sorted
/// set, so needs `k_redis_zset_level` (registry ids 215-249, the
/// sortedset group of redis_commands.yaml, and 250-259, the geo group,
/// whose sets are sorted sets).
[[nodiscard]] constexpr auto redis_command_needs_zset_level(std::uint16_t id) noexcept -> bool {
    return id >= 215 && id <= 259;
}

/// Whether an `exec` record of command `id` is a JSON command, so needs
/// `k_redis_json_level` (registry ids 340-369, the json group of
/// redis_commands.yaml).
[[nodiscard]] constexpr auto redis_command_needs_json_level(std::uint16_t id) noexcept -> bool {
    return id >= 340 && id <= 369;
}

/// Whether an `exec` record of command `id` is a probabilistic type's, so
/// needs `k_redis_probabilistic_level` (registry ids 370-421: the bloom,
/// cuckoo, cms, topk and tdigest groups of redis_commands.yaml).
[[nodiscard]] constexpr auto redis_command_needs_probabilistic_level(std::uint16_t id) noexcept
    -> bool {
    return id >= 370 && id <= 421;
}

/// Whether an `exec` record of command `id` can make or change a stream,
/// so needs `k_redis_stream_level`.
[[nodiscard]] constexpr auto redis_command_needs_stream_level(std::uint16_t id) noexcept -> bool {
    return id >= 260 && id <= 279;
}

/// Whether an `exec` record of command `id` can make or change a consumer
/// group, so needs `k_redis_stream_group_level` (registry ids 269-279, the
/// stream group's commands from task 40 on).
[[nodiscard]] constexpr auto redis_command_needs_stream_group_level(std::uint16_t id) noexcept
    -> bool {
    return id >= 269 && id <= 279;
}

/// Whether `id` is an `exec` record of the bit commands, so needs
/// `k_redis_bits_level` (registry ids 280-299, the bitmap and
/// hyperloglog groups of redis_commands.yaml).
[[nodiscard]] constexpr auto redis_command_needs_bits_level(std::uint16_t id) noexcept -> bool {
    return id >= 280 && id <= 299;
}

/// Whether `id` is the `exec` record of `SORT … STORE`, so needs
/// `k_redis_sort_level` (registry id 302).
[[nodiscard]] constexpr auto redis_command_needs_sort_level(std::uint16_t id) noexcept -> bool {
    return id == 302;
}

/// Whether `id` writes a hash field's deadline, so needs
/// `k_redis_hash_ttl_level`: `HEXPIRE` to `HPEXPIREAT` (304-307),
/// `HPERSIST` (312), the leader's sweep of expired fields (313) and
/// Redis 8's `HGETDEL`, `HGETEX` and `HSETEX` (314-316), records a binary
/// before them would not know.
[[nodiscard]] constexpr auto redis_command_needs_hash_ttl_level(std::uint16_t id) noexcept -> bool {
    return (id >= 304 && id <= 307) || (id >= 312 && id <= 316);
}

/// `KYTHIRA.MAXMEMORY` (325) needs `k_redis_memory_level`.
[[nodiscard]] constexpr auto redis_command_needs_memory_level(std::uint16_t id) noexcept -> bool {
    return id == 325;
}

/// What `noeviction` answers a write over the budget.
inline constexpr std::string_view k_redis_oom_error =
    "OOM command not allowed when used memory > 'maxmemory'.";

/// The apply result of a plain record refused as over the budget (a plain
/// record's result is otherwise its change byte, 0 or 1).
inline constexpr std::byte k_redis_oom_result{0x4F};

/// Whether an `exec` record installs a whole value of `type` (`zset` needs
/// `k_redis_zset_level` and `stream` `k_redis_stream_level`, as their
/// commands do): `KYTHIRA.INSTALL`
/// (type at argument 1), `RESTORE` (type at argument 3) or `KYTHIRA.LOAD`
/// (a mode, then key, deadline, type, count and that many elements per
/// key). A malformed `KYTHIRA.LOAD` answers false
/// here and its own error where it applies.
[[nodiscard]] inline auto redis_exec_installs_type(std::uint16_t id,
                                                   const std::vector<std::string>& a,
                                                   std::string_view type) -> bool {
    switch (static_cast<redis_command_id>(id)) {
        case redis_command_id::kythira_install:
            return a.size() > 1 && a[1] == type;
        case redis_command_id::restore:
            return a.size() > 3 && a[3] == type;
        case redis_command_id::kythira_load:
            for (std::size_t at = 1; at + 3 < a.size();) {
                if (a[at + 2] == type) {
                    return true;
                }
                std::uint64_t n = 0;
                const auto& count = a[at + 3];
                const auto [ptr, ec] =
                    std::from_chars(count.data(), count.data() + count.size(), n);
                if (ec != std::errc{} || ptr != count.data() + count.size() ||
                    n > a.size() - (at + 4)) {
                    return false;
                }
                at += 4 + static_cast<std::size_t>(n);
            }
            return false;
        default:
            return false;
    }
}

/// Whether an `exec` record installs a stream with consumer groups: the
/// stream's sixth element, after its five metadata values, is its group
/// count (redis_install_exec.hpp), in `KYTHIRA.INSTALL` (elements from
/// argument 3), `RESTORE` (from 4) and each key of `KYTHIRA.LOAD`.
[[nodiscard]] inline auto redis_exec_installs_stream_groups(std::uint16_t id,
                                                            const std::vector<std::string>& a)
    -> bool {
    // `type_at` names the type and `first` the stream's first element.
    const auto grouped = [&](std::size_t type_at, std::size_t first) {
        return a.size() > first + 5 && a[type_at] == "stream" && a[first + 5] != "0";
    };
    switch (static_cast<redis_command_id>(id)) {
        case redis_command_id::kythira_install:
            return grouped(1, 3);
        case redis_command_id::restore:
            return grouped(3, 4);
        case redis_command_id::kythira_load:
            for (std::size_t at = 1; at + 3 < a.size();) {
                std::uint64_t n = 0;
                const auto& count = a[at + 3];
                const auto [ptr, ec] =
                    std::from_chars(count.data(), count.data() + count.size(), n);
                if (ec != std::errc{} || ptr != count.data() + count.size() ||
                    n > a.size() - (at + 4)) {
                    return false;
                }
                // The type, then the count, then the stream's elements.
                if (a[at + 2] == "stream" && n > 5 && a[at + 4 + 5] != "0") {
                    return true;
                }
                at += 4 + static_cast<std::size_t>(n);
            }
            return false;
        default:
            return false;
    }
}

/// Whether an `exec` record installs a whole sorted set.
[[nodiscard]] inline auto redis_exec_installs_zset(std::uint16_t id,
                                                   const std::vector<std::string>& a) -> bool {
    return redis_exec_installs_type(id, a, "zset");
}

/// What applying a format-`0x03` record did, as its apply result byte.
enum class redis_v3_apply_status : std::uint8_t {
    unchanged = 0,
    changed = 1,
    /// A typed record before the group's gate (a bug upstream).
    refused_before_gate = 2,
};

/// Applies the parts of a format-`0x03` record every store shares: the gate,
/// and the refusal before it. `SM` provides `format_level()` and
/// `enable_format(level)`. Returns the status, or `nullopt` when the record
/// is a typed record after the gate, which the store applies itself (tasks
/// 3 onwards; until then such a record changes nothing).
///
/// @throws redis_format_too_new for a gate above this binary's level.
/// @throws redis_kv_codec_error for a malformed record.
template<typename SM>
auto apply_redis_v3_common(SM& sm, const redis_kv_v3_command& record)
    -> std::optional<redis_v3_apply_status> {
    if (const auto* gate = std::get_if<redis_kv_format_gate_command>(&record)) {
        if (gate->_level > k_redis_format_level) {
            throw redis_format_too_new(gate->_level);
        }
        // A gate below the first gated level asks for nothing new.
        if (gate->_level < k_redis_typed_values_level || gate->_level <= sm.format_level()) {
            return redis_v3_apply_status::unchanged;
        }
        sm.enable_format(gate->_level);
        return redis_v3_apply_status::changed;
    }
    if (sm.format_level() < k_redis_typed_values_level) {
        return redis_v3_apply_status::refused_before_gate;
    }
    if (std::holds_alternative<redis_kv_script_command>(record) &&
        sm.format_level() < k_redis_scripts_level) {
        return redis_v3_apply_status::refused_before_gate;
    }
    if (const auto* exec = std::get_if<redis_kv_exec_command>(&record);
        exec != nullptr && sm.format_level() < k_redis_zset_level &&
        (redis_command_needs_zset_level(exec->_command_id) ||
         redis_exec_installs_zset(exec->_command_id, exec->_args))) {
        return redis_v3_apply_status::refused_before_gate;
    }
    if (const auto* exec = std::get_if<redis_kv_exec_command>(&record);
        exec != nullptr && sm.format_level() < k_redis_stream_level &&
        (redis_command_needs_stream_level(exec->_command_id) ||
         redis_exec_installs_type(exec->_command_id, exec->_args, "stream"))) {
        return redis_v3_apply_status::refused_before_gate;
    }
    if (const auto* exec = std::get_if<redis_kv_exec_command>(&record);
        exec != nullptr && sm.format_level() < k_redis_json_level &&
        (redis_command_needs_json_level(exec->_command_id) ||
         redis_exec_installs_type(exec->_command_id, exec->_args, "json"))) {
        return redis_v3_apply_status::refused_before_gate;
    }
    if (const auto* exec = std::get_if<redis_kv_exec_command>(&record);
        exec != nullptr && sm.format_level() < k_redis_probabilistic_level &&
        (redis_command_needs_probabilistic_level(exec->_command_id) ||
         redis_exec_installs_type(exec->_command_id, exec->_args, "bloom") ||
         redis_exec_installs_type(exec->_command_id, exec->_args, "cuckoo"))) {
        return redis_v3_apply_status::refused_before_gate;
    }
    if (const auto* exec = std::get_if<redis_kv_exec_command>(&record);
        exec != nullptr && sm.format_level() < k_redis_stream_group_level &&
        (redis_command_needs_stream_group_level(exec->_command_id) ||
         redis_exec_installs_stream_groups(exec->_command_id, exec->_args))) {
        return redis_v3_apply_status::refused_before_gate;
    }
    if (const auto* exec = std::get_if<redis_kv_exec_command>(&record);
        exec != nullptr && sm.format_level() < k_redis_bits_level &&
        redis_command_needs_bits_level(exec->_command_id)) {
        return redis_v3_apply_status::refused_before_gate;
    }
    if (const auto* exec = std::get_if<redis_kv_exec_command>(&record);
        exec != nullptr && sm.format_level() < k_redis_sort_level &&
        redis_command_needs_sort_level(exec->_command_id)) {
        return redis_v3_apply_status::refused_before_gate;
    }
    if (const auto* exec = std::get_if<redis_kv_exec_command>(&record);
        exec != nullptr && sm.format_level() < k_redis_hash_ttl_level &&
        (redis_command_needs_hash_ttl_level(exec->_command_id) ||
         redis_exec_installs_type(exec->_command_id, exec->_args, "hashttl"))) {
        return redis_v3_apply_status::refused_before_gate;
    }
    if (const auto* exec = std::get_if<redis_kv_exec_command>(&record);
        exec != nullptr && redis_command_needs_memory_level(exec->_command_id)) {
        if (sm.format_level() < k_redis_memory_level) {
            return redis_v3_apply_status::refused_before_gate;
        }
        // KYTHIRA.MAXMEMORY budget-bytes: the group's noeviction budget.
        std::uint64_t budget = 0;
        const auto& a = exec->_args;
        if (a.size() != 1 ||
            std::from_chars(a[0].data(), a[0].data() + a[0].size(), budget).ec != std::errc{}) {
            throw redis_kv_codec_error("malformed KYTHIRA.MAXMEMORY record");
        }
        if (sm.oom_budget() == budget) {
            return redis_v3_apply_status::unchanged;
        }
        sm.set_oom_budget(budget);
        return redis_v3_apply_status::changed;
    }
    return std::nullopt;
}

/// What a refused record applies as: a plain record's marker byte, or an
/// `exec` or script record's `-OOM` reply.
[[nodiscard]] inline auto redis_oom_result(std::span<const std::byte> command)
    -> std::vector<std::byte> {
    const auto op = peek_redis_kv_opcode(command);
    if (op == redis_kv_opcode::exec || op == redis_kv_opcode::script) {
        return encode_redis_reply(redis_reply::error(std::string(k_redis_oom_error)));
    }
    return {k_redis_oom_result};
}

/// `noeviction` (task 47, Requirement 46.2): whether `record` must be
/// refused because the group is past its budget, as Redis refuses a
/// `denyoom` command while used memory is over `maxmemory`. Growing
/// records are refused: plain `SET` and chunk writes, `exec` records of
/// `denyoom` commands, and scripts. Deletes, expiry, eviction and the
/// commit of chunks already written are not. `SM` provides `oom_budget()`
/// (0: none) and `oom_used_bytes()`.
template<typename SM>
[[nodiscard]] auto redis_oom_refuses(const SM& sm, std::span<const std::byte> command) -> bool {
    const auto budget = sm.oom_budget();
    if (budget == 0 || sm.oom_used_bytes() <= budget || command.empty()) {
        return false;
    }
    const auto op = peek_redis_kv_opcode(command);
    if (!op) {
        return false;
    }
    switch (*op) {
        case redis_kv_opcode::set:
        case redis_kv_opcode::put_chunk:
        case redis_kv_opcode::script:
            return true;
        case redis_kv_opcode::exec: {
            const auto record = decode_redis_kv_v3_command(command);
            const auto* exec = std::get_if<redis_kv_exec_command>(&record);
            if (exec == nullptr) {
                return false;
            }
            const auto* info = find_redis_command(static_cast<redis_command_id>(exec->_command_id));
            return info != nullptr && (info->flags & redis_command_flag::denyoom) != 0;
        }
        default:
            return false;
    }
}

/// The apply result bytes for a status.
[[nodiscard]] inline auto redis_v3_apply_result(redis_v3_apply_status s) -> std::vector<std::byte> {
    return {static_cast<std::byte>(s)};
}

}  // namespace kythira
