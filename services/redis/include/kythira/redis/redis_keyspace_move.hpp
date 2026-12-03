// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file redis_keyspace_move.hpp
/// @brief The source half of a keyspace migration's move
///        (.kiro/specs/redis-general-data-types/ task 33, design Component
///        16 "Task 33 design").
///
/// A move is one transaction: it reads the key in the source keyspace's
/// host, installs that value in the target's, and removes it from the
/// source. The removal is an `exec` record of `KYTHIRA.KEYSPACE`:
///
/// | command id         | arguments     | reply |
/// |--------------------|---------------|-------|
/// | `KYTHIRA.KEYSPACE` | MOVEOUT key   | OK    |
///
/// Applied, it deletes the key, as `del` does. What makes it different is
/// its validation (`redis_move_out_valid`): the record is refused at
/// prepare when the key is no longer in the source, which aborts the whole
/// move. Two moves of one key that both read it before either commits
/// would otherwise both commit, and the second would install its stale
/// copy over whatever a client wrote to the target in between. Tier 1
/// transactions keep no versions to catch that; the source only ever loses
/// keys during a migration, so "still there" is "unchanged since read".
///
/// The record is a format `0x03` record, so a source group must be past the
/// typed-values gate (`KYTHIRA.KEYSPACE MIGRATE` checks the store's level);
/// a group before it would refuse the record and keep the key.

#include <kythira/redis/redis_command_ids.hpp>
#include <kythira/redis/redis_kv_commands.hpp>
#include <kythira/redis/redis_reply.hpp>
#include <raft/txn_envelope.hpp>

#include <cstddef>
#include <cstdint>
#include <exception>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <tuple>
#include <variant>
#include <vector>

namespace kythira {

inline constexpr std::string_view k_redis_move_out = "MOVEOUT";

/// The record that removes `key` from the source host at command time
/// `now_ms`, if it is still there.
[[nodiscard]] inline auto make_redis_move_out_record(const std::string& key, std::uint64_t now_ms)
    -> std::vector<std::byte> {
    return encode_redis_kv_command(
        make_redis_exec_record(key, static_cast<std::uint16_t>(redis_command_id::kythira_keyspace),
                               {std::string(k_redis_move_out), key}, now_ms, false, false));
}

/// The key `command` moves out, when it is a `MOVEOUT` record.
[[nodiscard]] inline auto redis_move_out_key(std::span<const std::byte> command)
    -> std::optional<std::string> {
    if (!is_redis_kv_v3_record(command)) {
        return std::nullopt;
    }
    try {
        const auto record = decode_redis_kv_v3_command(command);
        const auto* c = std::get_if<redis_kv_exec_command>(&record);
        if (c == nullptr ||
            static_cast<redis_command_id>(c->_command_id) != redis_command_id::kythira_keyspace ||
            c->_args.size() != 2 || c->_args[0] != k_redis_move_out) {
            return std::nullopt;
        }
        return c->_args[1];
    } catch (const redis_kv_codec_error&) {
        return std::nullopt;
    }
}

/// Applies a `KYTHIRA.KEYSPACE` record; `nullopt` for any other command id.
template<typename Store>
auto apply_redis_keyspace_exec(Store& store, const redis_kv_exec_command& c, std::uint64_t)
    -> std::optional<redis_reply> {
    if (static_cast<redis_command_id>(c._command_id) != redis_command_id::kythira_keyspace) {
        return std::nullopt;
    }
    if (c._args.size() != 2 || c._args[0] != k_redis_move_out) {
        return redis_reply::error("ERR malformed KYTHIRA.KEYSPACE record");
    }
    std::ignore = store.erase(c._args[1]);
    return redis_reply::simple("OK");
}

/// Whether write `command` of `key` may be prepared on a store where
/// `present` says whether `key` is held: every write may, except a
/// `MOVEOUT` of a key that has already left.
template<typename Present>
[[nodiscard]] auto redis_move_out_valid(const std::string& key, std::span<const std::byte> command,
                                        const Present& present) -> bool {
    const auto moved = redis_move_out_key(command);
    return !moved || *moved != key || present(key);
}

/// Whether transaction message `envelope` writes nothing to its host but
/// `MOVEOUT` records: the only writes a migration's source takes once keys
/// move, from a move. Messages that carry no new write (commit, abort,
/// heartbeat, resolution) pass; a message that does not decode passes too,
/// for the host to refuse as it would anyway.
[[nodiscard]] inline auto redis_envelope_only_moves_out(const std::vector<std::byte>& envelope)
    -> bool {
    const auto only = [](const auto& writes) {
        for (const auto& w : writes) {
            if (!redis_move_out_key(w._command)) {
                return false;
            }
        }
        return true;
    };
    try {
        const auto env = decode_txn_envelope<std::string>(envelope);
        if (const auto* p = std::get_if<txn_plain>(&env)) {
            return redis_move_out_key(p->_command).has_value();
        }
        if (const auto* p = std::get_if<txn_one_phase<std::string>>(&env)) {
            return only(p->_writes);
        }
        if (const auto* p = std::get_if<txn_prepare<std::string>>(&env)) {
            return only(p->_writes);
        }
        return true;
    } catch (const std::exception&) {
        return true;
    }
}

}  // namespace kythira
