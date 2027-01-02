// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file redis_txn_keyspace.hpp
/// @brief Transaction keys that name a key space
///        (.kiro/specs/redis-general-data-types/ task 33, design Component
///        16 "Task 33 design").
///
/// A keyspace migration moves a key from one key space's multi-Raft host to
/// the other's in one transaction, so one transaction spans two hosts. Each
/// host keeps its own keys bare: its intents, records and plain writes
/// compare the same bytes they always did. A key of the *other* host
/// travels as `k_foreign_prefix || u8 keyspace || key`, so a host can tell
/// such a key from its own: its resolver sends a check of a foreign
/// primary back through the gateway (`multi_raft_config::foreign_txn_send`)
/// instead of routing it locally.
///
/// The same rule names keys at the gateway, relative to its *active* key
/// space: a bare key is the active host's, a prefixed one the host it
/// names. `relative` turns a key from one frame into another (the gateway's
/// into a host's for a send, a host's into the gateway's for its answer),
/// and `envelope_for`/`result_for` do it for every key an envelope or a
/// result carries.
///
/// A user key that itself starts with `k_foreign_prefix` would be read as
/// foreign when it is a transaction's primary. The prefix starts with two
/// `0xFF` bytes and spells `kythira-keyspace:`, so no real key collides by
/// accident.

#include <kythira/redis/redis_key_order.hpp>

#include <raft/txn_envelope.hpp>

#include <optional>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <variant>
#include <vector>

namespace kythira::redis_txn_keyspace {

inline constexpr std::string_view k_foreign_prefix =
    "\xff\xff"
    "kythira-keyspace:";

/// `key` of host `ks`, named from a frame where it is foreign.
[[nodiscard]] inline auto foreign(redis_keyspace ks, std::string_view key) -> std::string {
    std::string out;
    out.reserve(k_foreign_prefix.size() + 1 + key.size());
    out += k_foreign_prefix;
    out += static_cast<char>(static_cast<std::uint8_t>(ks));
    out += key;
    return out;
}

[[nodiscard]] inline auto is_foreign(std::string_view key) -> bool {
    if (key.size() <= k_foreign_prefix.size() || !key.starts_with(k_foreign_prefix)) {
        return false;
    }
    // The ordered and slot keyspaces (task 33), or a database's key space
    // (task 44).
    const auto tag = static_cast<redis_keyspace>(key[k_foreign_prefix.size()]);
    return static_cast<std::uint8_t>(tag) <= static_cast<std::uint8_t>(redis_keyspace::slot) ||
           redis_keyspace_space(tag).has_value();
}

/// The host `key` belongs to, seen from a frame whose bare keys are
/// `frame`'s, and the key itself.
/// Database 0's key space has two names (task 44): `ordered`, the frame
/// its own host and a gateway in database 0 name keys in, and the tag of
/// key space 0, which a gateway in another database names it by. Both are
/// one host.
[[nodiscard]] constexpr auto same_host(redis_keyspace a, redis_keyspace b) noexcept -> bool {
    const auto zero = [](redis_keyspace ks) {
        return ks == redis_keyspace::ordered || ks == redis_space_keyspace(0);
    };
    return a == b || (zero(a) && zero(b));
}

[[nodiscard]] inline auto owner(std::string_view key, redis_keyspace frame)
    -> std::pair<redis_keyspace, std::string> {
    if (!is_foreign(key)) {
        return {frame, std::string(key)};
    }
    auto ks = static_cast<redis_keyspace>(static_cast<std::uint8_t>(key[k_foreign_prefix.size()]));
    // In a database's frame `ordered` is database 0's key space, not the
    // frame's own (which the thread's database scope would make it).
    if (ks == redis_keyspace::ordered && redis_keyspace_space(frame)) {
        ks = redis_space_keyspace(0);
    }
    return {ks, std::string(key.substr(k_foreign_prefix.size() + 1))};
}

/// `key`, named in frame `from`, named in frame `to`.
[[nodiscard]] inline auto relative(std::string_view key, redis_keyspace from, redis_keyspace to)
    -> std::string {
    auto [ks, bare] = owner(key, from);
    return same_host(ks, to) ? std::move(bare) : foreign(ks, bare);
}

/// Every key `env` carries (writes, read keys, primaries, cleanup items),
/// named in frame `to` instead of `from`.
[[nodiscard]] inline auto envelope_for(txn_envelope<std::string> env, redis_keyspace from,
                                       redis_keyspace to) -> txn_envelope<std::string> {
    const auto r = [&](std::string& k) { k = relative(k, from, to); };
    const auto writes = [&](std::vector<txn_write<std::string>>& ws) {
        for (auto& w : ws) {
            r(w._key);
        }
    };
    const auto keys = [&](std::vector<std::string>& ks) {
        for (auto& k : ks) {
            r(k);
        }
    };
    std::visit(
        [&](auto& op) {
            using op_type = std::decay_t<decltype(op)>;
            if constexpr (std::is_same_v<op_type, txn_one_phase<std::string>>) {
                writes(op._writes);
            } else if constexpr (std::is_same_v<op_type, txn_prepare<std::string>>) {
                r(op._primary);
                writes(op._writes);
                keys(op._read_keys);
            } else if constexpr (std::is_same_v<op_type, txn_commit_primary<std::string>> ||
                                 std::is_same_v<op_type, txn_heartbeat<std::string>> ||
                                 std::is_same_v<op_type, txn_check_and_resolve<std::string>>) {
                r(op._primary);
            } else if constexpr (std::is_same_v<op_type, txn_commit_secondary<std::string>>) {
                keys(op._keys);
            } else if constexpr (std::is_same_v<op_type, txn_abort<std::string>>) {
                r(op._primary);
                keys(op._keys);
            } else if constexpr (std::is_same_v<op_type, txn_cleanup<std::string>>) {
                for (auto& item : op._items) {
                    r(item._primary);
                }
            }
        },
        env);
    return env;
}

/// Every key `res` carries (the conflicting key, its holder's primary, the
/// validated keys), named in frame `to` instead of `from`.
[[nodiscard]] inline auto result_for(txn_result<std::string> res, redis_keyspace from,
                                     redis_keyspace to) -> txn_result<std::string> {
    // `_key` means something only for the conflict statuses, and an empty
    // key is a key, so the others are left alone.
    if (res._status == txn_result_status::write_conflict ||
        res._status == txn_result_status::key_locked ||
        res._status == txn_result_status::read_conflict) {
        res._key = relative(res._key, from, to);
    }
    if (res._holder) {
        res._holder->_primary = relative(res._holder->_primary, from, to);
    }
    for (auto& v : res._validations) {
        v._key = relative(v._key, from, to);
    }
    return res;
}

/// The bytes of `envelope`, named in frame `to` instead of `from`.
[[nodiscard]] inline auto envelope_bytes_for(const std::vector<std::byte>& envelope,
                                             redis_keyspace from, redis_keyspace to)
    -> std::vector<std::byte> {
    if (from == to) {
        return envelope;
    }
    return encode_txn_envelope<std::string>(
        envelope_for(decode_txn_envelope<std::string>(envelope), from, to));
}

/// The bytes of `result`, named in frame `to` instead of `from`.
[[nodiscard]] inline auto result_bytes_for(const std::vector<std::byte>& result,
                                           redis_keyspace from, redis_keyspace to)
    -> std::vector<std::byte> {
    if (from == to) {
        return result;
    }
    return encode_txn_result<std::string>(
        result_for(decode_txn_result<std::string>(result), from, to));
}

}  // namespace kythira::redis_txn_keyspace
