// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file redis_load_exec.hpp
/// The record the migration key writer commits for a batch of keys
/// (.kiro/specs/redis-migration-tooling/ task 2, design Component 2 "Key
/// writer"; Requirements 1.3, 3.3-3.5).
///
/// An import, a full sync or a bulk copy writes keys by the thousand. One
/// `RESTORE` record per key would cost one Raft entry each, so the key
/// writer groups the keys of one group into one `exec` record of
/// `KYTHIRA.LOAD`:
///
/// | arguments                                                         | reply |
/// |-------------------------------------------------------------------|-------|
/// | mode key expire-at-ms type count element*count [key ...]          | one entry per key |
///
/// `mode` is `R` (replace a live key) or `S` (leave a live key and answer
/// `BUSYKEY` for it). Each key's run is `KYTHIRA.INSTALL`'s value
/// (redis_install_exec.hpp) with its element count in front, so the keys
/// can be found without decoding the values. The deadline is absolute; `0`
/// is none. Each key answers on its own:
///
/// - `OK`: installed;
/// - `EXPIRED`: its deadline is at or before the record's time `t`, so
///   nothing is installed; under `R` a key already there is removed, since
///   the source no longer holds one;
/// - `BUSYKEY Target key name already exists.`: under `S`, a live key;
/// - the immutable-value conflict: the rule is on and the key's mutable
///   bit is clear (Requirement 3.5).
///
/// A malformed record (only a bug can propose one) answers one error and
/// changes nothing: every run is parsed before any key is touched. Keys
/// in several groups commit as one multi-Raft transaction when
/// transactions are on (the front end's cross-group path evaluates this
/// same applier against the transaction's view).

#include <kythira/redis/redis_command_ids.hpp>
#include <kythira/redis/redis_format_level.hpp>
#include <kythira/redis/redis_install_exec.hpp>
#include <kythira/redis/redis_kv_commands.hpp>
#include <kythira/redis/redis_reply.hpp>
#include <kythira/redis/redis_string_exec.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

namespace kythira {

/// What `KYTHIRA.LOAD` does with a key that is already live.
enum class redis_load_mode : char {
    replace = 'R',
    skip = 'S',
};

/// One key of a batch: its value as `KYTHIRA.INSTALL` carries it (`type`
/// is `string`, `hash`, `set` or `list`; hash fields and set members in
/// byte order) and its absolute deadline (`0`: none).
struct redis_load_item {
    std::string _key;
    std::uint64_t _expire_at_ms = 0;
    std::string _type;
    std::vector<std::string> _elements;
};

inline constexpr std::string_view k_redis_load_busykey = "BUSYKEY Target key name already exists.";
inline constexpr std::string_view k_redis_load_expired = "EXPIRED";
/// The answer a writer gives a sorted set whose group is below
/// `k_redis_zset_level`; key writers count it as `unsupported`.
inline constexpr std::string_view k_redis_load_zset_level_error =
    "ERR sorted sets need format level 8 (KYTHIRA.FORMAT UPGRADE 8)";

/// The same for a stream, whose group is below `k_redis_stream_level`.
inline constexpr std::string_view k_redis_load_stream_level_error =
    "ERR streams need format level 9 (KYTHIRA.FORMAT UPGRADE 9)";

/// The same for a stream with consumer groups, below
/// `k_redis_stream_group_level`.
inline constexpr std::string_view k_redis_load_stream_group_level_error =
    "ERR stream consumer groups need format level 10 (KYTHIRA.FORMAT UPGRADE 10)";
inline constexpr std::string_view k_redis_load_hash_ttl_level_error =
    "ERR hash field expirations need format level 13 (KYTHIRA.FORMAT UPGRADE 13)";
/// The same for a JSON document (task 49), below `k_redis_json_level`.
inline constexpr std::string_view k_redis_load_json_level_error =
    "ERR JSON documents need format level 16 (KYTHIRA.FORMAT UPGRADE 16)";
/// The same for a probabilistic type's value (task 50), below
/// `k_redis_probabilistic_level`.
inline constexpr std::string_view k_redis_load_probabilistic_level_error =
    "ERR probabilistic types need format level 17 (KYTHIRA.FORMAT UPGRADE 17)";

/// Sends `items` as one `KYTHIRA.LOAD` batch through `send`, unless the
/// target group's format `level` is known and too low for some of them:
/// a sorted set needs `k_redis_zset_level`, a stream
/// `k_redis_stream_level` and one with consumer groups
/// `k_redis_stream_group_level`. A group's apply refuses such a batch whole (it
/// cannot hold the record), so one such value would fail every key beside
/// it; here each is answered its level error
/// (`k_redis_load_zset_level_error`, `k_redis_load_stream_level_error`)
/// and only the rest is sent. `items` stays as it was: the caller reads it
/// again to match the replies.
template<typename Send>
auto redis_load_write_at_level(std::optional<std::uint16_t> level,
                               const std::vector<redis_load_item>& items, Send&& send)
    -> std::vector<redis_reply> {
    const auto refusal = [&](const redis_load_item& it) -> std::optional<std::string_view> {
        if (!level) {
            return std::nullopt;
        }
        if (it._type == "zset" && *level < k_redis_zset_level) {
            return k_redis_load_zset_level_error;
        }
        if (it._type == "stream" && *level < k_redis_stream_level) {
            return k_redis_load_stream_level_error;
        }
        if (it._type == "hashttl" && *level < k_redis_hash_ttl_level) {
            return k_redis_load_hash_ttl_level_error;
        }
        if (it._type == "json" && *level < k_redis_json_level) {
            return k_redis_load_json_level_error;
        }
        if ((it._type == "bloom" || it._type == "cuckoo") && *level < k_redis_probabilistic_level) {
            return k_redis_load_probabilistic_level_error;
        }
        if (it._type == "stream" && *level < k_redis_stream_group_level &&
            it._elements.size() > 5 && it._elements[5] != "0") {
            return k_redis_load_stream_group_level_error;
        }
        return std::nullopt;
    };
    if (std::ranges::none_of(items,
                             [&](const redis_load_item& it) { return refusal(it).has_value(); })) {
        return std::forward<Send>(send)(items);
    }
    std::vector<redis_load_item> rest;
    std::vector<std::size_t> where;
    std::vector<redis_reply> out(items.size(), redis_reply::null());
    for (std::size_t i = 0; i < items.size(); ++i) {
        if (const auto why = refusal(items[i])) {
            out[i] = redis_reply::error(std::string(*why));
        } else {
            where.push_back(i);
            rest.push_back(items[i]);
        }
    }
    if (rest.empty()) {
        return out;
    }
    auto got = std::forward<Send>(send)(rest);
    for (std::size_t j = 0; j < where.size(); ++j) {
        out[where[j]] = j < got.size() ? std::move(got[j]) : redis_reply::error("ERR no reply");
    }
    return out;
}

/// The `KYTHIRA.LOAD` arguments for `items`.
[[nodiscard]] inline auto make_redis_load_args(redis_load_mode mode,
                                               const std::vector<redis_load_item>& items)
    -> std::vector<std::string> {
    std::size_t n = 1;
    for (const auto& it : items) {
        n += 4 + it._elements.size();
    }
    std::vector<std::string> out;
    out.reserve(n);
    out.emplace_back(1, static_cast<char>(mode));
    for (const auto& it : items) {
        out.push_back(it._key);
        out.push_back(std::to_string(it._expire_at_ms));
        out.push_back(it._type);
        out.push_back(std::to_string(it._elements.size()));
        out.insert(out.end(), it._elements.begin(), it._elements.end());
    }
    return out;
}

namespace redis_load_detail {

/// One key's run inside the arguments.
struct run {
    std::size_t _key = 0;    ///< index of the key argument
    std::size_t _first = 0;  ///< index of the first element
    std::size_t _count = 0;
    std::uint64_t _expire = 0;
};

/// The runs of a `KYTHIRA.LOAD` argument list; `nullopt` when it is
/// malformed (no mode, a bad number, a count past the end, no key).
[[nodiscard]] inline auto parse_runs(const std::vector<std::string>& a)
    -> std::optional<std::vector<run>> {
    if (a.empty() || (a[0] != "R" && a[0] != "S")) {
        return std::nullopt;
    }
    std::vector<run> out;
    std::size_t i = 1;
    while (i < a.size()) {
        if (a.size() - i < 4) {
            return std::nullopt;
        }
        run r;
        r._key = i;
        const auto expire = redis_install_detail::parse_u64_exact(a[i + 1]);
        const auto count = redis_install_detail::parse_u64_exact(a[i + 3]);
        if (!expire || !count) {
            return std::nullopt;
        }
        r._expire = *expire;
        r._first = i + 4;
        if (*count > a.size() - r._first) {
            return std::nullopt;
        }
        r._count = static_cast<std::size_t>(*count);
        out.push_back(r);
        i = r._first + r._count;
    }
    if (out.empty()) {
        return std::nullopt;
    }
    return out;
}

}  // namespace redis_load_detail

/// The positions of a `KYTHIRA.LOAD` record's keys, in bitmap order;
/// empty when the arguments are malformed.
[[nodiscard]] inline auto redis_load_key_positions(const std::vector<std::string>& args)
    -> std::vector<std::size_t> {
    std::vector<std::size_t> out;
    if (auto runs = redis_load_detail::parse_runs(args)) {
        out.reserve(runs->size());
        for (const auto& r : *runs) {
            out.push_back(r._key);
        }
    }
    return out;
}

/// Applies a `KYTHIRA.LOAD` record at command time `t`; `nullopt` for any
/// other command id. `Store` is the interface the other appliers take.
template<typename Store>
auto apply_redis_load_exec(Store& store, const redis_kv_exec_command& c, std::uint64_t t)
    -> std::optional<redis_reply> {
    if (static_cast<redis_command_id>(c._command_id) != redis_command_id::kythira_load) {
        return std::nullopt;
    }
    const auto& a = c._args;
    const auto runs = redis_load_detail::parse_runs(a);
    if (!runs) {
        return redis_reply::error("ERR malformed KYTHIRA.LOAD record");
    }
    using entry_type = std::remove_cvref_t<decltype(*store.find(a[0]))>;
    using entry_ptr =
        decltype(redis_install_detail::make_entry<entry_type>(a[0], 0, a.begin(), a.begin()));
    std::vector<entry_ptr> entries;
    entries.reserve(runs->size());
    for (const auto& r : *runs) {
        const auto first = a.begin() + static_cast<std::ptrdiff_t>(r._first);
        auto e = redis_install_detail::make_entry<entry_type>(
            a[r._key + 2], r._expire, first, first + static_cast<std::ptrdiff_t>(r._count));
        if (!e) {
            return redis_reply::error("ERR malformed KYTHIRA.LOAD record");
        }
        entries.push_back(std::move(e));
    }
    const bool replace = a[0] == "R";
    std::vector<redis_reply> replies;
    replies.reserve(runs->size());
    for (std::size_t i = 0; i < runs->size(); ++i) {
        const auto& r = (*runs)[i];
        const std::string& key = a[r._key];
        auto existing = store.find(key);
        const bool live = existing && (existing->_expire_at_ms == 0 || existing->_expire_at_ms > t);
        if (live && !replace) {
            replies.push_back(redis_reply::error(std::string(k_redis_load_busykey)));
            continue;
        }
        if (live && !redis_string_detail::may_mutate_key(c, i)) {
            replies.push_back(redis_reply::error(std::string(redis_string_detail::k_conflict)));
            continue;
        }
        if (r._expire != 0 && r._expire <= t) {
            if (existing && replace) {
                (void)store.erase(key);
            }
            replies.push_back(redis_reply::simple(std::string(k_redis_load_expired)));
            continue;
        }
        store.put_entry(key, std::move(entries[i]));
        replies.push_back(redis_reply::simple("OK"));
    }
    return redis_reply::array(std::move(replies));
}

}  // namespace kythira
