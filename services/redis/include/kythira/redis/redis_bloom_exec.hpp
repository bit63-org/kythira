// Copyright (c) 2027 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// The `BF.*` commands as `exec` records and reads (redis-general-data-types
/// task 50, Requirement 48.2). The meaning is redis_bloom_cmd.hpp's; this
/// file is the record layout and the store side.
///
/// Every write's record is `key max-bytes` and the client's words after
/// the key: the words are checked at the front end and again in `apply()`
/// (`redis_bloom_cmd::precheck`), so every replica reads them alike.
/// `max-bytes` is the front end's configured collection limit, checked
/// before a filter is made, so a refused size allocates nothing. A write
/// keeps the key's deadline; under the immutable-value rule a filter
/// outside the mutable prefixes may be created, not changed.
///
/// Reads take the client's words after the key and answer in RESP3's
/// shapes; the front end renders them in the client's protocol.

#include <kythira/redis/redis_bloom.hpp>
#include <kythira/redis/redis_bloom_cmd.hpp>
#include <kythira/redis/redis_command_ids.hpp>
#include <kythira/redis/redis_kv_commands.hpp>
#include <kythira/redis/redis_reply.hpp>
#include <kythira/redis/redis_string_exec.hpp>
#include <kythira/redis/redis_value.hpp>

#include <cstdint>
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

namespace redis_bloom_detail {

[[nodiscard]] constexpr auto is_bloom_write(redis_command_id id) noexcept -> bool {
    return redis_bloom_cmd::is_write(id);
}

[[nodiscard]] constexpr auto is_bloom_read(redis_command_id id) noexcept -> bool {
    return redis_bloom_cmd::is_read(id);
}

/// The command's name, as the registry spells it.
[[nodiscard]] constexpr auto bloom_name(redis_command_id id) noexcept -> std::string_view {
    switch (id) {
        case redis_command_id::bf_reserve:
            return "BF.RESERVE";
        case redis_command_id::bf_add:
            return "BF.ADD";
        case redis_command_id::bf_madd:
            return "BF.MADD";
        case redis_command_id::bf_insert:
            return "BF.INSERT";
        case redis_command_id::bf_exists:
            return "BF.EXISTS";
        case redis_command_id::bf_mexists:
            return "BF.MEXISTS";
        case redis_command_id::bf_info:
            return "BF.INFO";
        case redis_command_id::bf_card:
            return "BF.CARD";
        case redis_command_id::bf_debug:
            return "BF.DEBUG";
        case redis_command_id::bf_scandump:
            return "BF.SCANDUMP";
        case redis_command_id::bf_loadchunk:
            return "BF.LOADCHUNK";
        default:
            return {};
    }
}

/// A write's record arguments from the client's `argv`, with `max_bytes`
/// the configured collection limit; the reply when the words are refused
/// before any key is read.
[[nodiscard]] inline auto write_args(redis_command_id id, const std::vector<std::string>& argv,
                                     std::uint64_t max_bytes)
    -> std::variant<std::vector<std::string>, redis_reply> {
    if (auto refused = redis_bloom_cmd::precheck(id, argv)) {
        return std::move(*refused);
    }
    std::vector<std::string> out{argv[1], std::to_string(max_bytes)};
    out.insert(out.end(), argv.begin() + 2, argv.end());
    return out;
}

/// The client's `argv` a record (`key max-bytes rest...`) stands for.
[[nodiscard]] inline auto argv_of(redis_command_id id, const std::vector<std::string>& a)
    -> std::vector<std::string> {
    std::vector<std::string> out{std::string(bloom_name(id)), a[0]};
    out.insert(out.end(), a.begin() + 2, a.end());
    return out;
}

}  // namespace redis_bloom_detail

/// The read of `BF.*` command `id` on `c` (null: no key). `wrong_type`:
/// the key holds another type. `args` are the client's words after the
/// key.
[[nodiscard]] inline auto evaluate_redis_bloom_read(const redis_bloom::chain* c, bool wrong_type,
                                                    redis_command_id id,
                                                    std::span<const std::string> args)
    -> redis_reply {
    std::vector<std::string> argv{std::string(redis_bloom_detail::bloom_name(id)), std::string{}};
    argv.insert(argv.end(), args.begin(), args.end());
    if (auto refused = redis_bloom_cmd::precheck(id, argv)) {
        return std::move(*refused);
    }
    return redis_bloom_cmd::read(id, argv, c, wrong_type);
}

/// Applies one `BF.*` `exec` record at command time `t`; `nullopt` for an
/// id this file does not apply. `Store` is `apply_redis_stream_exec`'s.
template<typename Store>
auto apply_redis_bloom_exec(Store& store, const redis_kv_exec_command& c, std::uint64_t t)
    -> std::optional<redis_reply> {
    using namespace redis_bloom_detail;
    const auto id = static_cast<redis_command_id>(c._command_id);
    if (!is_bloom_write(id)) {
        return std::nullopt;
    }
    const auto& a = c._args;
    const auto malformed = [] {
        return redis_reply::error(std::string(redis_string_detail::k_syntax));
    };
    auto e = store.find(a.empty() ? std::string{} : a[0]);
    if (e && e->_expire_at_ms != 0 && e->_expire_at_ms <= t) {
        e = nullptr;
    }
    using handle_type = decltype(e);
    using entry_type = std::remove_cvref_t<decltype(*std::declval<handle_type>())>;
    if constexpr (!requires(entry_type x) { x._bloom; }) {
        return redis_reply::error("ERR Bloom filters are not supported on this store");
    } else {
        if (a.size() < 2) {
            return malformed();
        }
        const auto limit = redis_string_detail::parse_u64(a[1]);
        if (!limit) {
            return malformed();
        }
        const auto argv = argv_of(id, a);
        const bool wrong = e && redis_entry_type(*e) != redis_value_type::bloom;
        const redis_bloom::chain* cur = e && !wrong ? e->_bloom.get() : nullptr;
        auto out = redis_bloom_cmd::write(id, argv, cur, wrong, *limit);
        if (!out._next) {
            return std::move(out._reply);
        }
        if (cur != nullptr && !redis_string_detail::may_mutate_key(c, 0)) {
            return redis_reply::error(std::string(redis_string_detail::k_conflict));
        }
        auto next = std::make_shared<entry_type>();
        next->_type = redis_value_type::bloom;
        next->_expire_at_ms = e ? e->_expire_at_ms : 0;
        next->_bloom = std::make_shared<const redis_bloom::chain>(std::move(*out._next));
        store.put_entry(a[0], std::move(next));
        return std::move(out._reply);
    }
}

}  // namespace kythira
