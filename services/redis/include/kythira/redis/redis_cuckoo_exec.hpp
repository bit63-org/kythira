// Copyright (c) 2027 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// The `CF.*` commands as `exec` records and reads (redis-general-data-types
/// task 50, Requirement 48.2). The meaning is redis_cuckoo_cmd.hpp's; this
/// file is the record layout and the store side, laid out as the Bloom
/// filter's (redis_bloom_exec.hpp): a write's record is `key max-bytes`
/// and the client's words after the key, rechecked in `apply()`; a write
/// keeps the key's deadline and obeys the immutable-value rule. Reads
/// take the client's words after the key and answer in RESP3's shapes.

#include <kythira/redis/redis_command_ids.hpp>
#include <kythira/redis/redis_cuckoo.hpp>
#include <kythira/redis/redis_cuckoo_cmd.hpp>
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

namespace redis_cuckoo_detail {

[[nodiscard]] constexpr auto is_cuckoo_write(redis_command_id id) noexcept -> bool {
    return redis_cuckoo_cmd::is_write(id);
}

[[nodiscard]] constexpr auto is_cuckoo_read(redis_command_id id) noexcept -> bool {
    return redis_cuckoo_cmd::is_read(id);
}

/// The command's name, as the registry spells it.
[[nodiscard]] constexpr auto cuckoo_name(redis_command_id id) noexcept -> std::string_view {
    const auto* info = find_redis_command(id);
    return info != nullptr ? info->name : std::string_view{};
}

/// A write's record arguments from the client's `argv`, with `max_bytes`
/// the configured collection limit; the reply when the words are refused
/// before any key is read.
[[nodiscard]] inline auto write_args(redis_command_id id, const std::vector<std::string>& argv,
                                     std::uint64_t max_bytes)
    -> std::variant<std::vector<std::string>, redis_reply> {
    if (auto refused = redis_cuckoo_cmd::precheck(id, argv)) {
        return std::move(*refused);
    }
    std::vector<std::string> out{argv[1], std::to_string(max_bytes)};
    out.insert(out.end(), argv.begin() + 2, argv.end());
    return out;
}

/// The client's `argv` a record (`key max-bytes rest...`) stands for.
[[nodiscard]] inline auto argv_of(redis_command_id id, const std::vector<std::string>& a)
    -> std::vector<std::string> {
    std::vector<std::string> out{std::string(cuckoo_name(id)), a[0]};
    out.insert(out.end(), a.begin() + 2, a.end());
    return out;
}

}  // namespace redis_cuckoo_detail

/// The read of `CF.*` command `id` on `f` (null: no key). `wrong_type`:
/// the key holds another type. `args` are the client's words after the
/// key.
[[nodiscard]] inline auto evaluate_redis_cuckoo_read(const redis_cuckoo::filter* f, bool wrong_type,
                                                     redis_command_id id,
                                                     std::span<const std::string> args)
    -> redis_reply {
    std::vector<std::string> argv{std::string(redis_cuckoo_detail::cuckoo_name(id)), std::string{}};
    argv.insert(argv.end(), args.begin(), args.end());
    if (auto refused = redis_cuckoo_cmd::precheck(id, argv)) {
        return std::move(*refused);
    }
    return redis_cuckoo_cmd::read(id, argv, f, wrong_type);
}

/// Applies one `CF.*` `exec` record at command time `t`; `nullopt` for an
/// id this file does not apply. `Store` is `apply_redis_stream_exec`'s.
template<typename Store>
auto apply_redis_cuckoo_exec(Store& store, const redis_kv_exec_command& c, std::uint64_t t)
    -> std::optional<redis_reply> {
    using namespace redis_cuckoo_detail;
    const auto id = static_cast<redis_command_id>(c._command_id);
    if (!is_cuckoo_write(id)) {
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
    if constexpr (!requires(entry_type x) { x._cuckoo; }) {
        return redis_reply::error("ERR cuckoo filters are not supported on this store");
    } else {
        if (a.size() < 2) {
            return malformed();
        }
        const auto limit = redis_string_detail::parse_u64(a[1]);
        if (!limit) {
            return malformed();
        }
        const auto argv = argv_of(id, a);
        const bool wrong = e && redis_entry_type(*e) != redis_value_type::cuckoo;
        const redis_cuckoo::filter* cur = e && !wrong ? e->_cuckoo.get() : nullptr;
        auto out = redis_cuckoo_cmd::write(id, argv, cur, wrong, *limit);
        if (!out._next) {
            return std::move(out._reply);
        }
        if (cur != nullptr && !redis_string_detail::may_mutate_key(c, 0)) {
            return redis_reply::error(std::string(redis_string_detail::k_conflict));
        }
        auto next = std::make_shared<entry_type>();
        next->_type = redis_value_type::cuckoo;
        next->_expire_at_ms = e ? e->_expire_at_ms : 0;
        next->_cuckoo = std::make_shared<const redis_cuckoo::filter>(std::move(*out._next));
        store.put_entry(a[0], std::move(next));
        return std::move(out._reply);
    }
}

}  // namespace kythira
