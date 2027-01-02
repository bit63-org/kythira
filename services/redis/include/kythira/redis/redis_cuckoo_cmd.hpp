// Copyright (c) 2027 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// The `CF.*` commands' meaning on one key (redis-general-data-types task
/// 50, Requirement 48.2), free of any store, as RedisBloom 8.0 answers
/// them, quirks included:
///
/// - `CF.RESERVE` finds `MAXITERATIONS`, `BUCKETSIZE` and `EXPANSION`
///   anywhere among its words, the key and values too, the first of each
///   winning, ignores pairs it does not know, and wants an odd word count.
///   It checks the capacity's digits, then each option in that order, then
///   the capacity's range, which depends on the bucket size. The expansion
///   is rounded up to a power of two.
/// - `CF.INSERT` and `CF.INSERTNX` read an option by its first letter
///   alone (`C`apacity, `N`ocreate, `I`tems, any case), the last of each
///   winning; everything after the items word is an item.
/// - A filter of 32 filters refuses every add, of an item already there
///   too, with "Maximum expansions reached".
/// - Lookups answer 0 for a key of another type; `CF.DEL` answers "Not
///   found" for it and for a missing key, `CF.COMPACT` "Cuckoo filter was
///   not found". Most errors have no `ERR` prefix.
/// - `CF.SCANDUMP` of a filter holding no items answers the end at once.
///
/// Replies are built in RESP3's shapes (booleans, `CF.INFO`'s map), but
/// for `CF.INSERT`, whose RESP2 answer for a full filter is -1 and RESP3's
/// false: it is built as RESP2's integers and `shaped` turns them into
/// booleans for RESP3.

#include <kythira/redis/redis_bloom_cmd.hpp>
#include <kythira/redis/redis_command_ids.hpp>
#include <kythira/redis/redis_cuckoo.hpp>
#include <kythira/redis/redis_reply.hpp>
#include <kythira/redis/redis_string_exec.hpp>
#include <kythira/redis/redis_value.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

namespace kythira::redis_cuckoo_cmd {

using redis_bloom_cmd::arg_index;
using redis_bloom_cmd::upper;
using redis_bloom_cmd::wrong_arity;
using redis_cuckoo::filter;
using redis_string_detail::parse_int64;

inline constexpr std::string_view k_not_found = "ERR not found";
inline constexpr std::string_view k_exists = "ERR item exists";
inline constexpr std::string_view k_full = "Filter is full";
inline constexpr std::string_view k_max_filters = "Maximum expansions reached";

[[nodiscard]] constexpr auto owns(redis_command_id id) noexcept -> bool {
    const auto n = static_cast<std::uint32_t>(id);
    return n >= static_cast<std::uint32_t>(redis_command_id::cf_add) &&
           n <= static_cast<std::uint32_t>(redis_command_id::cf_scandump);
}

[[nodiscard]] constexpr auto is_write(redis_command_id id) noexcept -> bool {
    switch (id) {
        case redis_command_id::cf_reserve:
        case redis_command_id::cf_add:
        case redis_command_id::cf_addnx:
        case redis_command_id::cf_insert:
        case redis_command_id::cf_insertnx:
        case redis_command_id::cf_del:
        case redis_command_id::cf_compact:
        case redis_command_id::cf_loadchunk:
            return true;
        default:
            return false;
    }
}

[[nodiscard]] constexpr auto is_read(redis_command_id id) noexcept -> bool {
    return owns(id) && !is_write(id);
}

/// Whether the argument count fits (`argv` with the command name).
[[nodiscard]] inline auto arity_ok(redis_command_id id, std::size_t argc) noexcept -> bool {
    switch (id) {
        case redis_command_id::cf_reserve:
            return argc >= 3 && (argc % 2) == 1;
        case redis_command_id::cf_add:
        case redis_command_id::cf_addnx:
        case redis_command_id::cf_exists:
        case redis_command_id::cf_count:
        case redis_command_id::cf_del:
        case redis_command_id::cf_scandump:
            return argc == 3;
        case redis_command_id::cf_mexists:
            return argc >= 3;
        case redis_command_id::cf_insert:
        case redis_command_id::cf_insertnx:
            return argc >= 4;
        case redis_command_id::cf_info:
        case redis_command_id::cf_debug:
        case redis_command_id::cf_compact:
            return argc == 2;
        case redis_command_id::cf_loadchunk:
            return argc == 4;
        default:
            return false;
    }
}

/// A filter's creation options.
struct create_options {
    std::uint64_t _capacity = redis_cuckoo::k_default_capacity;
    std::uint64_t _bucket_size = redis_cuckoo::k_default_bucket_size;
    std::uint64_t _iterations = redis_cuckoo::k_default_iterations;
    std::uint64_t _expansion = redis_cuckoo::k_default_expansion;
};

/// `CF.RESERVE`'s words read as the module does, or its refusal.
[[nodiscard]] inline auto parse_reserve(std::span<const std::string> argv)
    -> std::variant<create_options, redis_reply> {
    create_options o;
    const auto capacity = parse_int64(argv[2]);
    if (!capacity) {
        return redis_reply::error("Bad capacity");
    }
    // Each option: its value after the first word naming it, anywhere.
    struct option {
        std::string_view _word;
        std::int64_t _min;
        std::int64_t _max;
        std::uint64_t* _into;
    };
    const std::array<option, 3> options{{
        {"MAXITERATIONS", 1, static_cast<std::int64_t>(redis_cuckoo::k_max_iterations),
         &o._iterations},
        {"BUCKETSIZE", 1, static_cast<std::int64_t>(redis_cuckoo::k_max_bucket_size),
         &o._bucket_size},
        {"EXPANSION", 0, static_cast<std::int64_t>(redis_cuckoo::k_max_expansion), &o._expansion},
    }};
    for (const auto& opt : options) {
        const auto at = arg_index(argv, opt._word);
        if (!at) {
            continue;
        }
        const auto v = *at + 1 < argv.size() ? parse_int64(argv[*at + 1]) : std::nullopt;
        if (!v) {
            return redis_reply::error("Couldn't parse " + std::string(opt._word));
        }
        if (*v < opt._min || *v > opt._max) {
            return redis_reply::error(std::string(opt._word) + ": value must be in the range [" +
                                      std::to_string(opt._min) + ", " + std::to_string(opt._max) +
                                      "]");
        }
        *opt._into = static_cast<std::uint64_t>(*v);
    }
    if (*capacity < static_cast<std::int64_t>(o._bucket_size * 2) ||
        *capacity > static_cast<std::int64_t>(redis_cuckoo::k_max_capacity)) {
        return redis_reply::error("Capacity must be in the range [2 * BUCKETSIZE, 1073741824]");
    }
    o._capacity = static_cast<std::uint64_t>(*capacity);
    return o;
}

/// `CF.INSERT`'s options, and where its items start.
struct insert_request {
    std::uint64_t _capacity = redis_cuckoo::k_default_capacity;
    bool _nocreate = false;
    std::size_t _items = 0;
};

[[nodiscard]] inline auto parse_insert(std::span<const std::string> argv)
    -> std::variant<insert_request, redis_reply> {
    insert_request r;
    for (std::size_t i = 2; i < argv.size(); ++i) {
        const char first = argv[i].empty() ? '\0' : upper(argv[i].substr(0, 1))[0];
        if (first == 'C') {
            if (++i == argv.size()) {
                return wrong_arity(argv[0]);
            }
            const auto c = parse_int64(argv[i]);
            if (!c) {
                return redis_reply::error("Bad capacity");
            }
            if (*c < static_cast<std::int64_t>(redis_cuckoo::k_default_bucket_size * 2) ||
                *c > static_cast<std::int64_t>(redis_cuckoo::k_max_capacity)) {
                return redis_reply::error(
                    "Capacity must be in the range [cf-bucket-size * 2, 1073741824]");
            }
            r._capacity = static_cast<std::uint64_t>(*c);
        } else if (first == 'N') {
            r._nocreate = true;
        } else if (first == 'I') {
            if (i + 1 == argv.size()) {
                return wrong_arity(argv[0]);
            }
            r._items = i + 1;
            return r;
        } else {
            return redis_reply::error("Unknown argument received");
        }
    }
    return wrong_arity(argv[0]);
}

/// The refusal a command gives before its key is read: its argument
/// count and the words the module reads first.
[[nodiscard]] inline auto precheck(redis_command_id id, std::span<const std::string> argv)
    -> std::optional<redis_reply> {
    if (!arity_ok(id, argv.size())) {
        return wrong_arity(argv[0]);
    }
    if (id == redis_command_id::cf_reserve) {
        auto parsed = parse_reserve(argv);
        if (auto* r = std::get_if<redis_reply>(&parsed)) {
            return std::move(*r);
        }
    }
    if (id == redis_command_id::cf_insert || id == redis_command_id::cf_insertnx) {
        auto parsed = parse_insert(argv);
        if (auto* r = std::get_if<redis_reply>(&parsed)) {
            return std::move(*r);
        }
    }
    if (id == redis_command_id::cf_scandump) {
        const auto c = parse_int64(argv[2]);
        if (!c || *c < 0) {
            return redis_reply::error("Invalid position");
        }
    }
    if (id == redis_command_id::cf_loadchunk) {
        const auto c = parse_int64(argv[2]);
        if (!c || *c == 0) {
            return redis_reply::error("Invalid position");
        }
    }
    return std::nullopt;
}

/// What a write leaves: its reply, and the key's new filter when it
/// changed (`nullopt`: the key stays as it was).
struct write_result {
    redis_reply _reply;
    std::optional<filter> _next;
};

namespace detail {

using redis_bloom_cmd::detail::too_big;

/// A new filter of `o` that fits `max_bytes`, or the refusal; a refused
/// size allocates nothing.
[[nodiscard]] inline auto create(const create_options& o, std::uint64_t max_bytes)
    -> std::variant<filter, redis_reply> {
    if (filter::made_bytes(o._capacity, o._bucket_size) > max_bytes) {
        return too_big(max_bytes);
    }
    return filter::make(o._capacity, o._bucket_size, o._iterations, o._expansion);
}

}  // namespace detail

/// A write's meaning: `argv` is the client's words (the command's name
/// first), `cur` the key's filter (null when missing), `wrong` whether
/// the key holds another type, `max_bytes` the collection byte limit.
[[nodiscard]] inline auto write(redis_command_id id, std::span<const std::string> argv,
                                const filter* cur, bool wrong, std::uint64_t max_bytes)
    -> write_result {
    if (auto refused = precheck(id, argv)) {
        return {std::move(*refused), std::nullopt};
    }
    const auto fail = [](std::string_view text) {
        return write_result{redis_reply::error(std::string(text)), std::nullopt};
    };
    switch (id) {
        case redis_command_id::cf_reserve: {
            const auto o = std::get<create_options>(parse_reserve(argv));
            if (wrong) {
                return fail(k_redis_wrongtype);
            }
            if (cur != nullptr) {
                return fail(k_exists);
            }
            auto made = detail::create(o, max_bytes);
            if (auto* r = std::get_if<redis_reply>(&made)) {
                return {std::move(*r), std::nullopt};
            }
            return {redis_reply::simple("OK"), std::get<filter>(std::move(made))};
        }
        case redis_command_id::cf_add:
        case redis_command_id::cf_addnx:
        case redis_command_id::cf_insert:
        case redis_command_id::cf_insertnx: {
            if (wrong) {
                return fail(k_redis_wrongtype);
            }
            const bool multi =
                id == redis_command_id::cf_insert || id == redis_command_id::cf_insertnx;
            const bool unique =
                id == redis_command_id::cf_addnx || id == redis_command_id::cf_insertnx;
            create_options o;
            std::size_t first = 2;
            if (multi) {
                const auto r = std::get<insert_request>(parse_insert(argv));
                if (cur == nullptr && r._nocreate) {
                    return fail(k_not_found);
                }
                o._capacity = r._capacity;
                first = r._items;
            }
            filter f;
            bool changed = false;
            if (cur != nullptr) {
                if (cur->filters() >= redis_cuckoo::k_max_filters) {
                    return fail(k_max_filters);
                }
                f = *cur;
            } else {
                auto made = detail::create(o, max_bytes);
                if (auto* r = std::get_if<redis_reply>(&made)) {
                    return {std::move(*r), std::nullopt};
                }
                f = std::get<filter>(std::move(made));
                changed = true;
            }
            std::vector<redis_reply> out;
            for (std::size_t i = first; i < argv.size(); ++i) {
                switch (f.insert(argv[i], unique, max_bytes)) {
                    case filter::inserted::yes:
                        changed = true;
                        out.push_back(multi ? redis_reply::integer(1) : redis_reply::boolean(true));
                        break;
                    case filter::inserted::exists:
                        out.push_back(multi ? redis_reply::integer(0)
                                            : redis_reply::boolean(false));
                        break;
                    case filter::inserted::full:
                        if (!multi) {
                            return fail(k_full);
                        }
                        out.push_back(redis_reply::integer(-1));
                        break;
                    case filter::inserted::too_big:
                        if (!multi) {
                            return {detail::too_big(max_bytes), std::nullopt};
                        }
                        out.push_back(detail::too_big(max_bytes));
                        i = argv.size();
                        break;
                }
            }
            auto reply = multi ? redis_reply::array(std::move(out)) : std::move(out.front());
            if (!changed) {
                return {std::move(reply), std::nullopt};
            }
            return {std::move(reply), std::move(f)};
        }
        case redis_command_id::cf_del: {
            if (wrong || cur == nullptr) {
                return fail("Not found");
            }
            filter f = *cur;
            if (!f.remove(argv[2])) {
                return {redis_reply::boolean(false), std::nullopt};
            }
            return {redis_reply::boolean(true), std::move(f)};
        }
        case redis_command_id::cf_compact: {
            if (wrong || cur == nullptr) {
                return fail("Cuckoo filter was not found");
            }
            filter f = *cur;
            f.compact(true);
            return {redis_reply::simple("OK"), std::move(f)};
        }
        case redis_command_id::cf_loadchunk: {
            const auto cursor = *parse_int64(argv[2]);
            const auto& data = argv[3];
            if (wrong) {
                return fail(k_redis_wrongtype);
            }
            if (cursor == 1) {
                if (cur != nullptr) {
                    return fail(k_exists);
                }
                auto made = filter::from_header(data, max_bytes);
                if (auto* e = std::get_if<filter::header_error>(&made)) {
                    switch (*e) {
                        case filter::header_error::bad_length:
                            return fail("Invalid header");
                        case filter::header_error::too_big:
                            return {detail::too_big(max_bytes), std::nullopt};
                        case filter::header_error::bad_values:
                            break;
                    }
                    return fail("Couldn't create filter!");
                }
                return {redis_reply::simple("OK"), std::get<filter>(std::move(made))};
            }
            if (cur == nullptr) {
                return fail(k_not_found);
            }
            filter f = *cur;
            if (!f.load_chunk(cursor, data)) {
                return fail("Couldn't load chunk!");
            }
            return {redis_reply::simple("OK"), std::move(f)};
        }
        default:
            return fail("ERR unknown command");
    }
}

/// `CF.INFO`'s fields, in the module's order.
[[nodiscard]] inline auto info_fields(const filter& f)
    -> std::vector<std::pair<std::string, redis_reply>> {
    const auto i = [](std::uint64_t v) {
        return redis_reply::integer(static_cast<std::int64_t>(v));
    };
    std::vector<std::pair<std::string, redis_reply>> out;
    out.emplace_back("Size", i(f.info_size()));
    out.emplace_back("Number of buckets", i(f.buckets()));
    out.emplace_back("Number of filters", i(f.filters()));
    out.emplace_back("Number of items inserted", i(f.items()));
    out.emplace_back("Number of items deleted", i(f.deletes()));
    out.emplace_back("Bucket size", i(f.bucket_size()));
    out.emplace_back("Expansion rate", i(f.expansion()));
    out.emplace_back("Max iterations", i(f.iterations()));
    return out;
}

/// A read's answer: `argv` the client's words, `cur` the key's filter
/// (null when missing), `wrong` whether the key holds another type. The
/// caller has run `precheck`.
[[nodiscard]] inline auto read(redis_command_id id, std::span<const std::string> argv,
                               const filter* cur, bool wrong) -> redis_reply {
    const filter* f = wrong ? nullptr : cur;
    switch (id) {
        case redis_command_id::cf_exists:
            return redis_reply::boolean(f != nullptr && f->contains(argv[2]));
        case redis_command_id::cf_mexists: {
            std::vector<redis_reply> out;
            for (std::size_t i = 2; i < argv.size(); ++i) {
                out.push_back(redis_reply::boolean(f != nullptr && f->contains(argv[i])));
            }
            return redis_reply::array(std::move(out));
        }
        case redis_command_id::cf_count:
            return redis_reply::integer(f != nullptr ? static_cast<std::int64_t>(f->count(argv[2]))
                                                     : 0);
        default:
            break;
    }
    if (wrong) {
        return redis_reply::error(std::string(k_redis_wrongtype));
    }
    if (cur == nullptr) {
        return redis_reply::error(std::string(k_not_found));
    }
    switch (id) {
        case redis_command_id::cf_info: {
            std::vector<redis_reply> flat;
            for (auto& [name, value] : info_fields(*cur)) {
                flat.push_back(redis_reply::simple(name));
                flat.push_back(std::move(value));
            }
            return redis_reply::map(std::move(flat));
        }
        case redis_command_id::cf_debug:
            return redis_reply::bulk(cur->debug_line());
        case redis_command_id::cf_scandump: {
            auto [next, bytes] = cur->scandump(*parse_int64(argv[2]));
            return redis_reply::array(
                {redis_reply::integer(next),
                 next == 0 ? redis_reply::null() : redis_reply::bulk(std::move(bytes))});
        }
        default:
            return redis_reply::error("ERR unknown command");
    }
}

/// `reply` in RESP `version`'s shape: `CF.INSERT`'s integers are RESP3's
/// booleans (1 true, -1 false).
[[nodiscard]] inline auto shaped(redis_command_id id, redis_reply reply, int version)
    -> redis_reply {
    if (version >= 3 && id == redis_command_id::cf_insert &&
        reply._kind == redis_reply_kind::array) {
        for (auto& e : reply._elements) {
            if (e._kind == redis_reply_kind::integer) {
                e = redis_reply::boolean(e._integer == 1);
            }
        }
    }
    return reply;
}

/// A RESP2 answer from another node (`tree`) in RESP3's shapes: booleans
/// for the adds, deletes and lookups, a map for `CF.INFO`.
[[nodiscard]] inline auto from_resp2(redis_command_id id, redis_reply tree) -> redis_reply {
    const auto to_bool = [](redis_reply& r) {
        if (r._kind == redis_reply_kind::integer && (r._integer == 0 || r._integer == 1)) {
            r = redis_reply::boolean(r._integer == 1);
        }
    };
    switch (id) {
        case redis_command_id::cf_add:
        case redis_command_id::cf_addnx:
        case redis_command_id::cf_exists:
        case redis_command_id::cf_del:
            to_bool(tree);
            return tree;
        case redis_command_id::cf_mexists:
            if (tree._kind == redis_reply_kind::array) {
                for (auto& e : tree._elements) {
                    to_bool(e);
                }
            }
            return tree;
        case redis_command_id::cf_insert:
            return shaped(id, std::move(tree), 3);
        case redis_command_id::cf_info:
            if (tree._kind == redis_reply_kind::array) {
                return redis_reply::map(std::move(tree._elements));
            }
            return tree;
        default:
            return tree;
    }
}

}  // namespace kythira::redis_cuckoo_cmd
