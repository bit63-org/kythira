// Copyright (c) 2027 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// The `BF.*` commands' meaning on one key (redis-general-data-types task
/// 50, Requirement 48.2), free of any store, as RedisBloom 8.0 answers
/// them, quirks included:
///
/// - `BF.RESERVE` finds `EXPANSION` and `NONSCALING` anywhere among its
///   words, the key and the rates too (a key named `nonscaling` makes a
///   filter that does not scale), ignores words it does not know, and
///   refuses more than seven. `EXPANSION 0` makes a filter that does not
///   scale.
/// - `BF.INSERT` reads its options up to `ITEMS`; everything after it is
///   an item, `ITEMS` included. It knows an option by a letter or two
///   (`C`, `ER`, `E`, `NOC`, `N`, `I`: `CAPX` is CAPACITY). Its errors
///   have no `ERR` prefix.
/// - `BF.EXISTS` and `BF.MEXISTS` answer 0 for a key of another type.
/// - `BF.SCANDUMP`'s refusal of a cursor that is not a number has no `ERR`
///   prefix; `BF.LOADCHUNK`'s has.
///
/// Replies are built in RESP3's shapes (booleans, maps); `shaped` gives
/// RESP2's where it differs in more than spelling.

#include <kythira/redis/redis_bloom.hpp>
#include <kythira/redis/redis_command_ids.hpp>
#include <kythira/redis/redis_reply.hpp>
#include <kythira/redis/redis_string_exec.hpp>
#include <kythira/redis/redis_value.hpp>
#include <kythira/redis/redis_zset_exec.hpp>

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

namespace kythira::redis_bloom_cmd {

using redis_bloom::chain;
using redis_string_detail::parse_int64;
using redis_zset_detail::parse_score;

inline constexpr std::string_view k_not_found = "ERR not found";
inline constexpr std::string_view k_exists = "ERR item exists";
inline constexpr std::string_view k_full = "ERR non scaling filter is full";

[[nodiscard]] constexpr auto is_write(redis_command_id id) noexcept -> bool {
    switch (id) {
        case redis_command_id::bf_reserve:
        case redis_command_id::bf_add:
        case redis_command_id::bf_madd:
        case redis_command_id::bf_insert:
        case redis_command_id::bf_loadchunk:
            return true;
        default:
            return false;
    }
}

[[nodiscard]] constexpr auto is_read(redis_command_id id) noexcept -> bool {
    switch (id) {
        case redis_command_id::bf_exists:
        case redis_command_id::bf_mexists:
        case redis_command_id::bf_info:
        case redis_command_id::bf_card:
        case redis_command_id::bf_debug:
        case redis_command_id::bf_scandump:
            return true;
        default:
            return false;
    }
}

[[nodiscard]] inline auto upper(std::string_view w) -> std::string {
    std::string out(w);
    for (auto& c : out) {
        if (c >= 'a' && c <= 'z') {
            c = static_cast<char>(c - 'a' + 'A');
        }
    }
    return out;
}

/// The module's wrong-arity error, naming the command as typed, in lower
/// case.
[[nodiscard]] inline auto wrong_arity(std::string_view typed) -> redis_reply {
    std::string name(typed);
    for (auto& c : name) {
        if (c >= 'A' && c <= 'Z') {
            c = static_cast<char>(c - 'A' + 'a');
        }
    }
    return redis_reply::error("ERR wrong number of arguments for '" + name + "' command");
}

/// Whether the argument count fits (`argv` with the command name).
[[nodiscard]] inline auto arity_ok(redis_command_id id, std::size_t argc) noexcept -> bool {
    switch (id) {
        case redis_command_id::bf_reserve:
            return argc >= 4 && argc <= 7;
        case redis_command_id::bf_add:
        case redis_command_id::bf_exists:
        case redis_command_id::bf_scandump:
            return argc == 3;
        case redis_command_id::bf_madd:
        case redis_command_id::bf_mexists:
            return argc >= 3;
        case redis_command_id::bf_insert:
            return argc >= 4;
        case redis_command_id::bf_info:
            return argc == 2 || argc == 3;
        case redis_command_id::bf_card:
        case redis_command_id::bf_debug:
            return argc == 2;
        case redis_command_id::bf_loadchunk:
            return argc == 4;
        default:
            return false;
    }
}

/// The module's RMUtil_ArgIndex: the first word of all of `argv` (the
/// command's name and key included) equal to `word`, any case.
[[nodiscard]] inline auto arg_index(std::span<const std::string> argv, std::string_view word)
    -> std::optional<std::size_t> {
    for (std::size_t i = 0; i < argv.size(); ++i) {
        if (upper(argv[i]) == word) {
            return i;
        }
    }
    return std::nullopt;
}

/// A filter's creation options.
struct create_options {
    std::uint64_t _capacity = redis_bloom::k_default_capacity;
    double _error = redis_bloom::k_default_error;
    std::uint32_t _expansion = redis_bloom::k_default_expansion;
    bool _no_scaling = false;
};

/// `BF.RESERVE`'s words read as the module does, or its refusal.
[[nodiscard]] inline auto parse_reserve(std::span<const std::string> argv)
    -> std::variant<create_options, redis_reply> {
    create_options o;
    const auto error = parse_score(argv[2]);
    if (!error) {
        return redis_reply::error("ERR bad error rate");
    }
    if (*error >= 1 || *error <= 0) {
        return redis_reply::error("ERR error rate must be in the range (0.000000, 1.000000)");
    }
    const auto capacity = parse_int64(argv[3]);
    if (!capacity) {
        return redis_reply::error("ERR bad capacity");
    }
    if (*capacity <= 0 || static_cast<std::uint64_t>(*capacity) > redis_bloom::k_max_capacity) {
        return redis_reply::error("ERR capacity must be in the range [1, 1073741824]");
    }
    o._error = *error;
    o._capacity = static_cast<std::uint64_t>(*capacity);
    const bool nonscaling = arg_index(argv, "NONSCALING").has_value();
    const auto ex = arg_index(argv, "EXPANSION");
    if (ex) {
        if (*ex + 1 >= argv.size()) {
            return redis_reply::error("ERR no expansion");
        }
        const auto e = parse_int64(argv[*ex + 1]);
        if (!e) {
            return redis_reply::error("ERR bad expansion");
        }
        // EXPANSION 0 already means it does not scale; the module checks
        // this before the value's range.
        if (nonscaling && *e != 0) {
            return redis_reply::error("Nonscaling filters cannot expand");
        }
        if (*e < 0 || *e > redis_bloom::k_max_expansion) {
            return redis_reply::error("ERR expansion must be in the range [0, 32768]");
        }
        o._expansion = static_cast<std::uint32_t>(*e);
    }
    o._no_scaling = nonscaling;
    if (o._expansion == 0) {
        o._no_scaling = true;
    }
    return o;
}

/// The `BF.INSERT` option `word` names, read as the module does: by its
/// first letter, any case, then its second (`ER`ror, else `E`xpansion) or
/// third (`NOC`reate, else `N`onscaling); empty if none.
[[nodiscard]] inline auto option_of(std::string_view word) -> std::string_view {
    const auto at = [&](std::size_t i) {
        return i < word.size() ? upper(word.substr(i, 1))[0] : '\0';
    };
    switch (at(0)) {
        case 'I':
            return "ITEMS";
        case 'C':
            return "CAPACITY";
        case 'E':
            return at(1) == 'R' ? "ERROR" : "EXPANSION";
        case 'N':
            return at(2) == 'C' ? "NOCREATE" : "NONSCALING";
        default:
            return {};
    }
}

/// `BF.INSERT`'s options, and where its items start.
struct insert_request {
    create_options _create;
    bool _nocreate = false;
    std::size_t _items = 0;
};

[[nodiscard]] inline auto parse_insert(std::span<const std::string> argv)
    -> std::variant<insert_request, redis_reply> {
    insert_request r;
    auto& o = r._create;
    std::size_t i = 2;
    bool items = false;
    while (i < argv.size()) {
        const auto word = option_of(argv[i]);
        if (word == "ITEMS") {
            ++i;
            items = true;
            break;
        }
        if (word == "NOCREATE") {
            r._nocreate = true;
            ++i;
            continue;
        }
        if (word == "NONSCALING") {
            o._no_scaling = true;
            ++i;
            continue;
        }
        if (word.empty()) {
            return redis_reply::error("Unknown argument received");
        }
        if (i + 1 >= argv.size()) {
            return wrong_arity(argv[0]);
        }
        const auto& value = argv[i + 1];
        if (word == "CAPACITY") {
            const auto c = parse_int64(value);
            if (!c || *c <= 0 || static_cast<std::uint64_t>(*c) > redis_bloom::k_max_capacity) {
                return redis_reply::error("Bad capacity");
            }
            o._capacity = static_cast<std::uint64_t>(*c);
        } else if (word == "ERROR") {
            const auto e = parse_score(value);
            if (!e || *e <= 0 || *e >= 1) {
                return redis_reply::error("Bad error rate");
            }
            o._error = *e;
        } else {
            const auto e = parse_int64(value);
            if (!e || *e < 0 || *e > redis_bloom::k_max_expansion) {
                return redis_reply::error("Bad expansion");
            }
            o._expansion = static_cast<std::uint32_t>(*e);
        }
        i += 2;
    }
    if (!items || i >= argv.size()) {
        return wrong_arity(argv[0]);
    }
    if (o._expansion == 0) {
        o._no_scaling = true;
    }
    r._items = i;
    return r;
}

/// The refusal a command gives before its key is read: its argument
/// count and the words the module reads first.
[[nodiscard]] inline auto precheck(redis_command_id id, std::span<const std::string> argv)
    -> std::optional<redis_reply> {
    if (!arity_ok(id, argv.size())) {
        return wrong_arity(argv[0]);
    }
    if (id == redis_command_id::bf_reserve) {
        auto parsed = parse_reserve(argv);
        if (auto* r = std::get_if<redis_reply>(&parsed)) {
            return std::move(*r);
        }
    }
    if (id == redis_command_id::bf_insert) {
        auto parsed = parse_insert(argv);
        if (auto* r = std::get_if<redis_reply>(&parsed)) {
            return std::move(*r);
        }
    }
    if (id == redis_command_id::bf_loadchunk && !parse_int64(argv[2])) {
        return redis_reply::error("ERR Second argument must be numeric");
    }
    return std::nullopt;
}

/// What a write leaves: its reply, and the key's new chain when it
/// changed (`nullopt`: the key stays as it was).
struct write_result {
    redis_reply _reply;
    std::optional<chain> _next;
};

namespace detail {

[[nodiscard]] inline auto too_big(std::uint64_t max_bytes) -> redis_reply {
    return redis_reply::error("ERR collection exceeds the configured maximum of " +
                              std::to_string(max_bytes) + " bytes");
}

/// A new chain of `o` that fits `max_bytes`, or the refusal.
[[nodiscard]] inline auto create(const create_options& o, std::uint64_t max_bytes)
    -> std::variant<chain, redis_reply> {
    // The first filter's layout first, so a refused size allocates
    // nothing.
    const auto layout =
        redis_bloom::make_link(o._capacity, redis_bloom::first_error(o._error, o._no_scaling),
                               redis_bloom::option::noround | redis_bloom::option::force64);
    if (!layout) {
        return redis_reply::error("ERR could not create filter");
    }
    if (layout->_bytes + redis_bloom::k_chain_overhead + redis_bloom::k_link_overhead > max_bytes) {
        return too_big(max_bytes);
    }
    auto c = chain::make(o._capacity, o._error, o._expansion, o._no_scaling);
    if (!c) {
        return redis_reply::error("ERR could not create filter");
    }
    return std::move(*c);
}

/// Adds each of `items` to `c`, answering one element per item.
[[nodiscard]] inline auto add_all(chain& c, std::span<const std::string> items,
                                  std::uint64_t max_bytes, bool& changed)
    -> std::vector<redis_reply> {
    std::vector<redis_reply> out;
    for (const auto& item : items) {
        // A new filter would have `expansion` times the newest's
        // capacity: refuse it before it is made if it would not fit.
        const auto& last = c.links().back();
        if (c.scales() && last._size >= last._entries && !c.contains(item)) {
            const auto next =
                redis_bloom::make_link(last._entries * c.growth(), last._error * 0.5, c.options());
            if (!next || c.bytes() + next->_bytes + redis_bloom::k_link_overhead > max_bytes) {
                out.push_back(too_big(max_bytes));
                break;
            }
        }
        switch (c.add(item)) {
            case chain::added::yes:
                changed = true;
                out.push_back(redis_reply::boolean(true));
                break;
            case chain::added::already:
                out.push_back(redis_reply::boolean(false));
                break;
            case chain::added::full:
                // The module answers no item after the first it refuses.
                out.push_back(redis_reply::error(std::string(k_full)));
                return out;
        }
    }
    return out;
}

}  // namespace detail

/// A write's meaning: `argv` is the client's words (the command's name
/// first), `cur` the key's chain (null when missing), `wrong` whether the
/// key holds another type, `max_bytes` the collection byte limit.
[[nodiscard]] inline auto write(redis_command_id id, std::span<const std::string> argv,
                                const chain* cur, bool wrong, std::uint64_t max_bytes)
    -> write_result {
    if (auto refused = precheck(id, argv)) {
        return {std::move(*refused), std::nullopt};
    }
    const auto wrongtype = [] {
        return write_result{redis_reply::error(std::string(k_redis_wrongtype)), std::nullopt};
    };
    switch (id) {
        case redis_command_id::bf_reserve: {
            const auto o = std::get<create_options>(parse_reserve(argv));
            if (wrong) {
                return wrongtype();
            }
            if (cur != nullptr) {
                return {redis_reply::error(std::string(k_exists)), std::nullopt};
            }
            auto made = detail::create(o, max_bytes);
            if (auto* r = std::get_if<redis_reply>(&made)) {
                return {std::move(*r), std::nullopt};
            }
            return {redis_reply::simple("OK"), std::get<chain>(std::move(made))};
        }
        case redis_command_id::bf_add:
        case redis_command_id::bf_madd:
        case redis_command_id::bf_insert: {
            if (wrong) {
                return wrongtype();
            }
            create_options o;
            std::size_t first = 2;
            if (id == redis_command_id::bf_insert) {
                const auto r = std::get<insert_request>(parse_insert(argv));
                if (cur == nullptr && r._nocreate) {
                    return {redis_reply::error(std::string(k_not_found)), std::nullopt};
                }
                o = r._create;
                first = r._items;
            }
            chain c;
            bool changed = false;
            if (cur != nullptr) {
                c = *cur;
            } else {
                auto made = detail::create(o, max_bytes);
                if (auto* r = std::get_if<redis_reply>(&made)) {
                    return {std::move(*r), std::nullopt};
                }
                c = std::get<chain>(std::move(made));
                changed = true;
            }
            auto replies = detail::add_all(c, argv.subspan(first), max_bytes, changed);
            auto reply = id == redis_command_id::bf_add ? std::move(replies.front())
                                                        : redis_reply::array(std::move(replies));
            if (!changed) {
                return {std::move(reply), std::nullopt};
            }
            return {std::move(reply), std::move(c)};
        }
        case redis_command_id::bf_loadchunk: {
            const auto cursor = *parse_int64(argv[2]);
            const auto& data = argv[3];
            if (wrong) {
                return wrongtype();
            }
            if (cur == nullptr) {
                if (cursor != 1) {
                    return {redis_reply::error(std::string(k_not_found)), std::nullopt};
                }
                bool too_big = false;
                auto c = chain::from_header(data, max_bytes, &too_big);
                if (too_big) {
                    return {detail::too_big(max_bytes), std::nullopt};
                }
                if (!c) {
                    return {redis_reply::error("ERR received bad data"), std::nullopt};
                }
                return {redis_reply::simple("OK"), std::move(c)};
            }
            chain c = *cur;
            if (auto e = c.load_chunk(cursor, data)) {
                return {redis_reply::error(std::move(*e)), std::nullopt};
            }
            return {redis_reply::simple("OK"), std::move(c)};
        }
        default:
            return {redis_reply::error("ERR unknown command"), std::nullopt};
    }
}

/// `BF.INFO`'s fields, in the module's order.
[[nodiscard]] inline auto info_fields(const chain& c)
    -> std::vector<std::pair<std::string, redis_reply>> {
    std::vector<std::pair<std::string, redis_reply>> out;
    out.emplace_back("Capacity", redis_reply::integer(static_cast<std::int64_t>(c.capacity())));
    out.emplace_back("Size", redis_reply::integer(static_cast<std::int64_t>(c.info_size())));
    out.emplace_back("Number of filters",
                     redis_reply::integer(static_cast<std::int64_t>(c.links().size())));
    out.emplace_back("Number of items inserted",
                     redis_reply::integer(static_cast<std::int64_t>(c.size())));
    out.emplace_back("Expansion rate",
                     c.scales() ? redis_reply::integer(c.growth()) : redis_reply::null());
    return out;
}

/// A read's answer: `argv` the client's words, `cur` the key's chain
/// (null when missing), `wrong` whether the key holds another type. The
/// caller has run `precheck`.
[[nodiscard]] inline auto read(redis_command_id id, std::span<const std::string> argv,
                               const chain* cur, bool wrong) -> redis_reply {
    const auto wrongtype = [] { return redis_reply::error(std::string(k_redis_wrongtype)); };
    switch (id) {
        case redis_command_id::bf_exists:
            return redis_reply::boolean(!wrong && cur != nullptr && cur->contains(argv[2]));
        case redis_command_id::bf_mexists: {
            std::vector<redis_reply> out;
            for (std::size_t i = 2; i < argv.size(); ++i) {
                out.push_back(
                    redis_reply::boolean(!wrong && cur != nullptr && cur->contains(argv[i])));
            }
            return redis_reply::array(std::move(out));
        }
        case redis_command_id::bf_card:
            if (wrong) {
                return wrongtype();
            }
            return redis_reply::integer(cur != nullptr ? static_cast<std::int64_t>(cur->size())
                                                       : 0);
        default:
            break;
    }
    if (wrong) {
        return wrongtype();
    }
    if (cur == nullptr) {
        return redis_reply::error(std::string(k_not_found));
    }
    switch (id) {
        case redis_command_id::bf_info: {
            auto fields = info_fields(*cur);
            if (argv.size() == 3) {
                static constexpr std::array<std::pair<std::string_view, std::size_t>, 5> names{{
                    {"CAPACITY", 0},
                    {"SIZE", 1},
                    {"FILTERS", 2},
                    {"ITEMS", 3},
                    {"EXPANSION", 4},
                }};
                const auto want = upper(argv[2]);
                for (const auto& [name, at] : names) {
                    if (want == name) {
                        auto& f = fields[at];
                        return redis_reply::map(
                            {redis_reply::simple(f.first), std::move(f.second)});
                    }
                }
                return redis_reply::error("Invalid information value");
            }
            std::vector<redis_reply> flat;
            for (auto& [name, value] : fields) {
                flat.push_back(redis_reply::simple(name));
                flat.push_back(std::move(value));
            }
            return redis_reply::map(std::move(flat));
        }
        case redis_command_id::bf_debug: {
            std::vector<redis_reply> out;
            for (auto& line : cur->debug_lines()) {
                out.push_back(redis_reply::bulk(std::move(line)));
            }
            return redis_reply::array(std::move(out));
        }
        case redis_command_id::bf_scandump: {
            const auto cursor = parse_int64(argv[2]);
            if (!cursor) {
                return redis_reply::error("Second argument must be numeric");
            }
            auto [next, bytes] = cur->scandump(*cursor);
            return redis_reply::array(
                {redis_reply::integer(next), redis_reply::bulk(std::move(bytes))});
        }
        default:
            return redis_reply::error("ERR unknown command");
    }
}

/// `reply` in RESP `version`'s shape where RESP2 differs in more than
/// spelling: `BF.INFO` of one field answers its value alone in an array.
[[nodiscard]] inline auto shaped(redis_command_id id, std::span<const std::string> argv,
                                 redis_reply reply, int version) -> redis_reply {
    if (version < 3 && id == redis_command_id::bf_info && argv.size() == 3 &&
        reply._kind == redis_reply_kind::map && reply._elements.size() == 2) {
        std::vector<redis_reply> one;
        one.push_back(std::move(reply._elements[1]));
        return redis_reply::array(std::move(one));
    }
    return reply;
}

/// A RESP2 answer from another node (`tree`) in RESP3's shapes: booleans
/// for the adds and lookups, a map for `BF.INFO`.
[[nodiscard]] inline auto from_resp2(redis_command_id id, std::span<const std::string> argv,
                                     redis_reply tree) -> redis_reply {
    const auto to_bool = [](redis_reply& r) {
        if (r._kind == redis_reply_kind::integer && (r._integer == 0 || r._integer == 1)) {
            r = redis_reply::boolean(r._integer == 1);
        }
    };
    switch (id) {
        case redis_command_id::bf_add:
        case redis_command_id::bf_exists:
            to_bool(tree);
            return tree;
        case redis_command_id::bf_madd:
        case redis_command_id::bf_mexists:
        case redis_command_id::bf_insert:
            if (tree._kind == redis_reply_kind::array) {
                for (auto& e : tree._elements) {
                    to_bool(e);
                }
            }
            return tree;
        case redis_command_id::bf_info:
            if (tree._kind != redis_reply_kind::array) {
                return tree;
            }
            if (argv.size() == 3 && tree._elements.size() == 1) {
                static constexpr std::array<std::pair<std::string_view, std::string_view>, 5> names{
                    {
                        {"CAPACITY", "Capacity"},
                        {"SIZE", "Size"},
                        {"FILTERS", "Number of filters"},
                        {"ITEMS", "Number of items inserted"},
                        {"EXPANSION", "Expansion rate"},
                    }};
                for (const auto& [word, name] : names) {
                    if (upper(argv[2]) == word) {
                        return redis_reply::map(
                            {redis_reply::simple(std::string(name)), std::move(tree._elements[0])});
                    }
                }
                return tree;
            }
            return redis_reply::map(std::move(tree._elements));
        default:
            return tree;
    }
}

}  // namespace kythira::redis_bloom_cmd
