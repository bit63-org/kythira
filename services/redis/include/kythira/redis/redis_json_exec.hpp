// Copyright (c) 2027 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// The JSON commands as `exec` records and reads (redis-general-data-types
/// task 49, Requirement 48.1). The meaning is redis_json_cmd.hpp's and
/// redis_json_ops.hpp's; this file is the record layout and the store side.
///
/// | Command       | Record arguments                                    |
/// |---------------|-----------------------------------------------------|
/// | `JSON.SET`    | key max-bytes path value cond (`-`, `NX` or `XX`)   |
/// | `JSON.DEL`    | key [path]                                          |
/// | `JSON.FORGET` | key [path]                                          |
/// | `JSON.MSET`   | max-bytes key path value [key path value ...]       |
/// | the others    | key max-bytes, then the client's words after the key |
///
/// "The others" are `NUMINCRBY`, `NUMMULTBY`, `STRAPPEND`, `ARRAPPEND`,
/// `ARRINSERT`, `ARRPOP`, `ARRTRIM`, `CLEAR`, `TOGGLE` and `MERGE`; their
/// words are checked (`redis_json_cmd::precheck`) at the front end and again
/// in `apply()`. Some of them answer an error after changing part of the
/// document, as the module does; the change stays.
///
/// The value travels as the client's text and is read in `apply()`: the
/// reader is exact (redis_json.hpp), so every replica reads the same
/// document. `max-bytes` is the front end's configured collection limit,
/// checked on the document a write leaves. A write keeps the key's
/// deadline; a `JSON.DEL` that leaves an empty root deletes the key, as
/// the module does. Under the immutable-value rule a document outside the
/// mutable prefixes may be created, not changed.
///
/// Reads take the client's words after the key and answer in RESP2's
/// shape, the front end adding RESP3's (`shaped`); `JSON.GET`'s
/// `FORMAT EXPAND` and `JSON.RESP` build RESP3's types themselves, so a
/// read on another node fetches the whole document for them instead.

#include <kythira/redis/redis_command_ids.hpp>
#include <kythira/redis/redis_hash_exec.hpp>
#include <kythira/redis/redis_json.hpp>
#include <kythira/redis/redis_json_cmd.hpp>
#include <kythira/redis/redis_json_ops.hpp>
#include <kythira/redis/redis_json_path.hpp>
#include <kythira/redis/redis_kv_commands.hpp>
#include <kythira/redis/redis_reply.hpp>
#include <kythira/redis/redis_string_exec.hpp>
#include <kythira/redis/redis_value.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <ranges>
#include <span>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <variant>
#include <vector>

namespace kythira {

namespace redis_json_detail {

/// Whether `id` is a JSON write this file applies.
[[nodiscard]] constexpr auto is_json_write(redis_command_id id) noexcept -> bool {
    using c = redis_command_id;
    switch (id) {
        case c::json_set:
        case c::json_del:
        case c::json_forget:
        case c::json_mset:
        case c::json_numincrby:
        case c::json_nummultby:
        case c::json_strappend:
        case c::json_arrappend:
        case c::json_arrinsert:
        case c::json_arrpop:
        case c::json_arrtrim:
        case c::json_clear:
        case c::json_toggle:
        case c::json_merge:
            return true;
        default:
            return false;
    }
}

/// Whether `id` is a JSON read answered on one key's document.
[[nodiscard]] constexpr auto is_json_read(redis_command_id id) noexcept -> bool {
    using c = redis_command_id;
    switch (id) {
        case c::json_get:
        case c::json_type:
        case c::json_mget:
        case c::json_strlen:
        case c::json_arrindex:
        case c::json_arrlen:
        case c::json_objkeys:
        case c::json_objlen:
        case c::json_resp:
        case c::json_debug:
            return true;
        default:
            return false;
    }
}

/// The name `redis_json_cmd::precheck` and `read_one` know a command by.
[[nodiscard]] constexpr auto json_name(redis_command_id id) noexcept -> std::string_view {
    using c = redis_command_id;
    switch (id) {
        case c::json_arrappend:
            return "JSON.ARRAPPEND";
        case c::json_arrinsert:
            return "JSON.ARRINSERT";
        case c::json_arrtrim:
            return "JSON.ARRTRIM";
        case c::json_arrindex:
            return "JSON.ARRINDEX";
        case c::json_merge:
            return "JSON.MERGE";
        case c::json_strlen:
            return "JSON.STRLEN";
        case c::json_arrlen:
            return "JSON.ARRLEN";
        case c::json_objkeys:
            return "JSON.OBJKEYS";
        case c::json_objlen:
            return "JSON.OBJLEN";
        case c::json_resp:
            return "JSON.RESP";
        default:
            return {};
    }
}

/// The fewest words a JSON write takes, its name included.
[[nodiscard]] constexpr auto write_arity(redis_command_id id) noexcept -> std::size_t {
    using c = redis_command_id;
    switch (id) {
        case c::json_arrpop:
        case c::json_clear:
        case c::json_del:
        case c::json_forget:
            return 2;
        case c::json_strappend:
        case c::json_toggle:
            return 3;
        case c::json_arrinsert:
        case c::json_arrtrim:
            return 5;
        default:
            return 4;
    }
}

/// Whether a JSON write can make its document bigger.
[[nodiscard]] constexpr auto json_may_grow(redis_command_id id) noexcept -> bool {
    using c = redis_command_id;
    return id != c::json_del && id != c::json_forget && id != c::json_arrpop &&
           id != c::json_arrtrim && id != c::json_clear && id != c::json_toggle;
}

/// `JSON.SET`'s condition word in the record.
[[nodiscard]] inline auto condition_of(std::string_view word)
    -> std::optional<redis_json_cmd::condition> {
    if (word == "-") {
        return redis_json_cmd::condition::none;
    }
    if (word == "NX") {
        return redis_json_cmd::condition::nx;
    }
    if (word == "XX") {
        return redis_json_cmd::condition::xx;
    }
    return std::nullopt;
}

/// The module's own arity error, naming the command in lower case
/// however it was typed.
[[nodiscard]] inline auto wrong_arity(std::string_view typed) -> redis_reply {
    std::string name(typed);
    for (auto& ch : name) {
        if (ch >= 'A' && ch <= 'Z') {
            ch = static_cast<char>(ch - 'A' + 'a');
        }
    }
    return redis_reply::error("ERR wrong number of arguments for '" + name + "' command");
}

[[nodiscard]] inline auto upper_word(std::string_view w) -> std::string {
    std::string out(w);
    for (auto& ch : out) {
        if (ch >= 'a' && ch <= 'z') {
            ch = static_cast<char>(ch - 'a' + 'A');
        }
    }
    return out;
}

/// A JSON write's record arguments from the client's `argv` (the table
/// above), with `max_bytes` the configured collection limit; the reply
/// when the words are refused before any key is read.
[[nodiscard]] inline auto write_args(redis_command_id id, const std::vector<std::string>& argv,
                                     std::uint64_t max_bytes)
    -> std::variant<std::vector<std::string>, redis_reply> {
    const auto& a = argv;
    std::vector<std::string> out;
    if (id == redis_command_id::json_set) {
        if (a.size() < 4) {
            return wrong_arity(a[0]);
        }
        std::string cond = "-";
        if (a.size() > 5) {
            return redis_reply::error(std::string(redis_string_detail::k_syntax));
        }
        if (a.size() == 5) {
            cond = upper_word(a[4]);
            if (cond != "NX" && cond != "XX") {
                return redis_reply::error(std::string(redis_string_detail::k_syntax));
            }
        }
        out = {a[1], std::to_string(max_bytes), a[2], a[3], std::move(cond)};
    } else if (id == redis_command_id::json_mset) {
        if (a.size() < 4 || (a.size() - 1) % 3 != 0) {
            return wrong_arity(a[0]);
        }
        out.push_back(std::to_string(max_bytes));
        out.insert(out.end(), a.begin() + 1, a.end());
    } else if (id == redis_command_id::json_del || id == redis_command_id::json_forget) {
        // The key and at most one path.
        if (a.size() < 2) {
            return wrong_arity(a[0]);
        }
        out.assign(a.begin() + 1,
                   a.begin() + static_cast<std::ptrdiff_t>(std::min<std::size_t>(a.size(), 3)));
    } else {
        // The part 2 writes: `key maxbytes` and the client's words after
        // the key.
        // The module reads its words in order, so a word that does not
        // parse answers before a missing one.
        if (a.size() >= 2) {
            const std::span<const std::string> rest(a.begin() + 2, a.end());
            if (auto refused = redis_json_cmd::precheck(json_name(id), rest)) {
                return std::move(*refused);
            }
        }
        if (a.size() < write_arity(id)) {
            return wrong_arity(a[0]);
        }
        if (id == redis_command_id::json_merge && a.size() > 4) {
            return redis_reply::error(std::string(redis_string_detail::k_syntax));
        }
        out = {a[1], std::to_string(max_bytes)};
        out.insert(out.end(), a.begin() + 2, a.end());
    }
    return out;
}

/// RESP3's `JSON.NUMINCRBY`/`NUMMULTBY` answers a legacy path as the
/// JSONPath it stands for (one entry per selected value, no "does not
/// exist" error), so the front end records that JSONPath instead: `args`
/// are the record's words (`key max-bytes path value`).
inline auto number_path_for(redis_command_id id, std::vector<std::string>& args, int version)
    -> void {
    if (version < 3 || args.size() < 3 ||
        (id != redis_command_id::json_numincrby && id != redis_command_id::json_nummultby)) {
        return;
    }
    auto compiled = redis_json::path::compile(args[2]);
    if (auto* p = std::get_if<redis_json::path::compiled>(&compiled); p != nullptr && p->_legacy) {
        args[2] = p->_text;
    }
}

/// The keys a JSON read of `argv` names (`JSON.MGET`: all but the path).
[[nodiscard]] inline auto read_keys(redis_command_id id, const std::vector<std::string>& argv)
    -> std::vector<std::string_view> {
    std::vector<std::string_view> out;
    if (id == redis_command_id::json_debug) {
        // `JSON.DEBUG MEMORY key [path]`; `HELP` names none.
        if (argv.size() >= 3 && upper_word(argv[1]) == "MEMORY") {
            out.emplace_back(argv[2]);
        }
        return out;
    }
    const auto end = id == redis_command_id::json_mget ? argv.size() - 1 : std::size_t{2};
    for (std::size_t i = 1; i < end && i < argv.size(); ++i) {
        out.emplace_back(argv[i]);
    }
    return out;
}

/// A JSON read's refusal before any key is read (RESP `version`): its
/// arity, and `JSON.GET`'s words.
[[nodiscard]] inline auto read_precheck(redis_command_id id, const std::vector<std::string>& argv,
                                        int version) -> std::optional<redis_reply> {
    if (argv.size() < (id == redis_command_id::json_mget ? 3U : 2U)) {
        return wrong_arity(argv[0]);
    }
    if (id == redis_command_id::json_arrindex) {
        if (argv.size() < 4 || argv.size() > 6) {
            return wrong_arity(argv[0]);
        }
        return redis_json_cmd::precheck(json_name(id), std::span(argv).subspan(2));
    }
    if (id == redis_command_id::json_debug) {
        const auto sub = upper_word(argv[1]);
        if (sub == "HELP") {
            return std::nullopt;
        }
        if (sub != "MEMORY") {
            return redis_reply::error("ERR unknown subcommand - try `JSON.DEBUG HELP`");
        }
        if (argv.size() < 3) {
            return wrong_arity(argv[0]);
        }
    }
    if (id == redis_command_id::json_get) {
        auto parsed = redis_json_cmd::parse_get(std::span(argv).subspan(2), version);
        if (auto* refusal = std::get_if<redis_reply>(&parsed)) {
            return std::move(*refusal);
        }
    }
    return std::nullopt;
}

/// A JSON reply in RESP `version`'s shape: `JSON.TYPE` answers one array
/// more in RESP3, and `JSON.NUMINCRBY`/`NUMMULTBY` numbers, not JSON text.
[[nodiscard]] inline auto shaped(redis_command_id id, redis_reply reply, int version)
    -> redis_reply {
    if (version >= 3 && !reply.is_error() &&
        (id == redis_command_id::json_numincrby || id == redis_command_id::json_nummultby)) {
        return redis_json_cmd::number_reply_v3(reply);
    }
    if (version >= 3 && id == redis_command_id::json_type && !reply.is_error()) {
        std::vector<redis_reply> one;
        one.push_back(std::move(reply));
        return redis_reply::array(std::move(one));
    }
    return reply;
}

/// `JSON.GET`'s `argv` without `FORMAT` and its value, for a hop in RESP2
/// (the one format this build answers, `STRING`, changes nothing). The
/// value of `INDENT`, `NEWLINE` or `SPACE` stays, even when it reads
/// `FORMAT`.
[[nodiscard]] inline auto get_without_format(const std::vector<std::string>& a)
    -> std::vector<std::string> {
    std::vector<std::string> out(a.begin(), a.begin() + 2);
    for (std::size_t i = 2; i < a.size(); ++i) {
        const auto word = upper_word(a[i]);
        if (word == "FORMAT" && i + 1 < a.size()) {
            ++i;
            continue;
        }
        out.push_back(a[i]);
        if ((word == "INDENT" || word == "NEWLINE" || word == "SPACE") && i + 1 < a.size()) {
            out.push_back(a[++i]);
        }
    }
    return out;
}

}  // namespace redis_json_detail

/// The read of JSON command `id` on `doc` (null: no key). `wrong_type`: the
/// key holds another type. `args` are the client's words after the key.
[[nodiscard]] inline auto evaluate_redis_json_read(const redis_json::node* doc, bool wrong_type,
                                                   redis_command_id id,
                                                   std::span<const std::string> args)
    -> redis_reply {
    namespace rc = redis_json_cmd;
    const redis_json::node none;
    const auto& d = doc != nullptr ? *doc : none;
    if (id == redis_command_id::json_mget) {
        // One key's answer; the path is the only argument.
        if (wrong_type || args.empty()) {
            return redis_reply::null();
        }
        auto compiled = rc::compile(args.back());
        const auto* p = std::get_if<redis_json::path::compiled>(&compiled);
        return p == nullptr ? redis_reply::null() : rc::mget_one(d, *p);
    }
    if (wrong_type) {
        return redis_reply::error(std::string(rc::k_wrongtype));
    }
    if (id == redis_command_id::json_debug) {
        // `args`: the words after the key (the front end answers HELP).
        return rc::debug_memory(d, args);
    }
    if (id == redis_command_id::json_arrindex) {
        return rc::arrindex(d, args);
    }
    if (const auto name = redis_json_detail::json_name(id); !name.empty()) {
        return rc::read_one(d, name, args);
    }
    if (id == redis_command_id::json_type) {
        std::optional<std::string_view> path;
        if (!args.empty()) {
            path = args.front();
        }
        return rc::type(d, path, 2);
    }
    // JSON.GET: the words parse before the key is looked at.
    auto request = rc::parse_get(args, 3);
    if (auto* e = std::get_if<redis_reply>(&request)) {
        return std::move(*e);
    }
    if (!d) {
        return redis_reply::null();
    }
    const auto& r = std::get<rc::get_request>(request);
    if (r._expand != rc::expand::none) {
        return rc::get_expanded(d, r._paths, r._expand == rc::expand::once);
    }
    return rc::get(d, r);
}

/// Applies one JSON `exec` record at command time `t`; `nullopt` for an id
/// this file does not apply. `Store` is `apply_redis_stream_exec`'s.
template<typename Store>
auto apply_redis_json_exec(Store& store, const redis_kv_exec_command& c, std::uint64_t t)
    -> std::optional<redis_reply> {
    namespace rc = redis_json_cmd;
    using namespace redis_json_detail;
    const auto id = static_cast<redis_command_id>(c._command_id);
    if (!is_json_write(id)) {
        return std::nullopt;
    }
    const auto& a = c._args;
    const auto malformed = [] {
        return redis_reply::error(std::string(redis_string_detail::k_syntax));
    };
    const auto live = [&](const std::string& key) {
        auto e = store.find(key);
        if (e && e->_expire_at_ms != 0 && e->_expire_at_ms <= t) {
            e = nullptr;
        }
        return e;
    };
    using handle_type = decltype(live(std::string{}));
    using entry_type = std::remove_cvref_t<decltype(*std::declval<handle_type>())>;
    if constexpr (!requires(entry_type e) { e._json; }) {
        return redis_reply::error("ERR JSON is not supported on this store");
    } else {
        const auto conflict = [] {
            return redis_reply::error(std::string(redis_string_detail::k_conflict));
        };
        const auto too_big = [](const redis_json::node& doc, std::uint64_t max_bytes) {
            return redis_json::bytes_of(*doc) > max_bytes;
        };
        const auto install = [&](const std::string& key, redis_json::node doc,
                                 std::uint64_t expire) {
            auto out = std::make_shared<entry_type>();
            out->_type = redis_value_type::json;
            out->_expire_at_ms = expire;
            out->_json = std::move(doc);
            store.put_entry(key, std::move(out));
        };
        // A key's document, or whether it holds another type.
        struct current {
            handle_type _entry;
            redis_json::node _doc;
            bool _wrong = false;
        };
        const auto read = [&](const std::string& key) {
            current out{live(key), nullptr, false};
            if (out._entry) {
                if (redis_entry_type(*out._entry) != redis_value_type::json) {
                    out._wrong = true;
                } else {
                    out._doc = out._entry->_json;
                }
            }
            return out;
        };

        if (id == redis_command_id::json_mset) {
            if (a.size() < 4 || (a.size() - 1) % 3 != 0) {
                return malformed();
            }
            const auto max_bytes = redis_string_detail::parse_u64(a[0]);
            if (!max_bytes) {
                return malformed();
            }
            // Every triple is checked against the keys as they were; the
            // plans then run in order, each on what the earlier ones left.
            std::vector<std::pair<std::size_t, rc::set_plan>> plans;
            for (std::size_t i = 1, n = 0; i < a.size(); i += 3, ++n) {
                const auto cur = read(a[i]);
                if (cur._wrong) {
                    return redis_reply::error(std::string(rc::k_wrongtype));
                }
                auto plan = rc::plan_set(cur._doc, a[i + 1], a[i + 2], rc::condition::none, true);
                if (auto* r = std::get_if<redis_reply>(&plan)) {
                    if (r->is_error()) {
                        return std::move(*r);
                    }
                    continue;
                }
                if (cur._doc && !redis_string_detail::may_mutate_key(c, n)) {
                    return conflict();
                }
                plans.emplace_back(i, std::get<rc::set_plan>(std::move(plan)));
            }
            // Carried out on copies first, so a limit error changes nothing.
            std::vector<std::pair<std::size_t, redis_json::node>> results;
            const auto doc_now = [&](std::size_t i) -> redis_json::node {
                for (const auto& [at, doc] : std::views::reverse(results)) {
                    if (a[at] == a[i]) {
                        return doc;
                    }
                }
                return read(a[i])._doc;
            };
            for (const auto& [i, plan] : plans) {
                if (auto next = rc::carry_out(doc_now(i), plan)) {
                    if (too_big(next, *max_bytes)) {
                        return redis_hash_detail::limit_error(*max_bytes, "bytes");
                    }
                    results.emplace_back(i, std::move(next));
                }
            }
            for (auto& [i, doc] : results) {
                const auto cur = live(a[i]);
                install(a[i], std::move(doc), cur ? cur->_expire_at_ms : 0);
            }
            return redis_reply::simple("OK");
        }

        if (id != redis_command_id::json_set && id != redis_command_id::json_del &&
            id != redis_command_id::json_forget) {
            // `key maxbytes` and the client's words after the key.
            if (a.size() < 2 || a.size() < write_arity(id)) {
                return malformed();
            }
            const auto limit = redis_string_detail::parse_u64(a[1]);
            if (!limit) {
                return malformed();
            }
            const std::span<const std::string> rest(a.begin() + 2, a.end());
            if (auto refused = rc::precheck(json_name(id), rest)) {
                return refused;
            }
            const auto cur = read(a[0]);
            if (cur._wrong) {
                return redis_reply::error(std::string(rc::k_wrongtype));
            }
            rc::outcome out;
            switch (id) {
                case redis_command_id::json_numincrby:
                case redis_command_id::json_nummultby:
                    out = rc::number_op(cur._doc, rest, id == redis_command_id::json_nummultby);
                    break;
                case redis_command_id::json_strappend:
                    out = rc::strappend(cur._doc, rest);
                    break;
                case redis_command_id::json_arrappend:
                    out = rc::arrappend(cur._doc, rest);
                    break;
                case redis_command_id::json_arrinsert:
                    out = rc::arrinsert(cur._doc, rest);
                    break;
                case redis_command_id::json_arrpop:
                    out = rc::arrpop(cur._doc, rest);
                    break;
                case redis_command_id::json_arrtrim:
                    out = rc::arrtrim(cur._doc, rest);
                    break;
                case redis_command_id::json_clear:
                    out = rc::clear(cur._doc, rest);
                    break;
                case redis_command_id::json_toggle:
                    out = rc::toggle(cur._doc, rest);
                    break;
                default:
                    out = rc::merge(cur._doc, rest);
                    break;
            }
            if (out._change == rc::change::none) {
                return std::move(out._reply);
            }
            if (cur._doc && !redis_string_detail::may_mutate_key(c, 0)) {
                return conflict();
            }
            // A document already over a lowered limit may still shrink.
            const auto before = cur._doc ? redis_json::bytes_of(*cur._doc) : 0;
            if (too_big(out._doc, *limit) && redis_json::bytes_of(*out._doc) > before) {
                return redis_hash_detail::limit_error(*limit, "bytes");
            }
            install(a[0], std::move(out._doc), cur._entry ? cur._entry->_expire_at_ms : 0);
            return std::move(out._reply);
        }

        if (a.empty()) {
            return malformed();
        }
        const auto& key = a[0];
        const auto cur = read(key);
        if (cur._wrong) {
            return redis_reply::error(std::string(rc::k_wrongtype));
        }
        rc::outcome out;
        std::uint64_t max_bytes = 0;
        if (id == redis_command_id::json_set) {
            if (a.size() != 5) {
                return malformed();
            }
            const auto limit = redis_string_detail::parse_u64(a[1]);
            const auto cond = condition_of(a[4]);
            if (!limit || !cond) {
                return malformed();
            }
            max_bytes = *limit;
            out = rc::set(cur._doc, a[2], a[3], *cond);
        } else {
            if (a.size() > 2) {
                return malformed();
            }
            std::optional<std::string_view> path;
            if (a.size() == 2) {
                path = a[1];
            }
            out = rc::del(cur._doc, path);
        }
        if (out._change == rc::change::none) {
            return std::move(out._reply);
        }
        if (cur._doc && !redis_string_detail::may_mutate_key(c, 0)) {
            return conflict();
        }
        if (out._change == rc::change::erase) {
            store.erase(key);
            return std::move(out._reply);
        }
        if (id == redis_command_id::json_set && too_big(out._doc, max_bytes)) {
            return redis_hash_detail::limit_error(max_bytes, "bytes");
        }
        install(key, std::move(out._doc), cur._entry ? cur._entry->_expire_at_ms : 0);
        return std::move(out._reply);
    }
}

}  // namespace kythira
