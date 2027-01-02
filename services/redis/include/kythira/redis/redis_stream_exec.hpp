// Copyright (c) 2027 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file redis_stream_exec.hpp
/// Stream commands (.kiro/specs/redis-general-data-types/ task 39,
/// Requirement 40): parsing on the front end, `apply()` for the writes and
/// evaluation where the key lives for the reads, as Redis 7.4's t_stream.c
/// does them.
///
/// Writes travel as format-0x03 `exec` records in a normal form the front
/// end builds, so replicas parse nothing a client wrote and every argument
/// error is answered before anything is proposed:
///
/// | command  | record arguments                                              |
/// |----------|---------------------------------------------------------------|
/// | `XADD`   | key max-bytes max-count flags id trim field value...          |
/// | `XTRIM`  | key trim                                                      |
/// | `XDEL`   | key id...                                                     |
/// | `XSETID` | key id entries-added max-deleted-id                           |
///
/// `flags` is `NOMKSTREAM`'s bit; `id` is `*`, `<ms>-*` or `<ms>-<seq>`;
/// `trim` is three arguments, `none|maxlen|minid`, the count or ID, and
/// `=` or `~<limit>`, the limit already resolved as Redis resolves it (10000
/// for `~` without `LIMIT`, 0 for none). `entries-added` is `-` when not
/// given. An auto-generated ID takes its milliseconds from the record's
/// command time (Requirement 40.3), so every replica assigns the same one.

#include <kythira/redis/redis_command_ids.hpp>
#include <kythira/redis/redis_hash_exec.hpp>
#include <kythira/redis/redis_kv_commands.hpp>
#include <kythira/redis/redis_reply.hpp>
#include <kythira/redis/redis_stream_value.hpp>
#include <kythira/redis/redis_string_exec.hpp>
#include <kythira/redis/redis_value.hpp>
#include <kythira/redis/resp_protocol.hpp>

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <limits>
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

namespace redis_stream_detail {

inline constexpr std::string_view k_invalid_id =
    "ERR Invalid stream ID specified as stream command argument";
inline constexpr std::string_view k_id_too_small =
    "ERR The ID specified in XADD is equal or smaller than the target stream top item";
inline constexpr std::string_view k_id_zero =
    "ERR The ID specified in XADD must be greater than 0-0";
inline constexpr std::string_view k_exhausted =
    "ERR The stream has exhausted the last possible ID, unable to add more items";
inline constexpr std::string_view k_both_strategies =
    "ERR syntax error, MAXLEN and MINID options at the same time are not compatible";

/// `NOMKSTREAM`'s bit in an `XADD` record.
inline constexpr unsigned k_nomkstream = 1U;

/// Redis's `stream-node-max-entries` default times 100: `~`'s default
/// `LIMIT`.
inline constexpr std::int64_t k_default_approx_limit = 10000;

[[nodiscard]] inline auto is_stream_write(redis_command_id id) noexcept -> bool {
    switch (id) {
        case redis_command_id::xadd:
        case redis_command_id::xtrim:
        case redis_command_id::xdel:
        case redis_command_id::xsetid:
            return true;
        default:
            return false;
    }
}

/// Single-key stream reads the data side evaluates.
[[nodiscard]] inline auto is_stream_read(redis_command_id id) noexcept -> bool {
    switch (id) {
        case redis_command_id::xrange:
        case redis_command_id::xrevrange:
        case redis_command_id::xlen:
        case redis_command_id::xinfo:
            return true;
        default:
            return false;
    }
}

[[nodiscard]] inline auto error(std::string_view text) -> redis_reply {
    return redis_reply::error(std::string(text));
}

/// Redis's `string2ull`: `string2ll` when it parses and is not negative,
/// otherwise `strtoull`, which also takes leading space and a sign, on the
/// C string.
[[nodiscard]] inline auto parse_u64(const std::string& c_str) -> std::optional<std::uint64_t> {
    if (const auto ll = redis_string_detail::parse_int64(c_str)) {
        if (*ll < 0) {
            return std::nullopt;
        }
        return static_cast<std::uint64_t>(*ll);
    }
    if (c_str.empty()) {
        return std::nullopt;
    }
    errno = 0;
    char* end = nullptr;
    const auto v = std::strtoull(c_str.c_str(), &end, 10);
    if (errno == EINVAL || errno == ERANGE || *end != '\0') {
        return std::nullopt;
    }
    return static_cast<std::uint64_t>(v);
}

/// A client's stream ID (streamGenericParseIDOrReply): `-`, `+` (unless
/// `strict`), `<ms>`, `<ms>-<seq>` or, where `seq_given` is asked for,
/// `<ms>-*`. A missing sequence is `missing_seq`. Read as a C string, as
/// Redis copies it into a buffer of 128.
[[nodiscard]] inline auto parse_id(std::string_view text, std::uint64_t missing_seq, bool strict,
                                   bool* seq_given = nullptr) -> std::optional<redis_stream_id> {
    if (text.size() > 127) {
        return std::nullopt;
    }
    std::string buf(text.substr(0, text.find('\0')));
    if (strict && (buf == "-" || buf == "+")) {
        return std::nullopt;
    }
    if (seq_given != nullptr) {
        *seq_given = true;
    }
    if (buf == "-") {
        return redis_stream_id{};
    }
    if (buf == "+") {
        return redis_stream_id::max();
    }
    const auto dash = buf.find('-');
    const auto ms = parse_u64(buf.substr(0, dash));
    if (!ms) {
        return std::nullopt;
    }
    if (dash == std::string::npos) {
        return redis_stream_id{*ms, missing_seq};
    }
    const auto tail = buf.substr(dash + 1);
    if (seq_given != nullptr && tail == "*") {
        *seq_given = false;
        return redis_stream_id{*ms, 0};
    }
    const auto seq = parse_u64(tail);
    if (!seq) {
        return std::nullopt;
    }
    return redis_stream_id{*ms, *seq};
}

/// The record's form of an ID, which `parse_id` reads back.
[[nodiscard]] inline auto id_arg(redis_stream_id id) -> std::string {
    return id.text();
}

/// A trim: strategy, its count or ID, exact or approximate with a limit.
struct trim_spec {
    enum class strategy : std::uint8_t {
        none,
        maxlen,
        minid
    };
    strategy _strategy = strategy::none;
    std::int64_t _maxlen = 0;
    redis_stream_id _minid;
    bool _approx = false;
    std::int64_t _limit = 0;
};

/// What `XADD` and `XTRIM` parsed (streamParseAddOrTrimArgsOrReply).
struct add_trim_args {
    trim_spec _trim;
    bool _nomkstream = false;
    bool _id_given = false;
    bool _seq_given = true;
    redis_stream_id _id;
    /// Where the ID is (`XADD`): the fields start one after it.
    std::size_t _id_pos = 0;
};

/// Parses `argv` (the whole command) as Redis does, answering its errors
/// in its order. `XADD`'s arity is the caller's.
[[nodiscard]] inline auto parse_add_trim(std::span<const std::string> argv, bool xadd)
    -> std::variant<add_trim_args, redis_reply> {
    using s = trim_spec::strategy;
    add_trim_args out;
    auto& t = out._trim;
    bool limit_given = false;
    std::size_t i = 2;
    const auto argc = argv.size();
    for (; i < argc; ++i) {
        const auto more = argc - 1 - i;
        const auto opt = resp_to_upper(argv[i]);
        if (xadd && argv[i] == "*") {
            break;
        }
        if ((opt == "MAXLEN" || opt == "MINID") && more > 0) {
            if (t._strategy != s::none) {
                return error(k_both_strategies);
            }
            t._approx = false;
            if (more >= 2 && argv[i + 1] == "~") {
                t._approx = true;
                ++i;
            } else if (more >= 2 && argv[i + 1] == "=") {
                ++i;
            }
            if (opt == "MAXLEN") {
                const auto n = redis_string_detail::parse_int64(argv[i + 1]);
                if (!n) {
                    return error(redis_string_detail::k_not_integer);
                }
                if (*n < 0) {
                    return error("ERR The MAXLEN argument must be >= 0.");
                }
                t._maxlen = *n;
                t._strategy = s::maxlen;
            } else {
                const auto id = parse_id(argv[i + 1], 0, true);
                if (!id) {
                    return error(k_invalid_id);
                }
                t._minid = *id;
                t._strategy = s::minid;
            }
            ++i;
        } else if (opt == "LIMIT" && more > 0) {
            const auto n = redis_string_detail::parse_int64(argv[i + 1]);
            if (!n) {
                return error(redis_string_detail::k_not_integer);
            }
            if (*n < 0) {
                return error("ERR The LIMIT argument must be >= 0.");
            }
            t._limit = *n;
            limit_given = true;
            ++i;
        } else if (xadd && opt == "NOMKSTREAM") {
            out._nomkstream = true;
        } else if (xadd) {
            bool seq_given = true;
            const auto id = parse_id(argv[i], 0, true, &seq_given);
            if (!id) {
                return error(k_invalid_id);
            }
            out._id = *id;
            out._id_given = true;
            out._seq_given = seq_given;
            break;
        } else {
            return error(redis_string_detail::k_syntax);
        }
    }
    out._id_pos = i;
    if (t._limit != 0 && t._strategy == s::none) {
        return error(
            "ERR syntax error, LIMIT cannot be used without specifying a trimming strategy");
    }
    if (!xadd && t._strategy == s::none) {
        return error("ERR syntax error, XTRIM must be called with a trimming strategy");
    }
    if (limit_given) {
        if (!t._approx) {
            return error("ERR syntax error, LIMIT cannot be used without the special ~ option");
        }
    } else {
        t._limit = t._approx ? k_default_approx_limit : 0;
    }
    return out;
}

/// The record's three trim arguments.
inline auto put_trim(std::vector<std::string>& out, const trim_spec& t) -> void {
    using s = trim_spec::strategy;
    switch (t._strategy) {
        case s::none:
            out.emplace_back("none");
            out.emplace_back("0");
            break;
        case s::maxlen:
            out.emplace_back("maxlen");
            out.push_back(std::to_string(t._maxlen));
            break;
        case s::minid:
            out.emplace_back("minid");
            out.push_back(id_arg(t._minid));
            break;
    }
    out.push_back(t._approx ? "~" + std::to_string(t._limit) : std::string("="));
}

/// Reads the record's three trim arguments at `a[at]`.
[[nodiscard]] inline auto read_trim(std::span<const std::string> a, std::size_t at)
    -> std::optional<trim_spec> {
    using s = trim_spec::strategy;
    if (a.size() < at + 3) {
        return std::nullopt;
    }
    trim_spec t;
    if (a[at] == "maxlen") {
        const auto n = redis_string_detail::parse_int64(a[at + 1]);
        if (!n || *n < 0) {
            return std::nullopt;
        }
        t._strategy = s::maxlen;
        t._maxlen = *n;
    } else if (a[at] == "minid") {
        const auto id = parse_id(a[at + 1], 0, true);
        if (!id) {
            return std::nullopt;
        }
        t._strategy = s::minid;
        t._minid = *id;
    } else if (a[at] != "none") {
        return std::nullopt;
    }
    const auto& mode = a[at + 2];
    if (mode.starts_with('~')) {
        const auto n = redis_string_detail::parse_int64(std::string_view(mode).substr(1));
        if (!n || *n < 0) {
            return std::nullopt;
        }
        t._approx = true;
        t._limit = *n;
    } else if (mode != "=") {
        return std::nullopt;
    }
    return t;
}

/// Trims `s` as Redis's streamTrim does, over this stream's chunks instead
/// of Redis's radix-tree nodes (design D13): whole chunks from the front
/// while the trim allows, then (exact trims only) entries from the first
/// chunk left. Returns how many entries went and updates the recorded
/// first ID.
inline auto trim_stream(redis_stream& s, const trim_spec& t) -> std::int64_t {
    using k = trim_spec::strategy;
    if (t._strategy == k::none) {
        return 0;
    }
    const auto maxlen = static_cast<std::size_t>(t._maxlen);
    std::int64_t deleted = 0;
    while (!s.chunks().empty()) {
        if (t._strategy == k::maxlen && s.size() <= maxlen) {
            break;
        }
        const auto& front = *s.chunks().front();
        const auto entries = static_cast<std::int64_t>(front.size());
        if (t._limit != 0 && deleted + entries > t._limit) {
            break;
        }
        const bool whole = t._strategy == k::maxlen ? s.size() - front.size() >= maxlen
                                                    : front.back()._id < t._minid;
        if (whole) {
            s.erase_front(front.size());
            deleted += entries;
            continue;
        }
        if (t._approx) {
            break;
        }
        std::size_t n = 0;
        if (t._strategy == k::maxlen) {
            n = s.size() - maxlen;
        } else {
            while (n < front.size() && front[n]._id < t._minid) {
                ++n;
            }
        }
        s.erase_front(n);
        deleted += static_cast<std::int64_t>(n);
        break;
    }
    if (s.empty()) {
        s.meta()._first_id = {};
    } else if (deleted != 0) {
        s.meta()._first_id = s.first()->_id;
    }
    return deleted;
}

/// One entry as `XRANGE` answers it: its ID and its fields and values.
[[nodiscard]] inline auto entry_reply(const redis_stream_entry& e) -> redis_reply {
    std::vector<redis_reply> fields;
    fields.reserve(e._fields.size());
    for (const auto& f : e._fields) {
        fields.push_back(redis_reply::bulk(f));
    }
    return redis_reply::array(
        {redis_reply::bulk(e._id.text()), redis_reply::array(std::move(fields))});
}

/// `XRANGE`/`XREVRANGE`'s parsed arguments.
struct range_query {
    redis_stream_id _from;
    redis_stream_id _to;
    bool _reverse = false;
    /// -1: no COUNT; 0: COUNT 0 (a null array); otherwise the most entries.
    std::int64_t _count = -1;
};

/// Parses `XRANGE key start end [COUNT n]` (or `XREVRANGE key end start`)
/// from the arguments after the key (xrangeGenericCommand).
[[nodiscard]] inline auto parse_range(bool reverse, std::span<const std::string> args)
    -> std::variant<range_query, redis_reply> {
    if (args.size() < 2) {
        return error(redis_string_detail::k_syntax);
    }
    range_query q;
    q._reverse = reverse;
    const auto interval = [](std::string_view text, std::uint64_t missing,
                             bool& exclusive) -> std::optional<redis_stream_id> {
        const auto c = text.substr(0, text.find('\0'));
        exclusive = c.size() > 1 && c[0] == '(';
        return exclusive ? parse_id(text.substr(1), missing, true) : parse_id(text, missing, false);
    };
    bool start_ex = false;
    bool end_ex = false;
    const auto start = interval(reverse ? args[1] : args[0], 0, start_ex);
    if (!start) {
        return error(k_invalid_id);
    }
    q._from = *start;
    if (start_ex && !q._from.increment()) {
        return error("ERR invalid start ID for the interval");
    }
    const auto end =
        interval(reverse ? args[0] : args[1], std::numeric_limits<std::uint64_t>::max(), end_ex);
    if (!end) {
        return error(k_invalid_id);
    }
    q._to = *end;
    if (end_ex && !q._to.decrement()) {
        return error("ERR invalid end ID for the interval");
    }
    for (std::size_t j = 2; j < args.size(); ++j) {
        if (resp_to_upper(args[j]) == "COUNT" && j + 1 < args.size()) {
            const auto n = redis_string_detail::parse_int64(args[j + 1]);
            if (!n) {
                return error(redis_string_detail::k_not_integer);
            }
            q._count = std::max<std::int64_t>(*n, 0);
            ++j;
        } else {
            return error(redis_string_detail::k_syntax);
        }
    }
    return q;
}

/// The entries a range query finds.
[[nodiscard]] inline auto range_reply(const redis_stream& s, const range_query& q) -> redis_reply {
    if (q._count == 0) {
        return redis_reply::null_array();
    }
    std::vector<redis_reply> out;
    s.visit(q._from, q._to, q._reverse, [&](const redis_stream_entry& e) {
        out.push_back(entry_reply(e));
        return q._count < 0 || std::cmp_less(out.size(), q._count);
    });
    return redis_reply::array(std::move(out));
}

/// `XREAD`'s parsed options (xreadCommand's argument loop).
struct xread_query {
    /// 0: no limit.
    std::int64_t _count = 0;
    /// Milliseconds; empty without `BLOCK`, 0 waits forever.
    std::optional<std::int64_t> _block;
    std::vector<std::string> _keys;
    /// As given: `$`, `+` or an ID, checked per key in order.
    std::vector<std::string> _ids;
};

/// Parses `XREAD [COUNT n] [BLOCK ms] STREAMS key... id...` (the whole
/// command), with Redis's errors in its order; the IDs are checked later,
/// key by key, after each key's type, as Redis checks them.
[[nodiscard]] inline auto parse_xread(std::span<const std::string> a)
    -> std::variant<xread_query, redis_reply> {
    xread_query q;
    const auto is = [](const std::string& word, std::string_view want) {
        return std::ranges::equal(word, want, [](char x, char y) {
            return std::tolower(static_cast<unsigned char>(x)) == y;
        });
    };
    std::size_t streams_at = 0;
    for (std::size_t i = 1; i < a.size(); ++i) {
        const bool more = i + 1 < a.size();
        if (is(a[i], "block") && more) {
            ++i;
            // getTimeoutFromObjectOrReply in milliseconds.
            const auto t = redis_string_detail::parse_int64(a[i]);
            if (!t) {
                return error("ERR timeout is not an integer or out of range");
            }
            if (*t < 0) {
                return error("ERR timeout is negative");
            }
            q._block = t;
        } else if (is(a[i], "count") && more) {
            ++i;
            const auto n = redis_string_detail::parse_int64(a[i]);
            if (!n) {
                return error("ERR value is not an integer or out of range");
            }
            q._count = *n < 0 ? 0 : *n;
        } else if (is(a[i], "streams") && more) {
            streams_at = i + 1;
            if ((a.size() - streams_at) % 2 != 0) {
                return error(
                    "ERR Unbalanced 'xread' list of streams: for each stream key an ID or '$' "
                    "must be specified.");
            }
            break;
        } else if (is(a[i], "group") && i + 2 < a.size()) {
            return error(
                "ERR The GROUP option is only supported by XREADGROUP. You called XREAD "
                "instead.");
        } else if (is(a[i], "noack")) {
            return error(
                "ERR The NOACK option is only supported by XREADGROUP. You called XREAD "
                "instead.");
        } else {
            return error(redis_string_detail::k_syntax);
        }
    }
    if (streams_at == 0) {
        return error(redis_string_detail::k_syntax);
    }
    const auto n = (a.size() - streams_at) / 2;
    q._keys.assign(a.begin() + static_cast<std::ptrdiff_t>(streams_at),
                   a.begin() + static_cast<std::ptrdiff_t>(streams_at + n));
    q._ids.assign(a.begin() + static_cast<std::ptrdiff_t>(streams_at + n), a.end());
    return q;
}

/// An `XREAD` ID other than `$` and `+`: `>` is XREADGROUP's, and the rest
/// parse strictly with a missing sequence of 0.
[[nodiscard]] inline auto parse_xread_id(std::string_view text)
    -> std::variant<redis_stream_id, redis_reply> {
    if (text == ">") {
        return error(
            "ERR The > ID can be specified only when calling XREADGROUP using the GROUP "
            "<group> <consumer> option.");
    }
    if (auto id = parse_id(text, 0, true)) {
        return *id;
    }
    return error(k_invalid_id);
}

/// `XINFO`'s help text (addReplyHelp around xinfoCommand's lines).
[[nodiscard]] inline auto xinfo_help() -> redis_reply {
    std::vector<redis_reply> lines;
    for (const auto* line :
         {"XINFO <subcommand> [<arg> [value] [opt] ...]. Subcommands are:",
          "CONSUMERS <key> <groupname>", "    Show consumers of <groupname>.", "GROUPS <key>",
          "    Show the stream consumer groups.", "STREAM <key> [FULL [COUNT <count>]",
          "    Show information about the stream.", "HELP", "    Print this help."}) {
        lines.push_back(redis_reply::simple(line));
    }
    return redis_reply::array(std::move(lines));
}

/// What `XINFO <sub> ...` asks, checked as Redis checks it before the key
/// is looked up: the subcommand must exist and have its arity
/// (`stream` -3, `groups` 3, `consumers` 4, `help` 2). `HELP` answers
/// here; otherwise nothing, and the key is `a[2]`.
[[nodiscard]] inline auto xinfo_precheck(std::span<const std::string> a)
    -> std::optional<redis_reply> {
    std::string sub = a[1];
    std::ranges::transform(sub, sub.begin(),
                           [](unsigned char ch) { return static_cast<char>(std::toupper(ch)); });
    std::string lower = sub;
    std::ranges::transform(lower, lower.begin(),
                           [](unsigned char ch) { return static_cast<char>(std::tolower(ch)); });
    const auto n = a.size();
    const auto arity = [&](bool ok) -> std::optional<redis_reply> {
        if (ok) {
            return std::nullopt;
        }
        return error("ERR wrong number of arguments for 'xinfo|" + lower + "' command");
    };
    if (sub == "HELP") {
        if (auto e = arity(n == 2)) {
            return e;
        }
        return xinfo_help();
    }
    if (sub == "STREAM") {
        return arity(n >= 3);
    }
    if (sub == "GROUPS") {
        return arity(n == 3);
    }
    if (sub == "CONSUMERS") {
        return arity(n == 4);
    }
    return error("ERR unknown subcommand '" + a[1].substr(0, 128) + "'. Try XINFO HELP.");
}

/// `XINFO`'s answer on `s` once the key holds a stream: `args` is the
/// subcommand, the key and the rest (xinfoCommand,
/// xinfoReplyWithStreamInfo). A stream has no consumer groups until
/// task 40, so `GROUPS` is empty and `CONSUMERS` names no group. The
/// radix-tree counts are Kythira's 128-entry runs (D13): Redis's node
/// layout depends on its settings and history, and for a stream that fits
/// one Redis node the numbers agree (one key, two nodes; an empty stream
/// zero and one).
[[nodiscard]] inline auto xinfo_reply(const redis_stream& s, std::span<const std::string> args)
    -> redis_reply {
    std::string sub = args[0];
    std::ranges::transform(sub, sub.begin(),
                           [](unsigned char ch) { return static_cast<char>(std::toupper(ch)); });
    if (sub == "GROUPS") {
        return redis_reply::array({});
    }
    if (sub == "CONSUMERS") {
        return error("NOGROUP No such consumer group '" + args[2] + "' for key name '" + args[1] +
                     "'");
    }
    const auto opts = args.subspan(2);
    const auto syntax = [&] {
        return error("ERR unknown subcommand or wrong number of arguments for '" +
                     args[0].substr(0, 128) + "'. Try XINFO HELP.");
    };
    const auto is = [](const std::string& word, std::string_view want) {
        return std::ranges::equal(word, want, [](char x, char y) {
            return std::tolower(static_cast<unsigned char>(x)) == y;
        });
    };
    bool full = false;
    std::int64_t count = 10;
    if (!opts.empty()) {
        if ((opts.size() != 1 && opts.size() != 3) || !is(opts[0], "full")) {
            return syntax();
        }
        full = true;
        if (opts.size() == 3) {
            if (!is(opts[1], "count")) {
                return syntax();
            }
            const auto n = redis_string_detail::parse_int64(opts[2]);
            if (!n) {
                return error("ERR value is not an integer or out of range");
            }
            count = *n < 0 ? 10 : *n;
        }
    }
    const auto& m = s.meta();
    const auto keys = static_cast<std::int64_t>(s.chunks().size());
    std::vector<redis_reply> out{
        redis_reply::bulk("length"),
        redis_reply::integer(static_cast<std::int64_t>(s.size())),
        redis_reply::bulk("radix-tree-keys"),
        redis_reply::integer(keys),
        redis_reply::bulk("radix-tree-nodes"),
        redis_reply::integer(keys + 1),
        redis_reply::bulk("last-generated-id"),
        redis_reply::bulk(m._last_id.text()),
        redis_reply::bulk("max-deleted-entry-id"),
        redis_reply::bulk(m._max_deleted_id.text()),
        redis_reply::bulk("entries-added"),
        redis_reply::integer(static_cast<std::int64_t>(m._entries_added)),
        redis_reply::bulk("recorded-first-entry-id"),
        redis_reply::bulk(m._first_id.text()),
    };
    if (!full) {
        out.push_back(redis_reply::bulk("groups"));
        out.push_back(redis_reply::integer(0));
        out.push_back(redis_reply::bulk("first-entry"));
        out.push_back(s.first() != nullptr ? entry_reply(*s.first()) : redis_reply::null());
        out.push_back(redis_reply::bulk("last-entry"));
        out.push_back(s.last() != nullptr ? entry_reply(*s.last()) : redis_reply::null());
    } else {
        std::vector<redis_reply> entries;
        s.visit(redis_stream_id{}, redis_stream_id::max(), false, [&](const redis_stream_entry& e) {
            entries.push_back(entry_reply(e));
            return count == 0 || std::cmp_less(entries.size(), count);
        });
        out.push_back(redis_reply::bulk("entries"));
        out.push_back(redis_reply::array(std::move(entries)));
        out.push_back(redis_reply::bulk("groups"));
        out.push_back(redis_reply::array({}));
    }
    return redis_reply::map(std::move(out));
}

/// Builds a write's record arguments from the whole command, or answers
/// the argument error Redis would, before any key is looked up.
[[nodiscard]] inline auto write_args(redis_command_id id, std::span<const std::string> a,
                                     std::uint64_t max_bytes, std::uint64_t max_count)
    -> std::variant<std::vector<std::string>, redis_reply> {
    std::vector<std::string> out{a[1]};
    switch (id) {
        case redis_command_id::xadd: {
            auto parsed = parse_add_trim(a, true);
            if (auto* r = std::get_if<redis_reply>(&parsed)) {
                return std::move(*r);
            }
            const auto& p = std::get<add_trim_args>(parsed);
            const auto fields_at = p._id_pos + 1;
            if (a.size() < fields_at + 2 || (a.size() - fields_at) % 2 != 0) {
                return error("ERR wrong number of arguments for 'xadd' command");
            }
            if (p._id_given && p._seq_given && p._id.zero()) {
                return error(k_id_zero);
            }
            out.push_back(std::to_string(max_bytes));
            out.push_back(std::to_string(max_count));
            out.push_back(std::to_string(p._nomkstream ? k_nomkstream : 0U));
            out.push_back(!p._id_given   ? std::string("*")
                          : p._seq_given ? id_arg(p._id)
                                         : std::to_string(p._id._ms) + "-*");
            put_trim(out, p._trim);
            out.insert(out.end(), a.begin() + static_cast<std::ptrdiff_t>(fields_at), a.end());
            return out;
        }
        case redis_command_id::xtrim: {
            auto parsed = parse_add_trim(a, false);
            if (auto* r = std::get_if<redis_reply>(&parsed)) {
                return std::move(*r);
            }
            put_trim(out, std::get<add_trim_args>(parsed)._trim);
            return out;
        }
        case redis_command_id::xdel:
            for (std::size_t j = 2; j < a.size(); ++j) {
                const auto parsed = parse_id(a[j], 0, true);
                if (!parsed) {
                    return error(k_invalid_id);
                }
                out.push_back(id_arg(*parsed));
            }
            return out;
        case redis_command_id::xsetid: {
            const auto target = parse_id(a[2], 0, true);
            if (!target) {
                return error(k_invalid_id);
            }
            std::string entries_added = "-";
            redis_stream_id max_deleted;
            for (std::size_t j = 3; j < a.size();) {
                const auto opt = resp_to_upper(a[j]);
                const bool more = j + 1 < a.size();
                if (opt == "ENTRIESADDED" && more) {
                    const auto n = redis_string_detail::parse_int64(a[j + 1]);
                    if (!n) {
                        return error(redis_string_detail::k_not_integer);
                    }
                    if (*n < 0) {
                        return error("ERR entries_added must be positive");
                    }
                    entries_added = std::to_string(*n);
                } else if (opt == "MAXDELETEDID" && more) {
                    const auto m = parse_id(a[j + 1], 0, true);
                    if (!m) {
                        return error(k_invalid_id);
                    }
                    if (*target < *m) {
                        return error(
                            "ERR The ID specified in XSETID is smaller than the "
                            "provided max_deleted_entry_id");
                    }
                    max_deleted = *m;
                } else {
                    return error(redis_string_detail::k_syntax);
                }
                j += 2;
            }
            out.push_back(id_arg(*target));
            out.push_back(std::move(entries_added));
            out.push_back(id_arg(max_deleted));
            return out;
        }
        default:
            return error(redis_string_detail::k_syntax);
    }
}

/// The ID `XADD` assigns (streamAppendItem and streamNextID): `given` when
/// the client gave one whole, its milliseconds with the next sequence when
/// it gave `<ms>-*`, otherwise the command time `t`, never going back.
/// Nothing when that ID is not above the last one.
[[nodiscard]] inline auto next_id(const redis_stream& s, std::optional<redis_stream_id> given,
                                  bool seq_given, std::uint64_t t)
    -> std::optional<redis_stream_id> {
    const auto last = s.meta()._last_id;
    redis_stream_id id;
    if (given && !seq_given && last._ms == given->_ms) {
        // `<ms>-*` in the last ID's millisecond: the next sequence number.
        if (last._seq == std::numeric_limits<std::uint64_t>::max()) {
            return std::nullopt;
        }
        id = last;
        ++id._seq;
    } else if (given) {
        id = *given;
    } else if (t > last._ms) {
        id = {t, 0};
    } else {
        id = last;
        (void)id.increment();
    }
    if (id <= last) {
        return std::nullopt;
    }
    return id;
}

}  // namespace redis_stream_detail

/// Applies one single-key stream write at command time `t`, or returns
/// nothing for another command.
template<typename Store>
auto apply_redis_stream_exec(Store& store, const redis_kv_exec_command& c, std::uint64_t t)
    -> std::optional<redis_reply> {
    using namespace redis_stream_detail;
    const auto id = static_cast<redis_command_id>(c._command_id);
    if (!is_stream_write(id)) {
        return std::nullopt;
    }
    const auto& a = c._args;
    const auto malformed = [] { return error(redis_string_detail::k_syntax); };
    const auto live = [&](const std::string& key) {
        auto e = store.find(key);
        if (e && e->_expire_at_ms != 0 && e->_expire_at_ms <= t) {
            e = nullptr;
        }
        return e;
    };
    using handle_type = decltype(live(std::string{}));
    using entry_type = std::remove_cvref_t<decltype(*std::declval<handle_type>())>;
    if constexpr (!requires(entry_type e) { e._stream; }) {
        return error("ERR streams are not supported on this store");
    } else {
        if (a.empty()) {
            return malformed();
        }
        const auto& key = a[0];
        const auto e = live(key);
        if (e && redis_entry_type(*e) != redis_value_type::stream) {
            return error(k_redis_wrongtype);
        }
        // Streams stay when they empty: an empty stream is a key, as in Redis.
        const auto install = [&](redis_stream next, std::uint64_t expire) {
            auto out = std::make_shared<entry_type>();
            out->_type = redis_value_type::stream;
            out->_expire_at_ms = expire;
            out->_stream = std::make_shared<const redis_stream>(std::move(next));
            store.put_entry(key, std::move(out));
        };
        const auto conflict = [] { return error(redis_string_detail::k_conflict); };

        switch (id) {
            case redis_command_id::xadd: {
                if (a.size() < 10) {
                    return malformed();
                }
                const auto max_bytes = redis_string_detail::parse_int64(a[1]);
                const auto max_count = redis_string_detail::parse_int64(a[2]);
                const auto flags = redis_string_detail::parse_int64(a[3]);
                const auto trim = read_trim(a, 5);
                if (!max_bytes || !max_count || !flags || !trim || (a.size() - 8) % 2 != 0) {
                    return malformed();
                }
                std::optional<redis_stream_id> given;
                bool seq_given = true;
                if (a[4] != "*") {
                    given = parse_id(a[4], 0, true, &seq_given);
                    if (!given) {
                        return malformed();
                    }
                }
                if (!e && (static_cast<unsigned>(*flags) & k_nomkstream) != 0) {
                    return redis_reply::null();
                }
                if (e && !redis_string_detail::may_mutate_key(c, 0)) {
                    return conflict();
                }
                redis_stream next = e ? *e->_stream : redis_stream{};
                if (next.meta()._last_id == redis_stream_id::max()) {
                    return error(k_exhausted);
                }
                const auto added = next_id(next, given, seq_given, t);
                if (!added) {
                    return error(k_id_too_small);
                }
                next.append(*added, std::vector<std::string>(a.begin() + 8, a.end()));
                // The limits hold for the stream left after the trim, so a
                // capped stream at its limit keeps taking entries.
                (void)trim_stream(next, *trim);
                if (next.size() > static_cast<std::uint64_t>(*max_count)) {
                    return redis_hash_detail::limit_error(static_cast<std::uint64_t>(*max_count),
                                                          "elements");
                }
                if (next.bytes() > static_cast<std::uint64_t>(*max_bytes)) {
                    return redis_hash_detail::limit_error(static_cast<std::uint64_t>(*max_bytes),
                                                          "bytes");
                }
                install(std::move(next), e ? e->_expire_at_ms : 0);
                return redis_reply::bulk(added->text());
            }
            case redis_command_id::xtrim: {
                const auto trim = read_trim(a, 1);
                if (!trim || a.size() != 4) {
                    return malformed();
                }
                if (!e) {
                    return redis_reply::integer(0);
                }
                redis_stream next = *e->_stream;
                const auto deleted = trim_stream(next, *trim);
                if (deleted != 0) {
                    if (!redis_string_detail::may_mutate_key(c, 0)) {
                        return conflict();
                    }
                    install(std::move(next), e->_expire_at_ms);
                }
                return redis_reply::integer(deleted);
            }
            case redis_command_id::xdel: {
                std::vector<redis_stream_id> ids;
                for (std::size_t j = 1; j < a.size(); ++j) {
                    const auto parsed = parse_id(a[j], 0, true);
                    if (!parsed) {
                        return malformed();
                    }
                    ids.push_back(*parsed);
                }
                if (ids.empty()) {
                    return malformed();
                }
                if (!e) {
                    return redis_reply::integer(0);
                }
                redis_stream next = *e->_stream;
                std::int64_t deleted = 0;
                bool first_entry = false;
                for (const auto& x : ids) {
                    if (!next.erase(x)) {
                        continue;
                    }
                    first_entry = first_entry || x == next.meta()._first_id;
                    if (x > next.meta()._max_deleted_id) {
                        next.meta()._max_deleted_id = x;
                    }
                    ++deleted;
                }
                if (deleted == 0) {
                    return redis_reply::integer(0);
                }
                if (!redis_string_detail::may_mutate_key(c, 0)) {
                    return conflict();
                }
                if (next.empty()) {
                    next.meta()._first_id = {};
                } else if (first_entry) {
                    next.meta()._first_id = next.first()->_id;
                }
                install(std::move(next), e->_expire_at_ms);
                return redis_reply::integer(deleted);
            }
            case redis_command_id::xsetid: {
                if (a.size() != 4) {
                    return malformed();
                }
                const auto target = parse_id(a[1], 0, true);
                const auto max_deleted = parse_id(a[3], 0, true);
                std::optional<std::int64_t> entries_added;
                if (a[2] != "-") {
                    entries_added = redis_string_detail::parse_int64(a[2]);
                    if (!entries_added || *entries_added < 0) {
                        return malformed();
                    }
                }
                if (!target || !max_deleted) {
                    return malformed();
                }
                if (!e) {
                    return error("ERR no such key");
                }
                const auto& s = *e->_stream;
                if (*target < s.meta()._max_deleted_id) {
                    return error(
                        "ERR The ID specified in XSETID is smaller than current "
                        "max_deleted_entry_id");
                }
                if (!s.empty()) {
                    if (*target < s.last()->_id) {
                        return error(
                            "ERR The ID specified in XSETID is smaller than the target "
                            "stream top item");
                    }
                    if (entries_added && std::cmp_greater(s.size(), *entries_added)) {
                        return error(
                            "ERR The entries_added specified in XSETID is smaller than "
                            "the target stream length");
                    }
                }
                if (!redis_string_detail::may_mutate_key(c, 0)) {
                    return conflict();
                }
                redis_stream next = s;
                next.meta()._last_id = *target;
                if (entries_added) {
                    next.meta()._entries_added = static_cast<std::uint64_t>(*entries_added);
                }
                if (!max_deleted->zero()) {
                    next.meta()._max_deleted_id = *max_deleted;
                }
                install(std::move(next), e->_expire_at_ms);
                return redis_reply::simple("OK");
            }
            default:
                return std::nullopt;
        }
    }
}

/// Evaluates a single-key stream read on `stream` (null: the key is
/// missing), with the arguments after the key.
[[nodiscard]] inline auto evaluate_redis_stream_read(const redis_stream* stream,
                                                     redis_command_id id,
                                                     std::span<const std::string> args)
    -> std::optional<redis_reply> {
    using namespace redis_stream_detail;
    switch (id) {
        case redis_command_id::xlen:
            return redis_reply::integer(
                stream != nullptr ? static_cast<std::int64_t>(stream->size()) : 0);
        case redis_command_id::xrange:
        case redis_command_id::xrevrange: {
            auto parsed = parse_range(id == redis_command_id::xrevrange, args);
            if (auto* r = std::get_if<redis_reply>(&parsed)) {
                return std::move(*r);
            }
            if (stream == nullptr) {
                return redis_reply::array({});
            }
            return range_reply(*stream, std::get<range_query>(parsed));
        }
        case redis_command_id::xinfo:
            // `args` is the subcommand, the key and the rest.
            if (stream == nullptr) {
                return error("ERR no such key");
            }
            return xinfo_reply(*stream, args);
        default:
            return std::nullopt;
    }
}

}  // namespace kythira
