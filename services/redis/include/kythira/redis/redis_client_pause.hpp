// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0
#pragma once

/// @file redis_client_pause.hpp
/// @brief `CLIENT PAUSE` across the whole cluster
///        (.kiro/specs/redis-migration-tooling/ task 11c).
///
/// A pause is one catalog setting, `client-pause`, whose text is
/// `<until unix ms> WRITE|ALL`. Every front end reads it when the catalog
/// moves on (the writer waits for the gateways to confirm), so a client is
/// held whichever gateway it talks to. The deadline is wall-clock time in
/// the record itself: the pause ends then even if the gateway that set it
/// is gone. Holding a command is the connection's job; this header only
/// says what a pause is and which commands it holds, as Redis 7 does.

#include <algorithm>
#include <charconv>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

#include <kythira/redis/redis_command_ids.hpp>
#include <kythira/redis/resp_protocol.hpp>

namespace kythira::redis_client_pause {

/// The catalog setting that holds the pause.
inline constexpr std::string_view k_setting = "client-pause";

enum class mode : std::uint8_t {
    /// Writes and commands that may write are held; reads go on.
    write = 1,
    /// Every client command is held.
    all = 2,
};

struct record {
    std::int64_t _until_ms = 0;
    mode _mode = mode::all;
    auto operator==(const record&) const -> bool = default;
};

[[nodiscard]] inline auto mode_name(mode m) -> std::string_view {
    return m == mode::write ? "WRITE" : "ALL";
}

[[nodiscard]] inline auto format(const record& r) -> std::string {
    return std::to_string(r._until_ms) + " " + std::string(mode_name(r._mode));
}

/// The setting's text back into a record; nullopt for anything else,
/// which then pauses nothing.
[[nodiscard]] inline auto parse(std::string_view text) -> std::optional<record> {
    const auto space = text.find(' ');
    if (space == std::string_view::npos) {
        return std::nullopt;
    }
    record r;
    const auto digits = text.substr(0, space);
    const auto [end, ec] =
        std::from_chars(digits.data(), digits.data() + digits.size(), r._until_ms);
    if (ec != std::errc{} || end != digits.data() + digits.size()) {
        return std::nullopt;
    }
    const auto m = text.substr(space + 1);
    if (m == "WRITE") {
        r._mode = mode::write;
    } else if (m == "ALL") {
        r._mode = mode::all;
    } else {
        return std::nullopt;
    }
    return r;
}

/// `CLIENT PAUSE <timeout> [WRITE|ALL]` (argv from `CLIENT`): the timeout
/// in milliseconds and the mode, or the error line Redis answers.
struct request {
    std::int64_t _timeout_ms = 0;
    mode _mode = mode::all;
};

[[nodiscard]] inline auto parse_request(const std::vector<std::string>& argv)
    -> std::variant<request, std::string> {
    if (argv.size() < 3 || argv.size() > 4) {
        return std::string("ERR wrong number of arguments for 'client|pause' command");
    }
    request r;
    const auto& t = argv[2];
    const auto [end, ec] = std::from_chars(t.data(), t.data() + t.size(), r._timeout_ms);
    if (t.empty() || ec != std::errc{} || end != t.data() + t.size()) {
        return std::string("ERR timeout is not an integer or out of range");
    }
    if (r._timeout_ms < 0) {
        return std::string("ERR timeout is negative");
    }
    if (argv.size() == 4) {
        const auto m = resp_to_upper(argv[3]);
        if (m == "WRITE") {
            r._mode = mode::write;
        } else if (m == "ALL") {
            r._mode = mode::all;
        } else {
            return std::string("ERR syntax error");
        }
    }
    return r;
}

/// A new pause over the one in force, as Redis combines them: the later
/// deadline and the stricter mode. A lapsed pause counts for nothing.
[[nodiscard]] inline auto merge(const std::optional<record>& current, const record& next,
                                std::int64_t now_ms) -> record {
    if (!current || current->_until_ms <= now_ms) {
        return next;
    }
    record r;
    r._until_ms = std::max(current->_until_ms, next._until_ms);
    r._mode = (current->_mode == mode::all || next._mode == mode::all) ? mode::all : mode::write;
    return r;
}

/// Commands no pause holds: the ones that lift a pause or manage the
/// connection, and the replication handshake (a replica's stream is never
/// paused in Redis).
[[nodiscard]] inline auto exempt(std::string_view upper) -> bool {
    return upper == "CLIENT" || upper == "AUTH" || upper == "HELLO" || upper == "QUIT" ||
           upper == "RESET" || upper == "SYNC" || upper == "PSYNC" || upper == "REPLCONF";
}

/// A command a `WRITE` pause holds: a write, or one that may write or
/// propagate (Redis 7's "may-replicate": scripts and functions that are
/// not read-only, `PUBLISH`, `PFCOUNT`, `WAIT`).
[[nodiscard]] inline auto may_write(std::string_view upper) -> bool {
    if (upper == "EVAL" || upper == "EVALSHA" || upper == "FCALL" || upper == "PUBLISH" ||
        upper == "SPUBLISH" || upper == "PFCOUNT" || upper == "WAIT" || upper == "WAITAOF") {
        return true;
    }
    const auto* info = find_redis_command(upper);
    return info != nullptr && (info->flags & redis_command_flag::write) != 0;
}

/// Whether `pause` holds a command named `upper` (upper case) now. In a
/// transaction only `EXEC` is held, as in Redis: queued commands wait for
/// it, and `queued_write` says whether one of them may write.
[[nodiscard]] inline auto holds(const record& pause, std::int64_t now_ms, std::string_view upper,
                                bool in_multi, bool queued_write) -> bool {
    if (pause._until_ms <= now_ms || exempt(upper)) {
        return false;
    }
    if (in_multi && upper != "EXEC") {
        return false;
    }
    if (pause._mode == mode::all) {
        return true;
    }
    if (upper == "EXEC") {
        return queued_write;
    }
    return may_write(upper);
}

}  // namespace kythira::redis_client_pause
