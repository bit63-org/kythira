// Copyright (c) 2027 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file redis_debug.hpp
/// `DEBUG` (redis-general-data-types task 45, Requirement 45.8, D19): which
/// of Redis 7.4's subcommands Kythira serves, accepts as inert, or refuses,
/// and the answers that depend only on the request (`PROTOCOL`, `OBJECT`'s
/// line, `HELP`), as Redis 7.4.12 gives them.

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace kythira::redis_debug {

enum class kind : std::uint8_t {
    served,       ///< answered as Redis answers it
    inert,        ///< accepted and answered OK; tunes something Kythira lacks
    refused,      ///< would crash, reload or diverge a replica on purpose (D19)
    unsupported,  ///< describes Redis's own memory layout or data files
};

/// A subcommand (upper case), its kind and its argument count bounds
/// (counting DEBUG and the subcommand), as Redis 7.4's debugCommand checks
/// them; past the bounds Redis answers its unknown-subcommand error.
struct entry {
    std::string_view name;
    kind what;
    std::size_t min;
    std::size_t max;
};

inline constexpr std::size_t k_any = 1024;

inline constexpr std::array<entry, 42> k_table{{
    {"HELP", kind::served, 2, 2},
    {"SLEEP", kind::served, 3, 3},
    {"OBJECT", kind::served, 3, 3},
    {"PROTOCOL", kind::served, 3, 3},
    {"ERROR", kind::served, 3, 3},
    {"LOG", kind::served, 3, 3},
    {"SET-ACTIVE-EXPIRE", kind::inert, 3, 3},
    {"QUICKLIST-PACKED-THRESHOLD", kind::inert, 3, 3},
    {"SET-SKIP-CHECKSUM-VALIDATION", kind::inert, 3, 3},
    {"AOF-FLUSH-SLEEP", kind::inert, 3, 3},
    {"PAUSE-CRON", kind::inert, 3, 3},
    {"DICT-RESIZING", kind::inert, 3, 3},
    {"REPLYBUFFER", kind::inert, 4, 4},
    {"SET-DISABLE-DENY-SCRIPTS", kind::inert, 3, 3},
    {"SEGFAULT", kind::refused, 2, 2},
    {"PANIC", kind::refused, 2, 2},
    {"RESTART", kind::refused, 2, 3},
    {"CRASH-AND-RECOVER", kind::refused, 2, 3},
    {"OOM", kind::refused, 2, 2},
    {"ASSERT", kind::refused, 2, 2},
    {"LEAK", kind::refused, 3, 3},
    {"RELOAD", kind::refused, 2, k_any},
    {"LOADAOF", kind::refused, 2, 2},
    {"REPLICATE", kind::refused, 3, 3},
    {"CHANGE-REPL-ID", kind::refused, 2, 2},
    {"POPULATE", kind::refused, 3, 5},
    {"DROP-CLUSTER-PACKET-FILTER", kind::refused, 3, 3},
    {"CLUSTERLINK", kind::refused, 5, 5},
    {"CONFIG-REWRITE-FORCE-ALL", kind::refused, 2, 2},
    {"MALLCTL", kind::refused, 3, 4},
    {"MALLCTL-STR", kind::refused, 3, 4},
    {"DIGEST", kind::unsupported, 2, 2},
    {"DIGEST-VALUE", kind::unsupported, 2, k_any},
    {"SDSLEN", kind::unsupported, 3, 3},
    {"LISTPACK", kind::unsupported, 3, 3},
    {"QUICKLIST", kind::unsupported, 3, 4},
    {"HTSTATS", kind::unsupported, 3, 4},
    {"HTSTATS-KEY", kind::unsupported, 3, 4},
    {"STRUCTSIZE", kind::unsupported, 2, 2},
    {"STRINGMATCH-TEST", kind::unsupported, 2, 2},
    {"CLIENT-EVICTION", kind::unsupported, 2, 2},
    {"SCRIPT", kind::unsupported, 3, 3},
}};

[[nodiscard]] inline auto find(std::string_view upper) -> const entry* {
    const auto* it = std::ranges::find(k_table, upper, &entry::name);
    return it == k_table.end() ? nullptr : it;
}

/// Redis's error for an unknown subcommand or a wrong argument count.
[[nodiscard]] inline auto unknown_error(std::string_view sub) -> std::string {
    return "ERR unknown subcommand or wrong number of arguments for '" +
           std::string(sub.substr(0, 128)) + "'. Try DEBUG HELP.";
}

/// Redis 7's refusal while `enable-debug-command` is off.
inline constexpr std::string_view k_not_allowed =
    "ERR DEBUG command not allowed. If the enable-debug-command option is set to \"local\", "
    "you can run it from a local connection, otherwise you need to set this option in the "
    "configuration file, and then restart the server.";

/// `DEBUG PROTOCOL <type>`'s reply, RESP2 or RESP3, byte for byte as Redis
/// 7.4 writes it; nullopt for a type it does not know.
[[nodiscard]] inline auto protocol_reply(std::string_view type, int resp)
    -> std::optional<std::string> {
    std::string t(type);
    for (auto& c : t) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    const bool three = resp >= 3;
    if (t == "string") {
        return "$11\r\nHello World\r\n";
    }
    if (t == "integer") {
        return ":12345\r\n";
    }
    if (t == "double") {
        return three ? ",3.141\r\n" : "$5\r\n3.141\r\n";
    }
    if (t == "bignum") {
        return three ? "(1234567999999999999999999999999999999\r\n"
                     : "$37\r\n1234567999999999999999999999999999999\r\n";
    }
    if (t == "null") {
        return three ? "_\r\n" : "$-1\r\n";
    }
    if (t == "array") {
        return "*3\r\n:0\r\n:1\r\n:2\r\n";
    }
    if (t == "set") {
        return three ? "~3\r\n:0\r\n:1\r\n:2\r\n" : "*3\r\n:0\r\n:1\r\n:2\r\n";
    }
    if (t == "map") {
        return three ? "%3\r\n:0\r\n#f\r\n:1\r\n#t\r\n:2\r\n#f\r\n"
                     : "*6\r\n:0\r\n:0\r\n:1\r\n:1\r\n:2\r\n:0\r\n";
    }
    if (t == "attrib") {
        return std::string(three ? "|1\r\n$14\r\nkey-popularity\r\n*2\r\n$7\r\nkey:123\r\n:90\r\n"
                                 : "") +
               "$39\r\nSome real reply following the attribute\r\n";
    }
    if (t == "push") {
        if (!three) {
            return "-ERR RESP2 is not supported by this command\r\n";
        }
        return "$40\r\nSome real reply following the push reply\r\n>2\r\n$16\r\nserver-cpu-"
               "usage\r\n:42\r\n";
    }
    if (t == "verbatim") {
        return three ? "=29\r\ntxt:This is a verbatim\nstring\r\n"
                     : "$25\r\nThis is a verbatim\nstring\r\n";
    }
    if (t == "true") {
        return three ? "#t\r\n" : ":1\r\n";
    }
    if (t == "false") {
        return three ? "#f\r\n" : ":0\r\n";
    }
    return std::nullopt;
}

inline constexpr std::string_view k_protocol_error =
    "ERR Wrong protocol type name. Please use one of the following: "
    "string|integer|double|bignum|null|array|set|map|attrib|push|verbatim|true|false";

/// Redis's LRU clock: seconds, in 24 bits.
[[nodiscard]] inline auto lru_clock(std::int64_t unix_seconds) -> std::int64_t {
    return unix_seconds & ((std::int64_t{1} << 24) - 1);
}

/// `DEBUG OBJECT`'s line. Kythira's values are not C objects, so the
/// address is 0; an integer below 10000 is one of Redis's shared objects,
/// with its refcount and an LRU of 0.
[[nodiscard]] inline auto object_line(std::string_view encoding, std::string_view value_if_int,
                                      std::uint64_t serialized, std::int64_t idle_s,
                                      std::int64_t unix_seconds) -> std::string {
    bool shared = false;
    if (encoding == "int") {
        std::int64_t v = 0;
        bool ok = !value_if_int.empty() && value_if_int.size() <= 5;
        for (const char c : value_if_int) {
            ok = ok && c >= '0' && c <= '9';
            v = v * 10 + (c - '0');
        }
        shared = ok && v < 10000 && (value_if_int.size() == 1 || value_if_int[0] != '0');
    }
    const auto clock = lru_clock(unix_seconds);
    const auto lru = shared ? 0 : ((clock - idle_s) & ((std::int64_t{1} << 24) - 1));
    return "Value at:0x0 refcount:" + std::string(shared ? "2147483647" : "1") +
           " encoding:" + std::string(encoding) +
           " serializedlength:" + std::to_string(serialized) + " lru:" + std::to_string(lru) +
           " lru_seconds_idle:" + std::to_string(shared ? clock : idle_s);
}

/// `DEBUG HELP`, Redis 7.4.12's text.
inline constexpr std::array k_help{
    "DEBUG <subcommand> [<arg> [value] [opt] ...]. Subcommands are:",
    "AOF-FLUSH-SLEEP <microsec>",
    "    Server will sleep before flushing the AOF, this is used for testing.",
    "ASSERT",
    "    Crash by assertion failed.",
    "CHANGE-REPL-ID",
    "    Change the replication IDs of the instance.",
    "    Dangerous: should be used only for testing the replication subsystem.",
    "CONFIG-REWRITE-FORCE-ALL",
    "    Like CONFIG REWRITE but writes all configuration options, including",
    "    keywords not listed in original configuration file or default values.",
    "CRASH-AND-RECOVER [<milliseconds>]",
    "    Hard crash and restart after a <milliseconds> delay (default 0).",
    "DIGEST",
    "    Output a hex signature representing the current DB content.",
    "DIGEST-VALUE <key> [<key> ...]",
    "    Output a hex signature of the values of all the specified keys.",
    "ERROR <string>",
    "    Return a Redis protocol error with <string> as message. Useful for clients",
    "    unit tests to simulate Redis errors.",
    "LEAK <string>",
    "    Create a memory leak of the input string.",
    "LOG <message>",
    "    Write <message> to the server log.",
    "HTSTATS <dbid> [full]",
    "    Return hash table statistics of the specified Redis database.",
    "HTSTATS-KEY <key> [full]",
    "    Like HTSTATS but for the hash table stored at <key>'s value.",
    "LOADAOF",
    "    Flush the AOF buffers on disk and reload the AOF in memory.",
    "REPLICATE <string>",
    "    Replicates the provided string to replicas, allowing data divergence.",
    "MALLCTL <key> [<val>]",
    "    Get or set a malloc tuning integer.",
    "MALLCTL-STR <key> [<val>]",
    "    Get or set a malloc tuning string.",
    "OBJECT <key>",
    "    Show low level info about `key` and associated value.",
    "DROP-CLUSTER-PACKET-FILTER <packet-type>",
    "    Drop all packets that match the filtered type. Set to -1 allow all packets.",
    "OOM",
    "    Crash the server simulating an out-of-memory error.",
    "PANIC",
    "    Crash the server simulating a panic.",
    "POPULATE <count> [<prefix>] [<size>]",
    "    Create <count> string keys named key:<num>. If <prefix> is specified then",
    "    it is used instead of the 'key' prefix. These are not propagated to",
    "    replicas. Cluster slots are not respected so keys not belonging to the",
    "    current node can be created in cluster mode.",
    "PROTOCOL <type>",
    "    Reply with a test value of the specified type. <type> can be: string,",
    "    integer, double, bignum, null, array, set, map, attrib, push, verbatim,",
    "    true, false.",
    "RELOAD [option ...]",
    "    Save the RDB on disk and reload it back to memory. Valid <option> values:",
    "    * MERGE: conflicting keys will be loaded from RDB.",
    "    * NOFLUSH: the existing database will not be removed before load, but",
    "      conflicting keys will generate an exception and kill the server.",
    "    * NOSAVE: the database will be loaded from an existing RDB file.",
    "    Examples:",
    "    * DEBUG RELOAD: verify that the server is able to persist, flush and reload",
    "      the database.",
    "    * DEBUG RELOAD NOSAVE: replace the current database with the contents of an",
    "      existing RDB file.",
    "    * DEBUG RELOAD NOSAVE NOFLUSH MERGE: add the contents of an existing RDB",
    "      file to the database.",
    "RESTART [<milliseconds>]",
    "    Graceful restart: save config, db, restart after a <milliseconds> delay (default 0).",
    "SDSLEN <key>",
    "    Show low level SDS string info representing `key` and value.",
    "SEGFAULT",
    "    Crash the server with sigsegv.",
    "SET-ACTIVE-EXPIRE <0|1>",
    "    Setting it to 0 disables expiring keys (and hash-fields) in background ",
    "    when they are not accessed (otherwise the Redis behavior). Setting it",
    "    to 1 reenables back the default.",
    "QUICKLIST-PACKED-THRESHOLD <size>",
    "    Sets the threshold for elements to be inserted as plain vs packed nodes",
    "    Default value is 1GB, allows values up to 4GB. Setting to 0 restores to default.",
    "SET-SKIP-CHECKSUM-VALIDATION <0|1>",
    "    Enables or disables checksum checks for RDB files and RESTORE's payload.",
    "SLEEP <seconds>",
    "    Stop the server for <seconds>. Decimals allowed.",
    "STRINGMATCH-TEST",
    "    Run a fuzz tester against the stringmatchlen() function.",
    "STRUCTSIZE",
    "    Return the size of different Redis core C structures.",
    "LISTPACK <key>",
    "    Show low level info about the listpack encoding of <key>.",
    "QUICKLIST <key> [<0|1>]",
    "    Show low level info about the quicklist encoding of <key>.",
    "    The optional argument (0 by default) sets the level of detail",
    "CLIENT-EVICTION",
    "    Show low level client eviction pools info (maxmemory-clients).",
    "PAUSE-CRON <0|1>",
    "    Stop periodic cron job processing.",
    "REPLYBUFFER PEAK-RESET-TIME <NEVER||RESET|time>",
    "    Sets the time (in milliseconds) to wait between client reply buffer peak resets.",
    "    In case NEVER is provided the last observed peak will never be reset",
    "    In case RESET is provided the peak reset time will be restored to the default value",
    "REPLYBUFFER RESIZING <0|1>",
    "    Enable or disable the reply buffer resize cron job",
    "DICT-RESIZING <0|1>",
    "    Enable or disable the main dict and expire dict resizing.",
    "SCRIPT <LIST|<sha>>",
    "    Output SHA and content of all scripts or of a specific script with its SHA.",
    "CLUSTERLINK KILL <to|from|all> <node-id>",
    "    Kills the link based on the direction to/from (both) with the provided node.",
    "HELP",
    "    Print this help.",
};

}  // namespace kythira::redis_debug
