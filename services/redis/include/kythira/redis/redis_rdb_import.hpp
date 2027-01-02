// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file redis_rdb_import.hpp
/// `KYTHIRA.RDB IMPORT`: load an RDB file into the cluster
/// (.kiro/specs/redis-migration-tooling/ task 3; Requirements 3.1-3.5, 1.3,
/// 1.4, 2.1).
///
///     KYTHIRA.RDB IMPORT <source> [DB n|ALL] [PREFIX old new]
///                        [ON-CONFLICT replace|skip|fail] [DRYRUN] [STRICT] [WAIT]
///
/// The whole-file reader (redis_rdb_file.hpp) streams records; each key's
/// value goes through the value codec (redis_rdb.hpp) to the key writer
/// (redis_key_writer.hpp), which batches it per group. So memory is bounded
/// by one value plus the writer's batches, never by the file
/// (Requirement 2.3).
///
/// - `DB n` imports only the file's database `n`; `ALL` (the default) every
///   database. A key keeps its database number, and only database 0 exists
///   until multiple databases ship, so keys of other databases are refused
///   by name with reason `database`.
/// - `PREFIX old new` renames keys that start with `old`.
/// - `ON-CONFLICT`: `replace` (default) overwrites a live key, `skip`
///   leaves it and counts it, `fail` stops at the first one.
/// - `DRYRUN` reads the whole file, checks the checksum, and reports counts
///   per database and type and every key that would be refused, writing
///   nothing (Requirement 3.2).
/// - `STRICT` stops at the first refused key instead of going on
///   (Requirement 1.3).
/// - `WAIT` answers when the job ends, with its status; without it the
///   answer is the job id and `KYTHIRA.MIGRATE STATUS` follows it.
///
/// A key whose deadline has passed is skipped and counted (Requirement
/// 3.4). Module types, and streams with consumer groups (task 40), are
/// refused by name until Kythira holds them; a sorted set below format
/// level 8 or a stream below 9 is refused as unsupported by the group. Function libraries
/// (`FUNCTION2`) go to the caller's
/// `_load_library` (redis-migration-tooling task 11b), which loads each one
/// with `FUNCTION LOAD REPLACE`; one it refuses is a refusal like a key's,
/// named `(function library) <name>`. Without a loader, and in a dry run,
/// they are counted and left. Module `AUX` data is counted and left.
///
/// Restart (Requirement 1.4): the job records the writer's checkpoint
/// after each acknowledged batch. A resumed import reads the file from the
/// start again, without writing, up to the checkpoint, then writes from
/// there, so the checksum still covers the whole file. The file's checksum
/// is checked at its end; a mismatch fails the job, with the keys before it
/// already written (run `DRYRUN` first to check a file without writing).

#include <kythira/redis/redis_key_writer.hpp>
#include <kythira/redis/redis_rdb.hpp>
#include <kythira/redis/redis_rdb_file.hpp>

#include <cctype>
#include <charconv>
#include <cstdint>
#include <exception>
#include <functional>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

namespace kythira {

struct redis_rdb_import_options {
    std::string _source;
    std::optional<std::int64_t> _db;  ///< nullopt: ALL
    std::optional<std::pair<std::string, std::string>> _prefix;
    redis_on_conflict _on_conflict = redis_on_conflict::replace;
    bool _dry_run = false;
    bool _strict = false;
    bool _wait = false;
    /// Loads one `FUNCTION2` library's code; nullopt when it loaded, else
    /// the reason it did not. Not parsed from the command: the job sets it.
    std::function<std::optional<std::string>(const std::string& code)> _load_library;
};

/// The library name in a library's `#!<engine> name=<lib>` line, or the
/// line itself when it names none (for a refusal's text).
[[nodiscard]] inline auto redis_library_name(std::string_view code) -> std::string {
    const auto line = code.substr(0, code.find('\n'));
    if (const auto at = line.find("name="); at != std::string_view::npos) {
        const auto rest = line.substr(at + 5);
        return std::string(rest.substr(0, rest.find_first_of(" \t\r")));
    }
    return std::string(line);
}

/// Parse `KYTHIRA.RDB IMPORT ...` (`argv[1]` is `IMPORT`). The error text
/// is the whole Redis error.
[[nodiscard]] inline auto parse_redis_rdb_import(const std::vector<std::string>& argv)
    -> std::variant<redis_rdb_import_options, std::string> {
    if (argv.size() < 3) {
        return std::string("ERR wrong number of arguments for 'kythira.rdb|import' command");
    }
    redis_rdb_import_options o;
    o._source = argv[2];
    if (o._source.empty()) {
        return std::string("ERR KYTHIRA.RDB IMPORT needs a source");
    }
    auto upper = [](std::string s) {
        for (auto& c : s) {
            c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
        }
        return s;
    };
    for (std::size_t i = 3; i < argv.size(); ++i) {
        const auto opt = upper(argv[i]);
        const bool has_next = i + 1 < argv.size();
        if (opt == "DB" && has_next) {
            const auto v = upper(argv[++i]);
            if (v == "ALL") {
                o._db.reset();
                continue;
            }
            std::int64_t n = 0;
            const auto* end = v.data() + v.size();
            if (std::from_chars(v.data(), end, n).ptr != end || n < 0 || v.empty()) {
                return std::string("ERR DB must be a database number or ALL");
            }
            o._db = n;
        } else if (opt == "PREFIX" && i + 2 < argv.size()) {
            o._prefix = std::make_pair(argv[i + 1], argv[i + 2]);
            i += 2;
        } else if (opt == "ON-CONFLICT" && has_next) {
            auto c = parse_redis_on_conflict(argv[++i]);
            if (!c) {
                return std::string("ERR ON-CONFLICT must be replace, skip or fail");
            }
            o._on_conflict = *c;
        } else if (opt == "DRYRUN") {
            o._dry_run = true;
        } else if (opt == "STRICT") {
            o._strict = true;
        } else if (opt == "WAIT") {
            o._wait = true;
        } else {
            return std::string("ERR syntax error");
        }
    }
    return o;
}

/// What an import did. `_error` is empty when the file was read to its end
/// and every batch acknowledged; refusals do not make an error unless they
/// stopped the import (`STRICT`, `ON-CONFLICT fail`).
struct redis_rdb_import_result {
    rdb_format _format;
    redis_key_writer_counts _counts;
    std::vector<redis_key_refusal> _refusals;
    redis_key_writer_checkpoint _checkpoint;
    std::uint64_t _other_db = 0;          ///< keys of databases `DB n` left out
    std::uint64_t _functions = 0;         ///< `FUNCTION2` libraries left
    std::uint64_t _functions_loaded = 0;  ///< `FUNCTION2` libraries loaded
    std::uint64_t _module_aux = 0;        ///< module `AUX` records left
    std::uint64_t _bytes_read = 0;
    std::string _error;
};

/// The counts as a job record keeps them (redis_migration_job.hpp).
[[nodiscard]] inline auto redis_rdb_import_counts(const redis_key_writer_counts& c,
                                                  std::uint64_t other_db, std::uint64_t functions,
                                                  std::uint64_t module_aux,
                                                  std::uint64_t functions_loaded = 0)
    -> std::map<std::string, std::uint64_t> {
    std::map<std::string, std::uint64_t> m{
        {"keys-seen", c._seen},
        {"keys-written", c._written},
        {"bytes-written", c._bytes},
        {"keys-expired", c._expired},
        {"keys-skipped-existing", c._skipped_existing},
        {"keys-refused", c._refused},
        {"batches", c._batches},
        {"keys-other-db", other_db},
        {"functions-skipped", functions},
        {"module-aux-skipped", module_aux},
    };
    if (functions_loaded != 0) {
        m["functions-loaded"] = functions_loaded;
    }
    for (const auto& [reason, n] : c._refused_by_reason) {
        m["refused." + reason] = n;
    }
    for (const auto& [db_type, n] : c._by_db_type) {
        m["keys." + db_type] = n;
    }
    return m;
}

/// One refusal as a job record keeps it: `db key reason detail`.
[[nodiscard]] inline auto redis_refusal_line(const redis_key_refusal& r) -> std::string {
    return std::to_string(r._db) + " " + r._key + " " + r._reason + " " + r._detail;
}

/// Read `src` to its end into `sink` (redis_key_writer.hpp's interface).
/// Keys starting before `resume_from` are read but not written. `now_ms()`
/// decides expiry; `on_checkpoint(checkpoint, counts)` runs after each
/// acknowledged batch and may throw to stop the import (a pause, a cancel,
/// a lost lease), which propagates. A corrupt file, a checksum mismatch, a
/// failed batch or a stop under `STRICT` ends the import with `_error`.
/// `heartbeat()` runs after every record, so a caller can renew its lease
/// and notice a pause during a stretch with no checkpoint (a dry run, or
/// keys replayed before the resume point); it may throw too.
template<typename Sink, typename Now, typename OnCheckpoint, typename Heartbeat>
auto redis_rdb_import(rdb_byte_source& src, Sink& sink, const redis_rdb_import_options& opt,
                      redis_key_writer_options wopt, std::uint64_t resume_from, Now now_ms,
                      OnCheckpoint on_checkpoint, Heartbeat heartbeat) -> redis_rdb_import_result {
    redis_rdb_import_result out;
    wopt._on_conflict = opt._on_conflict;
    wopt._dry_run = opt._dry_run;
    wopt._strict = opt._strict;
    wopt._prefix = opt._prefix;
    redis_key_writer<Sink> writer(sink, wopt);
    writer.on_checkpoint = [&](const redis_key_writer_checkpoint& cp,
                               const redis_key_writer_counts& counts) {
        if (cp._position >= resume_from) {
            on_checkpoint(cp, counts);
        }
    };
    auto finish = [&] {
        out._counts = writer.counts();
        out._refusals = writer.refusals();
        out._checkpoint = writer.checkpoint();
    };
    std::int64_t db = 0;
    try {
        rdb_reader reader(src);
        out._format = reader.format();
        for (;;) {
            const auto start = reader.offset();
            auto record = reader.next();
            if (!record) {
                break;
            }
            const auto end = reader.offset();
            out._bytes_read = end;
            heartbeat();
            const bool replaying = start < resume_from;
            if (const auto* sel = std::get_if<rdb_select_db>(&*record)) {
                db = static_cast<std::int64_t>(sel->_db);
                if (!replaying) {
                    writer.advance(db, end);
                }
                continue;
            }
            if (const auto* fn = std::get_if<rdb_function>(&*record)) {
                if (replaying) {
                    continue;
                }
                if (!opt._load_library || opt._dry_run) {
                    ++out._functions;
                } else if (auto why = opt._load_library(fn->_code)) {
                    writer.reject(db, "(function library) " + redis_library_name(fn->_code),
                                  redis_refusal::error, std::move(*why), end);
                    continue;
                } else {
                    ++out._functions_loaded;
                }
                writer.advance(db, end);
                continue;
            }
            if (std::holds_alternative<rdb_module_aux>(*record)) {
                if (!replaying) {
                    ++out._module_aux;
                    writer.advance(db, end);
                }
                continue;
            }
            auto* key = std::get_if<rdb_key>(&*record);
            if (replaying) {
                continue;
            }
            if (key == nullptr) {
                // AUX, RESIZEDB, slot info, EOF: nothing to write.
                writer.advance(db, end);
                continue;
            }
            db = static_cast<std::int64_t>(key->_db);
            if (opt._db && db != *opt._db) {
                ++out._other_db;
                writer.advance(db, end);
                continue;
            }
            std::uint64_t expire = 0;
            if (key->_expire_ms) {
                expire = *key->_expire_ms <= 0 ? 1 : static_cast<std::uint64_t>(*key->_expire_ms);
            }
            rdb_value value;
            try {
                value = rdb_decode_value(out._format, key->_type, key->_payload);
            } catch (const rdb_error& e) {
                if (e.kind() != rdb_error_kind::unsupported_type) {
                    throw;
                }
                std::string why = e.what();
                if (const auto colon = why.find(": "); colon != std::string::npos) {
                    why = why.substr(colon + 2);
                }
                writer.reject(db, key->_key, redis_refusal::unsupported, why, end);
                continue;
            }
            writer.add(db, std::move(key->_key), std::move(value), expire, now_ms(), start, end);
        }
        writer.finish();
    } catch (const rdb_error& e) {
        out._error = e.what();
    } catch (const redis_key_writer_stopped& e) {
        out._error = e.what();
    }
    finish();
    return out;
}

template<typename Sink, typename Now, typename OnCheckpoint>
auto redis_rdb_import(rdb_byte_source& src, Sink& sink, const redis_rdb_import_options& opt,
                      redis_key_writer_options wopt, std::uint64_t resume_from, Now now_ms,
                      OnCheckpoint on_checkpoint) -> redis_rdb_import_result {
    return redis_rdb_import(src, sink, opt, std::move(wopt), resume_from, std::move(now_ms),
                            std::move(on_checkpoint), [] {});
}

}  // namespace kythira
