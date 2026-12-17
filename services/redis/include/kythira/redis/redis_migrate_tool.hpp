// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file redis_migrate_tool.hpp
/// The stand-alone `kythira-redis-migrate` tool's engine
/// (.kiro/specs/redis-migration-tooling/ task 8, Requirement 11.4): the
/// bulk-copy and RDB-file paths outside any Kythira cluster, speaking only
/// RESP to both sides, with the checkpoint in a local file.
///
///     kythira-redis-migrate copy FROM <endpoint> [endpoint options]
///                                TO <endpoint> [endpoint options]
///                                [DB n] [MATCH pattern] [COUNT n] [RATE keys/s]
///                                [ON-CONFLICT replace|skip] [CHECKPOINT file]
///     kythira-redis-migrate import <file.rdb> TO <endpoint> [endpoint options]
///                                [DB n] [RATE keys/s] [ON-CONFLICT replace|skip]
///                                [CHECKPOINT file]
///     kythira-redis-migrate export <file.rdb> FROM <endpoint> [endpoint options]
///                                [DB n|ALL] [MATCH pattern] [COUNT n] [RATE keys/s]
///                                [VERSION 10|11|12|80] [CHECKPOINT file]
///     kythira-redis-migrate verify FROM <endpoint> [endpoint options]
///                                TO <endpoint> [endpoint options]
///                                [DB n] [MATCH pattern] [COUNT n] [RATE keys/s]
///                                [SAMPLE n|FULL] [TOLERANCE ms] [LIMIT n]
///
/// An endpoint is `host:port`, `redis://[user@]host:port` or
/// `rediss://[user@]host:port`; its options are those of `KYTHIRA.MIGRATE`
/// (`USER`, `PASSWORD-FILE`, `PASSWORD-ENV`, `IAM`, `TLS`, `INSECURE`,
/// `CACERT`, `CERT`, `KEY`) and follow it. `PASSWORD` is refused: a secret
/// on a command line shows in the process list. Either side may be a
/// standalone server or a Redis Cluster (found with `CLUSTER SLOTS`): a
/// cluster source is scanned primary by primary, and writes to a cluster
/// target go to the primary of each key's slot, following `MOVED` and
/// `ASK`.
///
/// Keys move as `DUMP` payloads written with `RESTORE` (`REPLACE` unless
/// `ON-CONFLICT skip`, which counts a key that exists as skipped). A
/// target that refuses the payload's RDB version (an older Redis), and a
/// source that refuses `DUMP`, fall back to type-by-type commands for the
/// types Kythira's codec reads (strings, lists, sets, hashes), built under
/// a temporary name in the key's slot and renamed into place; other types
/// are refused by name. An import skips keys whose deadline has passed
/// and gives the others an absolute deadline (`ABSTTL`).
///
/// An export writes every database (`DB ALL`, the default; a cluster holds
/// only database 0) of the source into an RDB file of `VERSION` (11 by
/// default, which every pinned server loads), with the source's function
/// libraries. A `DUMP` payload whose type the version holds is written as
/// it came; others are decoded and re-encoded for the version, and a value
/// the version cannot hold is refused by name. The file is written beside
/// the destination as `<file>.partial` and renamed over it at the end, so
/// a stopped export leaves no file and starts over when run again.
///
/// A verification compares the source (`FROM`, the reference) with the
/// target (`TO`) as `KYTHIRA.MIGRATE VERIFY` does (redis_verify.hpp): it
/// walks the target and reads each key on both sides, then walks the
/// source and looks for its keys on the target. A key only the source
/// holds is *missing*, one only the target holds is *extra*. It keeps no
/// checkpoint: run it again.
///
/// Copies and imports also carry the function libraries: a copy moves
/// them with `FUNCTION DUMP` and `FUNCTION RESTORE ... REPLACE` to every
/// target primary, an import loads the file's with `FUNCTION LOAD
/// REPLACE`; a side without functions (Redis before 7.0) counts them as
/// `functions-refused`.
///
/// The checkpoint file (written with a rename, at most once a second and
/// at the end) holds the job, every source primary's `SCAN` cursor, the
/// keys an import has handled, and the counts. Run the same command with
/// the same file again to resume: a copy rescans from each primary's
/// cursor (a few keys are written twice), an import rereads the file up to
/// its position. A file written for another job is refused.

#include <kythira/redis/redis_bulk_copy.hpp>
#include <kythira/redis/redis_endpoint_credentials.hpp>
#include <kythira/redis/redis_psync.hpp>
#include <kythira/redis/redis_rdb.hpp>
#include <kythira/redis/redis_rdb_export.hpp>
#include <kythira/redis/redis_rdb_file.hpp>
#include <kythira/redis/redis_reply.hpp>
#include <kythira/redis/redis_verify.hpp>

#include <algorithm>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <random>
#include <set>
#include <sstream>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <variant>
#include <vector>

namespace kythira {

// ---------------------------------------------------------------------------
// Arguments
// ---------------------------------------------------------------------------

enum class redis_migrate_kind : std::uint8_t {
    copy,
    import,
    export_,
    verify,
};

struct redis_migrate_args {
    redis_migrate_kind _kind = redis_migrate_kind::copy;
    redis_replicaof_options _from;  ///< copy, export, verify
    std::string _file;              ///< import, export
    redis_replicaof_options _to;    ///< copy, import, verify
    /// Copy and verify: the source database (standalone source; 0 when
    /// unset). Import: only the file's database `n`. Export: one database,
    /// every one when unset.
    std::optional<std::int64_t> _db;
    std::string _match;
    std::uint64_t _count = 1000;
    std::uint64_t _rate = 0;
    bool _replace = true;
    std::string _checkpoint;
    /// Export: the RDB version to write.
    rdb_format _format{rdb_magic::redis, 11};
    /// Verify: keys to check on each side (0: every key), the deadline
    /// tolerance, and how many differences to name.
    std::uint64_t _sample = 0;
    std::uint64_t _tolerance_ms = 1000;
    std::size_t _limit = 100;
};

namespace redis_migrate_detail {

[[nodiscard]] inline auto upper(std::string s) -> std::string {
    for (auto& c : s) {
        if (c >= 'a' && c <= 'z') {
            c = static_cast<char>(c - 'a' + 'A');
        }
    }
    return s;
}

[[nodiscard]] inline auto number(std::string_view s) -> std::optional<std::uint64_t> {
    std::uint64_t v = 0;
    const auto* end = s.data() + s.size();
    if (s.empty() || std::from_chars(s.data(), end, v).ptr != end) {
        return std::nullopt;
    }
    return v;
}

[[nodiscard]] inline auto endpoint_of(const std::string& text, redis_replicaof_options& o)
    -> std::optional<std::string> {
    std::string error;
    if (redis_parse_endpoint_url(text, o, error)) {
        if (!error.empty()) {
            return error;
        }
        return std::nullopt;
    }
    auto ep = redis_parse_endpoint(text);
    if (!ep) {
        return std::string(
            "ERR the endpoint must be host:port, redis://host:port or "
            "rediss://host:port");
    }
    o._host = ep->first;
    o._port = ep->second;
    return std::nullopt;
}

}  // namespace redis_migrate_detail

/// `argv` after the program name; the error text otherwise.
[[nodiscard]] inline auto parse_redis_migrate_args(const std::vector<std::string>& argv)
    -> std::variant<redis_migrate_args, std::string> {
    using namespace redis_migrate_detail;
    redis_migrate_args a;
    if (argv.empty()) {
        return std::string("ERR name a command: copy, import, export or verify");
    }
    const auto cmd = upper(argv[0]);
    std::size_t i = 1;
    if (cmd == "COPY") {
        a._kind = redis_migrate_kind::copy;
    } else if (cmd == "VERIFY") {
        a._kind = redis_migrate_kind::verify;
    } else if (cmd == "IMPORT" || cmd == "EXPORT") {
        a._kind = cmd == "IMPORT" ? redis_migrate_kind::import : redis_migrate_kind::export_;
        if (argv.size() < 2) {
            return "ERR " + std::string(cmd == "IMPORT" ? "import" : "export") +
                   " needs an RDB file";
        }
        a._file = argv[1];
        i = 2;
    } else {
        return "ERR unknown command '" + argv[0] + "': copy, import, export or verify";
    }
    const bool reads = a._kind != redis_migrate_kind::import;    // FROM
    const bool writes = a._kind != redis_migrate_kind::export_;  // TO
    const bool scans = reads;                                    // MATCH, COUNT
    const bool lands = a._kind == redis_migrate_kind::copy || a._kind == redis_migrate_kind::import;
    redis_replicaof_options* side = nullptr;
    bool have_from = false;
    bool have_to = false;
    for (; i < argv.size(); ++i) {
        const auto opt = upper(argv[i]);
        const bool has_next = i + 1 < argv.size();
        if (opt == "FROM" && has_next && reads && !have_from) {
            if (auto err = endpoint_of(argv[++i], a._from)) {
                return *err;
            }
            side = &a._from;
            have_from = true;
        } else if (opt == "TO" && has_next && writes && !have_to) {
            if (auto err = endpoint_of(argv[++i], a._to)) {
                return *err;
            }
            side = &a._to;
            have_to = true;
        } else if (opt == "PASSWORD") {
            return std::string(
                "ERR a password on the command line shows in the process list: use "
                "PASSWORD-FILE or PASSWORD-ENV");
        } else if (side != nullptr && redis_take_endpoint_option(opt, argv, i, *side)) {
            continue;  // an option of the endpoint before it
        } else if (opt == "DB" && has_next && a._kind == redis_migrate_kind::export_ &&
                   upper(argv[i + 1]) == "ALL") {
            ++i;
            a._db.reset();
        } else if (opt == "DB" && has_next) {
            auto n = number(argv[++i]);
            if (!n || *n > 15) {
                return std::string("ERR DB must be 0 to 15");
            }
            a._db = static_cast<std::int64_t>(*n);
        } else if (opt == "MATCH" && has_next && scans) {
            a._match = argv[++i];
        } else if (opt == "COUNT" && has_next && scans) {
            auto n = number(argv[++i]);
            if (!n || *n == 0 || *n > 100000) {
                return std::string("ERR COUNT must be 1 to 100000");
            }
            a._count = *n;
        } else if (opt == "RATE" && has_next) {
            auto n = number(argv[++i]);
            if (!n) {
                return std::string("ERR RATE must be keys per second");
            }
            a._rate = *n;
        } else if (opt == "ON-CONFLICT" && has_next && lands) {
            const auto v = upper(argv[++i]);
            if (v != "REPLACE" && v != "SKIP") {
                return std::string("ERR ON-CONFLICT must be replace or skip");
            }
            a._replace = v == "REPLACE";
        } else if (opt == "CHECKPOINT" && has_next && a._kind != redis_migrate_kind::verify) {
            a._checkpoint = argv[++i];
        } else if (opt == "VERSION" && has_next && a._kind == redis_migrate_kind::export_) {
            auto f = redis_rdb_export_format(argv[++i]);
            if (!f) {
                return std::string("ERR VERSION must be 10, 11, 12 or 80");
            }
            a._format = *f;
        } else if (opt == "SAMPLE" && has_next && a._kind == redis_migrate_kind::verify) {
            auto n = number(argv[++i]);
            if (!n || *n == 0) {
                return std::string("ERR SAMPLE must be a positive number of keys");
            }
            a._sample = *n;
        } else if (opt == "FULL" && a._kind == redis_migrate_kind::verify) {
            a._sample = 0;
        } else if (opt == "TOLERANCE" && has_next && a._kind == redis_migrate_kind::verify) {
            auto n = number(argv[++i]);
            if (!n) {
                return std::string("ERR TOLERANCE must be milliseconds");
            }
            a._tolerance_ms = *n;
        } else if (opt == "LIMIT" && has_next && a._kind == redis_migrate_kind::verify) {
            auto n = number(argv[++i]);
            if (!n || *n > 100000) {
                return std::string("ERR LIMIT must be 0 to 100000");
            }
            a._limit = static_cast<std::size_t>(*n);
        } else {
            return "ERR unknown or incomplete option '" + argv[i] + "'";
        }
    }
    if (reads && !have_from) {
        return std::string("ERR name the source with FROM <endpoint>");
    }
    if (writes && !have_to) {
        return std::string("ERR name the target with TO <endpoint>");
    }
    for (const auto* o : {&a._from, &a._to}) {
        if ((o == &a._from && !reads) || (o == &a._to && !writes)) {
            continue;
        }
        if (auto err = redis_check_endpoint_options(*o)) {
            return *err;
        }
    }
    return a;
}

/// What a checkpoint is for: two runs share a checkpoint only if they
/// name the same job.
[[nodiscard]] inline auto redis_migrate_job_name(const redis_migrate_args& a) -> std::string {
    const auto ep = [](const redis_replicaof_options& o) {
        return o._host + ":" + std::to_string(o._port);
    };
    std::string out;
    switch (a._kind) {
        case redis_migrate_kind::copy:
            out = "copy " + ep(a._from) + " to " + ep(a._to);
            break;
        case redis_migrate_kind::import:
            out = "import " + a._file + " to " + ep(a._to);
            break;
        case redis_migrate_kind::export_:
            out = "export " + ep(a._from) + " to " + a._file + " version " +
                  std::to_string(a._format._version);
            break;
        case redis_migrate_kind::verify:
            out = "verify " + ep(a._from) + " against " + ep(a._to);
            break;
    }
    if (a._db) {
        out += " db " + std::to_string(*a._db);
    }
    if (!a._match.empty()) {
        out += " match " + a._match;
    }
    return out;
}

// ---------------------------------------------------------------------------
// Checkpoint
// ---------------------------------------------------------------------------

struct redis_migrate_checkpoint {
    std::string _job;
    /// Copy: each source primary's (`host:port`) next `SCAN` cursor.
    std::map<std::string, std::uint64_t> _cursors;
    /// Copy: the primaries scanned to the end.
    std::set<std::string> _done;
    /// Import: the keys of the file handled so far.
    std::uint64_t _position = 0;
    bool _finished = false;
    std::map<std::string, std::uint64_t> _counts;

    friend auto operator==(const redis_migrate_checkpoint&, const redis_migrate_checkpoint&)
        -> bool = default;
};

/// Text, a `name value` per line (the job's name runs to the line end).
[[nodiscard]] inline auto encode_redis_migrate_checkpoint(const redis_migrate_checkpoint& c)
    -> std::string {
    std::ostringstream out;
    out << "kythira-redis-migrate-checkpoint 1\n";
    out << "job " << c._job << "\n";
    for (const auto& [node, cursor] : c._cursors) {
        out << "cursor " << node << " " << cursor << "\n";
    }
    for (const auto& node : c._done) {
        out << "done " << node << "\n";
    }
    out << "position " << c._position << "\n";
    out << "finished " << (c._finished ? 1 : 0) << "\n";
    for (const auto& [name, n] : c._counts) {
        out << "count " << name << " " << n << "\n";
    }
    return out.str();
}

/// nullopt for text that is not a checkpoint this build wrote.
[[nodiscard]] inline auto decode_redis_migrate_checkpoint(std::string_view text)
    -> std::optional<redis_migrate_checkpoint> {
    using redis_migrate_detail::number;
    redis_migrate_checkpoint c;
    bool header = false;
    while (!text.empty()) {
        const auto eol = text.find('\n');
        if (eol == std::string_view::npos) {
            return std::nullopt;  // a cut-off file
        }
        const auto line = text.substr(0, eol);
        text.remove_prefix(eol + 1);
        const auto sp = line.find(' ');
        if (sp == std::string_view::npos) {
            return std::nullopt;
        }
        const auto name = line.substr(0, sp);
        const auto rest = line.substr(sp + 1);
        const auto last = rest.rfind(' ');
        if (!header) {
            if (line != "kythira-redis-migrate-checkpoint 1") {
                return std::nullopt;
            }
            header = true;
        } else if (name == "job") {
            c._job = std::string(rest);
        } else if (name == "cursor" || name == "count") {
            if (last == std::string_view::npos) {
                return std::nullopt;
            }
            auto n = number(rest.substr(last + 1));
            if (!n) {
                return std::nullopt;
            }
            (name == "cursor" ? c._cursors : c._counts)[std::string(rest.substr(0, last))] = *n;
        } else if (name == "done") {
            c._done.insert(std::string(rest));
        } else if (name == "position" || name == "finished") {
            auto n = number(rest);
            if (!n) {
                return std::nullopt;
            }
            if (name == "position") {
                c._position = *n;
            } else {
                c._finished = *n != 0;
            }
        } else {
            return std::nullopt;
        }
    }
    if (!header) {
        return std::nullopt;
    }
    return c;
}

/// Write `c` to `path` through a temporary file and a rename, so a crash
/// leaves the old checkpoint or the new one. Throws on failure.
inline void save_redis_migrate_checkpoint(const std::string& path,
                                          const redis_migrate_checkpoint& c) {
    const auto tmp = path + ".tmp";
    {
        std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
        out << encode_redis_migrate_checkpoint(c);
        out.flush();
        if (!out) {
            throw std::runtime_error("cannot write the checkpoint " + tmp);
        }
    }
    std::error_code ec;
    std::filesystem::rename(tmp, path, ec);
    if (ec) {
        throw std::runtime_error("cannot replace the checkpoint " + path + ": " + ec.message());
    }
}

// ---------------------------------------------------------------------------
// The engine
// ---------------------------------------------------------------------------

/// A connection to one server.
class redis_migrate_conn {
public:
    virtual ~redis_migrate_conn() = default;
    redis_migrate_conn() = default;
    redis_migrate_conn(const redis_migrate_conn&) = delete;
    auto operator=(const redis_migrate_conn&) -> redis_migrate_conn& = delete;
    /// Connected and logged in.
    virtual auto client() -> redis_remote_client& = 0;
};

struct redis_migrate_hooks {
    /// Connect to `host:port` of the side `o` describes, log in and
    /// introduce the tool. Throws `redis_psync_error` on failure.
    std::function<std::unique_ptr<redis_migrate_conn>(const redis_replicaof_options& o,
                                                      const std::string& host, std::uint16_t port)>
        _connect;
    std::function<std::uint64_t()> _now_ms;
    std::function<void(std::uint64_t)> _sleep_ms;
    /// Called with the checkpoint to keep (at most once a second, and at
    /// the end).
    std::function<void(const redis_migrate_checkpoint&)> _save;
    /// A progress line.
    std::function<void(const std::string&)> _log;
    /// True once the operator asked the tool to stop (it saves and ends).
    std::function<bool()> _stop;
};

struct redis_migrate_result {
    redis_migrate_checkpoint _checkpoint;
    /// The first refused keys: `key reason detail`.
    std::vector<std::string> _refusals;
    /// Empty when the run ended normally.
    std::string _error;
    /// The operator stopped it; run again to resume.
    bool _stopped = false;
    /// Verify: the first differences, `key kind detail` (kind: missing,
    /// extra, type, value, ttl); every one is counted under its kind, as
    /// `diff.missing`, `diff.extra` and so on.
    std::vector<std::string> _differences;
};

/// One key to write.
struct redis_migrate_item {
    std::int64_t _db = 0;
    std::string _key;
    /// A `DUMP` body, or (when the source refused `DUMP`) the value.
    std::string _dump;
    std::optional<rdb_value> _value;
    /// The type name, for a refusal.
    std::string _type;
    /// Unix ms deadline, 0 for none.
    std::int64_t _deadline_ms = 0;
};

namespace redis_migrate_detail {

struct stop_now {};

/// Removes a file when it goes out of scope, unless kept.
class remove_unless_kept {
public:
    explicit remove_unless_kept(std::string path) : _path(std::move(path)) {}
    remove_unless_kept(const remove_unless_kept&) = delete;
    auto operator=(const remove_unless_kept&) -> remove_unless_kept& = delete;
    remove_unless_kept(remove_unless_kept&&) = delete;
    auto operator=(remove_unless_kept&&) -> remove_unless_kept& = delete;
    ~remove_unless_kept() {
        if (!_keep) {
            std::error_code ec;
            std::filesystem::remove(_path, ec);
        }
    }
    void keep() noexcept { _keep = true; }

private:
    std::string _path;
    bool _keep = false;
};

struct node_conn {
    std::unique_ptr<redis_migrate_conn> _conn;
    std::int64_t _db = 0;
};

/// The connections to one side, and its topology.
class side {
public:
    side(redis_replicaof_options o, redis_migrate_hooks& hooks) : _o(std::move(o)), _hooks(hooks) {}

    /// Find out whether it is a cluster, and its primaries, asking the
    /// endpoint (or, after a `MOVED`, the node it named: it knows the
    /// slot's new owner when the endpoint may not yet).
    void discover() { discover_from(_o._host, _o._port); }
    void discover_from(const std::string& host, std::uint16_t port) {
        auto& c = conn(host, port);
        auto slots = c.client().call({"CLUSTER", "SLOTS"});
        _shards.clear();
        if (!slots.is_error() && slots._kind == redis_reply_kind::array &&
            !slots._elements.empty()) {
            _shards = redis_cluster_shards(slots, _o._host);
        }
        _cluster = !_shards.empty();
        if (!_cluster) {
            _shards.push_back(redis_cluster_shard{_o._host, _o._port, {{0, 16383}}});
        }
    }

    [[nodiscard]] auto cluster() const noexcept -> bool { return _cluster; }
    [[nodiscard]] auto shards() const -> const std::vector<redis_cluster_shard>& { return _shards; }

    auto conn(const std::string& host, std::uint16_t port) -> redis_migrate_conn& {
        auto key = host + ":" + std::to_string(port);
        auto it = _conns.find(key);
        if (it == _conns.end()) {
            it = _conns.emplace(key, node_conn{_hooks._connect(_o, host, port), 0}).first;
        }
        return *it->second._conn;
    }

    /// The connection for `key`'s slot (the one server, standalone), in
    /// database `db`; nullopt text on success, the error otherwise.
    auto conn_for(const std::string& key, std::int64_t db, redis_migrate_conn*& out)
        -> std::optional<std::string> {
        const redis_cluster_shard* s = &_shards.front();
        if (_cluster) {
            auto i = redis_shard_of(_shards, redis_key_slot(key));
            if (!i) {
                return std::string("no primary serves slot ") + std::to_string(redis_key_slot(key));
            }
            s = &_shards[*i];
            if (db != 0) {
                return std::string("a cluster holds only database 0");
            }
        }
        auto& c = conn(s->_host, s->_port);
        auto& state = _conns.at(s->_host + ":" + std::to_string(s->_port));
        if (state._db != db) {
            auto r = c.client().call({"SELECT", std::to_string(db)});
            if (r.is_error()) {
                return "SELECT " + std::to_string(db) + " refused: " + r._text;
            }
            state._db = db;
        }
        out = &c;
        return std::nullopt;
    }

    [[nodiscard]] auto options() const -> const redis_replicaof_options& { return _o; }

private:
    redis_replicaof_options _o;
    redis_migrate_hooks& _hooks;
    bool _cluster = false;
    std::vector<redis_cluster_shard> _shards;
    std::map<std::string, node_conn> _conns;
};

}  // namespace redis_migrate_detail

/// Runs one job. Not thread-safe; one per run.
class redis_migrate_runner {
public:
    redis_migrate_runner(redis_migrate_args args, redis_migrate_hooks hooks,
                         redis_migrate_checkpoint start = {})
        : _args(std::move(args)), _hooks(std::move(hooks)), _cp(std::move(start)) {
        _cp._job = redis_migrate_job_name(_args);
    }

    /// Copy or import to the end, the operator's stop, or a failure.
    auto run() -> redis_migrate_result {
        redis_migrate_result out;
        try {
            if (_cp._finished) {
                log("the checkpoint says this job already finished; nothing to do");
            } else {
                _pacer_start = now();
                if (_args._kind != redis_migrate_kind::export_) {
                    _target = std::make_unique<redis_migrate_detail::side>(_args._to, _hooks);
                    _target->discover();
                }
                switch (_args._kind) {
                    case redis_migrate_kind::copy:
                        copy();
                        break;
                    case redis_migrate_kind::import:
                        import();
                        break;
                    case redis_migrate_kind::export_:
                        export_file();
                        break;
                    case redis_migrate_kind::verify:
                        verify();
                        break;
                }
                _cp._finished = true;
            }
        } catch (const redis_migrate_detail::stop_now&) {
            out._stopped = true;
        } catch (const std::exception& e) {
            out._error = e.what();
        }
        save(true);
        out._checkpoint = _cp;
        out._refusals = _refusals;
        out._differences = _differences;
        return out;
    }

private:
    // ── the target ──────────────────────────────────────────────────────

    void count(const std::string& name, std::uint64_t n = 1) { _cp._counts[name] += n; }

    void refuse(const std::string& key, const std::string& reason, const std::string& detail) {
        count("keys-refused");
        count("refused." + reason);
        if (_refusals.size() < 100) {
            _refusals.push_back(key + " " + reason + " " + detail);
        }
    }

    /// Whether deadlines go out absolute: an import's come from the file;
    /// a copy's are the source's `PTTL`, sent relative so the clocks of the
    /// tool's host and the target need not agree.
    [[nodiscard]] auto absolute() const noexcept -> bool {
        return _args._kind == redis_migrate_kind::import;
    }

    /// The time to live to send for `deadline` (at least 1 ms).
    [[nodiscard]] auto ttl(std::int64_t deadline) const -> std::int64_t {
        if (absolute()) {
            return deadline;
        }
        return std::max<std::int64_t>(1, deadline - static_cast<std::int64_t>(now()));
    }

    /// The RESTORE for `item`.
    [[nodiscard]] auto restore(const redis_migrate_item& item) const -> std::vector<std::string> {
        std::vector<std::string> c{"RESTORE", item._key, "0", item._dump};
        if (item._deadline_ms > 0) {
            c[2] = std::to_string(ttl(item._deadline_ms));
            if (absolute()) {
                c.emplace_back("ABSTTL");
            }
        }
        if (_args._replace) {
            c.emplace_back("REPLACE");
        }
        return c;
    }

    /// Write a batch; every key is counted once as written, skipped or
    /// refused.
    void write(std::vector<redis_migrate_item>& items) {
        // Pipelined per connection; redirects, version refusals and values
        // that need type-by-type writes are done one by one after.
        std::map<redis_migrate_conn*, std::vector<std::size_t>> by_conn;
        std::vector<std::size_t> one_by_one;
        for (std::size_t i = 0; i < items.size(); ++i) {
            if (items[i]._value) {
                one_by_one.push_back(i);
                continue;
            }
            redis_migrate_conn* c = nullptr;
            if (auto err = _target->conn_for(items[i]._key, items[i]._db, c)) {
                refuse(items[i]._key, "target", *err);
                continue;
            }
            by_conn[c].push_back(i);
        }
        for (auto& [c, idx] : by_conn) {
            std::vector<std::vector<std::string>> cmds;
            cmds.reserve(idx.size());
            for (auto i : idx) {
                cmds.push_back(restore(items[i]));
            }
            auto replies = c->client().pipeline(cmds);
            for (std::size_t j = 0; j < idx.size(); ++j) {
                if (!answer(items[idx[j]], replies[j])) {
                    one_by_one.push_back(idx[j]);
                }
            }
        }
        for (auto i : one_by_one) {
            write_one(items[i]);
        }
    }

    /// Count a `RESTORE` answer; false when the key needs another try.
    auto answer(const redis_migrate_item& item, const redis_reply& r) -> bool {
        if (!r.is_error()) {
            count("keys-written");
            return true;
        }
        if (r._text.starts_with("BUSYKEY")) {
            count("keys-skipped");
            return true;
        }
        if (redis_parse_redirect(r) || redis_restore_version_refused(r._text) ||
            r._text.starts_with("TRYAGAIN") || r._text.starts_with("LOADING")) {
            return false;
        }
        refuse(item._key, "refused", r._text);
        return true;
    }

    void write_one(redis_migrate_item& item) {
        for (int attempt = 0; attempt < 5; ++attempt) {
            redis_migrate_conn* c = nullptr;
            if (auto err = _target->conn_for(item._key, item._db, c)) {
                refuse(item._key, "target", *err);
                return;
            }
            redis_reply r;
            if (item._value) {
                r = by_type(*c, item);
            } else {
                r = c->client().call(restore(item));
            }
            if (auto redirect = redis_parse_redirect(r)) {
                if (redirect->_ask && !item._value) {
                    // A slot on the move: once to the node importing it.
                    auto& there = _target->conn(redirect->_host, redirect->_port);
                    (void)there.client().call({"ASKING"});
                    r = there.client().call(restore(item));
                    if (!redis_parse_redirect(r)) {
                        (void)answer_final(item, r);
                        return;
                    }
                }
                _target->discover_from(redirect->_host, redirect->_port);
                continue;
            }
            if (!item._value && redis_restore_version_refused(r._text)) {
                // An older target: decode the payload here and write it
                // type by type.
                try {
                    item._value = rdb_restore_value(item._dump);
                } catch (const std::exception& e) {
                    refuse(item._key, "unsupported", item._type.empty() ? e.what() : item._type);
                    return;
                }
                count("keys-written-by-type");
                continue;
            }
            if (r.is_error() &&
                (r._text.starts_with("TRYAGAIN") || r._text.starts_with("LOADING"))) {
                sleep(100);
                continue;
            }
            (void)answer_final(item, r);
            return;
        }
        refuse(item._key, "redirects", "the target kept redirecting the key");
    }

    auto answer_final(const redis_migrate_item& item, const redis_reply& r) -> bool {
        if (r.is_error() && !r._text.starts_with("BUSYKEY")) {
            refuse(item._key, "refused", r._text);
            return false;
        }
        count(r.is_error() || (r._kind == redis_reply_kind::integer && r._integer == 0)
                  ? "keys-skipped"
                  : "keys-written");
        return true;
    }

    /// Build the value under a temporary name in the key's slot, then
    /// rename it into place (`RENAMENX` with `ON-CONFLICT skip`: an
    /// answer of 0 is a skip).
    auto by_type(redis_migrate_conn& c, const redis_migrate_item& item) -> redis_reply {
        auto tmp = redis_copy_temp_key(item._key, "standalone", _target->cluster());
        if (!tmp) {
            return redis_reply::error("ERR no temporary name shares the key's slot");
        }
        std::vector<std::vector<std::string>> cmds{{"DEL", *tmp}};
        for (auto& w : redis_copy_fallback_writes(*tmp, *item._value, 512)) {
            cmds.push_back(std::move(w));
        }
        if (item._deadline_ms > 0) {
            cmds.push_back({absolute() ? "PEXPIREAT" : "PEXPIRE", *tmp,
                            std::to_string(ttl(item._deadline_ms))});
        }
        cmds.push_back({_args._replace ? "RENAME" : "RENAMENX", *tmp, item._key});
        auto replies = c.client().pipeline(cmds);
        for (std::size_t i = 0; i + 1 < replies.size(); ++i) {
            if (replies[i].is_error()) {
                (void)c.client().call({"DEL", *tmp});
                return replies[i];
            }
        }
        if (!_args._replace && !replies.back().is_error() && replies.back()._integer == 0) {
            (void)c.client().call({"DEL", *tmp});
        }
        return replies.back();
    }

    // ── copy ────────────────────────────────────────────────────────────

    void copy() {
        redis_migrate_detail::side source(_args._from, _hooks);
        source.discover();
        if (source.cluster() && _args._db.value_or(0) != 0) {
            throw std::runtime_error("the source is a cluster: it holds only database 0");
        }
        const std::int64_t db = _args._db.value_or(0);
        if (_target->cluster() && db != 0) {
            throw std::runtime_error("the target is a cluster: it holds only database 0");
        }
        log(std::string("source: ") + (source.cluster() ? "cluster, " : "standalone, ") +
            std::to_string(source.shards().size()) + " primar" +
            (source.shards().size() == 1 ? "y" : "ies") +
            "; target: " + (_target->cluster() ? "cluster" : "standalone"));
        if (_cp._cursors.empty() && _cp._done.empty()) {
            copy_functions(source);  // once, before the first key
        }
        for (const auto& shard : source.shards()) {
            const auto node = shard._host + ":" + std::to_string(shard._port);
            if (_cp._done.contains(node)) {
                continue;
            }
            auto& c = source.conn(shard._host, shard._port);
            if (db != 0) {
                auto r = c.client().call({"SELECT", std::to_string(db)});
                if (r.is_error()) {
                    throw std::runtime_error("the source refused SELECT " + std::to_string(db) +
                                             ": " + r._text);
                }
            }
            std::uint64_t cursor = _cp._cursors[node];
            do {
                check_stop();
                std::vector<std::string> scan{"SCAN", std::to_string(cursor)};
                if (!_args._match.empty()) {
                    scan.insert(scan.end(), {"MATCH", _args._match});
                }
                scan.insert(scan.end(), {"COUNT", std::to_string(_args._count)});
                auto r = c.client().call(scan);
                if (r.is_error() || r._kind != redis_reply_kind::array || r._elements.size() != 2) {
                    throw std::runtime_error("SCAN on " + node + " failed: " + r._text);
                }
                const auto next = redis_migrate_detail::number(r._elements[0]._text);
                if (!next) {
                    throw std::runtime_error("SCAN on " + node + " answered a bad cursor");
                }
                std::vector<std::string> keys;
                for (const auto& k : r._elements[1]._elements) {
                    keys.push_back(k._text);
                }
                auto items = read_keys(c, keys, db);
                write(items);
                cursor = *next;
                _cp._cursors[node] = cursor;
                pace(keys.size());
                save(false);
            } while (cursor != 0);
            _cp._done.insert(node);
            _cp._cursors.erase(node);
            save(true);
        }
    }

    /// `PTTL` and `DUMP` for each key; a source that refuses `DUMP` is read
    /// type by type.
    auto read_keys(redis_migrate_conn& c, const std::vector<std::string>& keys, std::int64_t db)
        -> std::vector<redis_migrate_item> {
        std::vector<std::vector<std::string>> cmds;
        for (const auto& k : keys) {
            cmds.push_back({"PTTL", k});
            cmds.push_back({"DUMP", k});
        }
        auto replies = c.client().pipeline(cmds);
        const auto t = now();
        std::vector<redis_migrate_item> out;
        for (std::size_t i = 0; i < keys.size(); ++i) {
            const auto& pttl = replies[2 * i];
            const auto& dump = replies[2 * i + 1];
            count("keys-read");
            if (pttl._kind == redis_reply_kind::integer && pttl._integer == -2) {
                count("keys-gone");
                continue;
            }
            redis_migrate_item item;
            item._db = db;
            item._key = keys[i];
            if (pttl._kind == redis_reply_kind::integer && pttl._integer > 0) {
                item._deadline_ms = static_cast<std::int64_t>(t) + pttl._integer;
            }
            if (dump._kind == redis_reply_kind::bulk) {
                item._dump = dump._text;
            } else if (dump._kind == redis_reply_kind::null) {
                count("keys-gone");
                continue;
            } else {
                // DUMP refused (an ACL without it, a managed service).
                auto type = c.client().call({"TYPE", keys[i]});
                item._type = type._text;
                auto read = redis_copy_fallback_read(type._text, keys[i]);
                if (!read) {
                    refuse(keys[i], "unsupported", type._text);
                    continue;
                }
                auto value = redis_copy_fallback_value(type._text, c.client().call(*read));
                if (!value) {
                    count("keys-gone");
                    continue;
                }
                item._value = std::move(*value);
                count(_args._kind == redis_migrate_kind::copy ? "keys-written-by-type"
                                                              : "keys-read-by-type");
            }
            out.push_back(std::move(item));
        }
        return out;
    }

    // ── import ──────────────────────────────────────────────────────────

    void import() {
        rdb_file_source src(_args._file);
        rdb_reader reader(src);
        const auto format = reader.format();
        log("import: " + _args._file + ", RDB version " + std::to_string(format._version) +
            "; target: " + (_target->cluster() ? "cluster" : "standalone"));
        std::uint64_t index = 0;
        std::vector<redis_migrate_item> batch;
        const auto flush = [&] {
            write(batch);
            pace(batch.size());
            batch.clear();
            _cp._position = index;
            save(false);
        };
        while (auto rec = reader.next()) {
            if (const auto* fn = std::get_if<rdb_function>(&*rec)) {
                if (_cp._position == 0) {  // a resumed import loaded them already
                    load_function(fn->_code);
                }
                continue;
            }
            if (std::holds_alternative<rdb_module_aux>(*rec)) {
                count("module-aux-left");
                continue;
            }
            auto* key = std::get_if<rdb_key>(&*rec);
            if (key == nullptr) {
                continue;
            }
            ++index;
            if (index <= _cp._position) {
                continue;  // handled by an earlier run
            }
            check_stop();
            count("keys-read");
            if (_args._db && static_cast<std::int64_t>(key->_db) != *_args._db) {
                count("keys-other-db");
                continue;
            }
            if (key->_expire_ms && *key->_expire_ms <= static_cast<std::int64_t>(now())) {
                count("keys-expired");
                continue;
            }
            redis_migrate_item item;
            item._db = static_cast<std::int64_t>(key->_db);
            item._key = std::move(key->_key);
            item._dump = rdb_dump_wrap(key->_type, key->_payload, format);
            item._deadline_ms = key->_expire_ms.value_or(0);
            if (!batch.empty() && batch.back()._db != item._db) {
                flush();
            }
            batch.push_back(std::move(item));
            if (batch.size() >= 256) {
                flush();
            }
        }
        flush();
    }

    // ── functions ───────────────────────────────────────────────────────

    /// Every target primary gets the call; any refusal counts the
    /// libraries as refused (a server before 7.0 has no functions).
    void to_every_target_primary(const std::vector<std::string>& cmd, std::uint64_t libraries) {
        for (const auto& shard : _target->shards()) {
            auto r = _target->conn(shard._host, shard._port).client().call(cmd);
            if (r.is_error()) {
                count("functions-refused", libraries);
                if (_refusals.size() < 100) {
                    _refusals.push_back("(functions) refused " + r._text);
                }
                return;
            }
        }
        count("functions-copied", libraries);
    }

    /// The source's libraries onto every target primary: `FUNCTION
    /// RESTORE ... REPLACE` of the source's `FUNCTION DUMP`, or, where a
    /// primary refuses that payload, `FUNCTION LOAD REPLACE` of each
    /// library's code. The payload is each server's own format (Kythira's
    /// is not Redis's RDB encoding), so between Kythira and Redis or
    /// Valkey only the code travels.
    void copy_functions(redis_migrate_detail::side& source) {
        const auto& first = source.shards().front();
        auto& c = source.conn(first._host, first._port);
        auto list = c.client().call({"FUNCTION", "LIST", "WITHCODE"});
        if (list.is_error() || list._kind != redis_reply_kind::array || list._elements.empty()) {
            return;  // none, or a server without functions
        }
        const auto libraries = list._elements.size();
        const auto codes = library_codes(list);
        auto dump = c.client().call({"FUNCTION", "DUMP"});
        for (const auto& shard : _target->shards()) {
            auto& t = _target->conn(shard._host, shard._port).client();
            if (dump._kind == redis_reply_kind::bulk &&
                !t.call({"FUNCTION", "RESTORE", dump._text, "REPLACE"}).is_error()) {
                continue;
            }
            std::string refused = codes.empty() ? "no library code to load" : "";
            for (const auto& code : codes) {
                auto r = t.call({"FUNCTION", "LOAD", "REPLACE", code});
                if (r.is_error()) {
                    refused = r._text;
                    break;
                }
            }
            if (!refused.empty()) {
                count("functions-refused", libraries);
                if (_refusals.size() < 100) {
                    _refusals.push_back("(functions) refused " + refused);
                }
                return;
            }
        }
        count("functions-copied", libraries);
    }

    void load_function(const std::string& code) {
        to_every_target_primary({"FUNCTION", "LOAD", "REPLACE", code}, 1);
    }

    /// Each library's code from `FUNCTION LIST WITHCODE` (RESP2: a flat
    /// name/value array per library).
    [[nodiscard]] static auto library_codes(const redis_reply& list) -> std::vector<std::string> {
        std::vector<std::string> out;
        if (list.is_error() || list._kind != redis_reply_kind::array) {
            return out;
        }
        for (const auto& lib : list._elements) {
            for (std::size_t i = 0; i + 1 < lib._elements.size(); i += 2) {
                if (lib._elements[i]._text == "library_code") {
                    out.push_back(lib._elements[i + 1]._text);
                }
            }
        }
        return out;
    }

    // ── export ──────────────────────────────────────────────────────────

    /// The databases to export: `DB n`, database 0 of a cluster, or each
    /// `dbN` line of the source's `INFO keyspace`.
    auto export_databases(redis_migrate_detail::side& source) -> std::vector<std::int64_t> {
        if (_args._db) {
            if (source.cluster() && *_args._db != 0) {
                throw std::runtime_error("the source is a cluster: it holds only database 0");
            }
            return {*_args._db};
        }
        if (source.cluster()) {
            return {0};
        }
        auto& c = source.conn(source.shards().front()._host, source.shards().front()._port);
        auto info = c.client().call({"INFO", "keyspace"});
        std::vector<std::int64_t> dbs;
        std::string_view text = info._text;
        while (!text.empty()) {
            const auto eol = text.find('\n');
            auto line = text.substr(0, eol);
            text.remove_prefix(eol == std::string_view::npos ? text.size() : eol + 1);
            if (!line.starts_with("db")) {
                continue;
            }
            const auto colon = line.find(':');
            if (auto n = redis_migrate_detail::number(line.substr(2, colon - 2))) {
                dbs.push_back(static_cast<std::int64_t>(*n));
            }
        }
        std::ranges::sort(dbs);
        return dbs;
    }

    /// One key into the file: the payload as it came when the version
    /// holds its type, re-encoded otherwise.
    void export_key(rdb_writer& w, redis_migrate_item& item) {
        rdb_key k;
        k._key = item._key;
        if (item._deadline_ms > 0) {
            k._expire_ms = item._deadline_ms;
        }
        try {
            if (!item._value) {
                const auto parts = rdb_dump_unwrap(item._dump);
                k._type = parts._type;
                k._payload = std::string(parts._payload);
                if (w.key(k, parts._format)) {
                    count("keys-written");
                    return;
                }
                item._value = rdb_decode_value(parts._format, parts._type, parts._payload);
            }
            auto enc = rdb_encode_value(*item._value, w.format());
            k._type = enc._type;
            k._payload = std::move(enc._payload);
        } catch (const rdb_error& e) {
            refuse(item._key, "unsupported", e.what());
            return;
        }
        if (!w.key(k)) {
            refuse(item._key, "unsupported",
                   "type " + std::to_string(k._type) + " in RDB version " +
                       std::to_string(w.format()._version));
            return;
        }
        count("keys-written");
        count("keys-reencoded");
    }

    void export_file() {
        redis_migrate_detail::side source(_args._from, _hooks);
        source.discover();
        const auto dbs = export_databases(source);
        log(std::string("export: source ") + (source.cluster() ? "cluster, " : "standalone, ") +
            std::to_string(dbs.size()) + " database" + (dbs.size() == 1 ? "" : "s") + " to " +
            _args._file + ", RDB version " + std::to_string(_args._format._version));
        const auto partial = _args._file + ".partial";
        // A stopped or failed export leaves no file behind.
        redis_migrate_detail::remove_unless_kept guard(partial);
        rdb_file_sink sink(partial);
        rdb_writer w(sink, _args._format);
        w.aux("ctime", std::to_string(now() / 1000));
        w.aux("kythira-migrate-source",
              _args._from._host + ":" + std::to_string(_args._from._port));
        {
            const auto& first = source.shards().front();
            auto codes = library_codes(source.conn(first._host, first._port)
                                           .client()
                                           .call({"FUNCTION", "LIST", "WITHCODE"}));
            for (const auto& code : codes) {
                try {
                    w.function(code);
                    count("functions-written");
                } catch (const rdb_error&) {
                    count("functions-refused");
                }
            }
        }
        for (const auto db : dbs) {
            w.select_db(static_cast<std::uint64_t>(db));
            for (const auto& shard : source.shards()) {
                const auto node = shard._host + ":" + std::to_string(shard._port);
                auto& c = source.conn(shard._host, shard._port);
                if (!source.cluster()) {
                    auto r = c.client().call({"SELECT", std::to_string(db)});
                    if (r.is_error()) {
                        throw std::runtime_error("the source refused SELECT " + std::to_string(db) +
                                                 ": " + r._text);
                    }
                }
                std::uint64_t cursor = 0;
                do {
                    check_stop();
                    auto keys = scan(c, node, cursor);
                    auto items = read_keys(c, keys, db);
                    for (auto& item : items) {
                        export_key(w, item);
                    }
                    pace(keys.size());
                    save(false);
                } while (cursor != 0);
            }
        }
        w.finish();
        count("bytes-written", w.bytes_written());
        std::error_code ec;
        std::filesystem::rename(partial, _args._file, ec);
        if (ec) {
            throw std::runtime_error("cannot rename " + partial + " to " + _args._file + ": " +
                                     ec.message());
        }
        guard.keep();
    }

    /// One `SCAN` page on `c`; advances `cursor`.
    auto scan(redis_migrate_conn& c, const std::string& node, std::uint64_t& cursor)
        -> std::vector<std::string> {
        std::vector<std::string> cmd{"SCAN", std::to_string(cursor)};
        if (!_args._match.empty()) {
            cmd.insert(cmd.end(), {"MATCH", _args._match});
        }
        cmd.insert(cmd.end(), {"COUNT", std::to_string(_args._count)});
        auto r = c.client().call(cmd);
        if (r.is_error() || r._kind != redis_reply_kind::array || r._elements.size() != 2) {
            throw std::runtime_error("SCAN on " + node + " failed: " + r._text);
        }
        const auto next = redis_migrate_detail::number(r._elements[0]._text);
        if (!next) {
            throw std::runtime_error("SCAN on " + node + " answered a bad cursor");
        }
        cursor = *next;
        std::vector<std::string> keys;
        keys.reserve(r._elements[1]._elements.size());
        for (const auto& k : r._elements[1]._elements) {
            keys.push_back(k._text);
        }
        return keys;
    }

    // ── verify ──────────────────────────────────────────────────────────

    /// What `s` holds under each of `keys` in database `db`.
    auto read_sides(redis_migrate_detail::side& s, const std::vector<std::string>& keys,
                    std::int64_t db) -> std::vector<redis_verify_side> {
        std::vector<redis_verify_side> out(keys.size());
        std::vector<std::size_t> todo(keys.size());
        for (std::size_t i = 0; i < keys.size(); ++i) {
            todo[i] = i;
        }
        for (int attempt = 0; attempt < 5 && !todo.empty(); ++attempt) {
            std::map<redis_migrate_conn*, std::vector<std::size_t>> by_conn;
            for (auto i : todo) {
                redis_migrate_conn* c = nullptr;
                if (auto err = s.conn_for(keys[i], db, c)) {
                    throw std::runtime_error(*err);
                }
                by_conn[c].push_back(i);
            }
            std::vector<std::size_t> again;
            std::optional<redis_redirect> moved;
            for (auto& [c, idx] : by_conn) {
                std::vector<std::vector<std::string>> cmds;
                for (auto i : idx) {
                    cmds.push_back({"PTTL", keys[i]});
                    cmds.push_back({"TYPE", keys[i]});
                    cmds.push_back({"DUMP", keys[i]});
                }
                auto r = c->client().pipeline(cmds);
                for (std::size_t j = 0; j < idx.size(); ++j) {
                    const auto& pttl = r[3 * j];
                    const auto& type = r[3 * j + 1];
                    if (auto redirect = redis_parse_redirect(type)) {
                        moved = redirect;
                        again.push_back(idx[j]);
                        continue;
                    }
                    if (type.is_error()) {
                        throw std::runtime_error("TYPE " + keys[idx[j]] +
                                                 " refused: " + type._text);
                    }
                    std::optional<std::vector<std::string>> fallback;
                    auto side =
                        redis_verify_remote_side(pttl, type, r[3 * j + 2], keys[idx[j]], fallback);
                    if (fallback) {
                        auto v = redis_copy_fallback_value(side._type, c->client().call(*fallback));
                        if (v) {
                            side._value = std::move(*v);
                        } else {
                            side = redis_verify_side{};  // gone between the reads
                        }
                    }
                    out[idx[j]] = std::move(side);
                }
            }
            if (moved) {
                s.discover_from(moved->_host, moved->_port);
            }
            todo = std::move(again);
        }
        if (!todo.empty()) {
            throw std::runtime_error("the slots kept moving under the verification");
        }
        return out;
    }

    void compare(const std::vector<std::string>& keys, std::int64_t db) {
        if (keys.empty()) {
            return;
        }
        const auto here = read_sides(*_target, keys, db);
        const auto there = read_sides(*_source, keys, db);
        for (std::size_t i = 0; i < keys.size(); ++i) {
            count("keys-checked");
            auto f = redis_verify_compare(here[i], there[i], _args._tolerance_ms);
            if (!f) {
                continue;
            }
            const auto kind = std::string(redis_verify_diff_name(f->_diff));
            count("differences");
            count("diff." + kind);
            if (_differences.size() < _args._limit) {
                _differences.push_back(keys[i] + " " + kind + " " + f->_detail);
            }
        }
    }

    /// The share of keys a `SAMPLE` checks on side `s` (1: all).
    auto sample_share(redis_migrate_detail::side& s, std::int64_t db) -> double {
        if (_args._sample == 0) {
            return 1.0;
        }
        std::uint64_t total = 0;
        for (const auto& shard : s.shards()) {
            auto& conn = s.conn(shard._host, shard._port);
            if (db != 0) {
                (void)conn.client().call({"SELECT", std::to_string(db)});
            }
            auto r = conn.client().call({"DBSIZE"});
            if (r._kind == redis_reply_kind::integer && r._integer > 0) {
                total += static_cast<std::uint64_t>(r._integer);
            }
        }
        if (total <= _args._sample) {
            return 1.0;
        }
        return static_cast<double>(_args._sample) / static_cast<double>(total);
    }

    /// Walk `walked` page by page; `pick` turns a page into the keys to
    /// compare.
    template<typename Pick>
    void walk(redis_migrate_detail::side& walked, std::int64_t db, double share, Pick pick) {
        std::uniform_real_distribution<double> coin(0.0, 1.0);
        for (const auto& shard : walked.shards()) {
            const auto node = shard._host + ":" + std::to_string(shard._port);
            // The same connection conn_for() uses: both select `db`.
            auto& c = walked.conn(shard._host, shard._port);
            if (db != 0) {
                auto r = c.client().call({"SELECT", std::to_string(db)});
                if (r.is_error()) {
                    throw std::runtime_error(node + " refused SELECT " + std::to_string(db) + ": " +
                                             r._text);
                }
            }
            std::uint64_t cursor = 0;
            do {
                check_stop();
                auto keys = scan(c, node, cursor);
                if (share < 1.0) {
                    std::erase_if(keys, [&](const std::string&) { return coin(_rng) >= share; });
                }
                compare(pick(keys), db);
                pace(keys.size());
                save(false);
            } while (cursor != 0);
        }
    }

    void verify() {
        _source = std::make_unique<redis_migrate_detail::side>(_args._from, _hooks);
        _source->discover();
        const std::int64_t db = _args._db.value_or(0);
        if (db != 0 && (_source->cluster() || _target->cluster())) {
            throw std::runtime_error("a cluster holds only database 0");
        }
        _rng.seed(now());
        log(std::string("verify: source ") + (_source->cluster() ? "cluster" : "standalone") +
            ", target " + (_target->cluster() ? "cluster" : "standalone") +
            (_args._sample == 0 ? ", every key"
                                : ", about " + std::to_string(_args._sample) + " keys a side"));
        // First the target's keys, read on both sides.
        walk(*_target, db, sample_share(*_target, db),
             [](std::vector<std::string>& keys) -> std::vector<std::string>& { return keys; });
        // Then the source's keys the target lacks (those both hold were
        // compared above, unless they arrived since).
        walk(*_source, db, sample_share(*_source, db), [&](std::vector<std::string>& keys) {
            std::vector<std::string> absent;
            const auto sides = presence(keys, db);
            for (std::size_t i = 0; i < keys.size(); ++i) {
                if (!sides[i]) {
                    absent.push_back(keys[i]);
                }
            }
            return absent;
        });
    }

    /// Whether the target holds each key.
    auto presence(const std::vector<std::string>& keys, std::int64_t db) -> std::vector<bool> {
        std::vector<bool> out(keys.size(), false);
        std::map<redis_migrate_conn*, std::vector<std::size_t>> by_conn;
        for (std::size_t i = 0; i < keys.size(); ++i) {
            redis_migrate_conn* c = nullptr;
            if (auto err = _target->conn_for(keys[i], db, c)) {
                throw std::runtime_error(*err);
            }
            by_conn[c].push_back(i);
        }
        for (auto& [c, idx] : by_conn) {
            std::vector<std::vector<std::string>> cmds;
            for (auto i : idx) {
                cmds.push_back({"EXISTS", keys[i]});
            }
            auto r = c->client().pipeline(cmds);
            for (std::size_t j = 0; j < idx.size(); ++j) {
                // A redirect or an error: compare it, which reads it properly.
                out[idx[j]] = r[j]._kind == redis_reply_kind::integer && r[j]._integer == 1;
            }
        }
        return out;
    }

    // ── pacing, stopping, saving ────────────────────────────────────────

    [[nodiscard]] auto now() const -> std::uint64_t { return _hooks._now_ms(); }

    void sleep(std::uint64_t ms) const {
        if (_hooks._sleep_ms) {
            _hooks._sleep_ms(ms);
        }
    }

    void pace(std::size_t n) {
        _paced += n;
        const redis_copy_pacer pacer(_args._rate, _pacer_start);
        while (auto wait = pacer.wait_ms(_paced, now())) {
            check_stop();
            sleep(std::min<std::uint64_t>(wait, 200));
        }
    }

    void check_stop() {
        if (_hooks._stop && _hooks._stop()) {
            throw redis_migrate_detail::stop_now{};
        }
    }

    void save(bool force) {
        const auto t = now();
        if (!force && t < _last_save + 1000) {
            return;
        }
        _last_save = t;
        if (_hooks._save) {
            _hooks._save(_cp);
        }
        if (force || t >= _last_log + 5000) {
            _last_log = t;
            std::string line;
            for (const auto& [name, n] : _cp._counts) {
                line += (line.empty() ? "" : " ") + name + "=" + std::to_string(n);
            }
            if (line.empty()) {
                line = "no keys yet";
            }
            if (line != _last_line) {
                log(line);
                _last_line = line;
            }
        }
    }

    void log(const std::string& line) const {
        if (_hooks._log) {
            _hooks._log(line);
        }
    }

    redis_migrate_args _args;
    redis_migrate_hooks _hooks;
    redis_migrate_checkpoint _cp;
    std::unique_ptr<redis_migrate_detail::side> _target;
    std::unique_ptr<redis_migrate_detail::side> _source;  ///< verify
    std::vector<std::string> _refusals;
    std::vector<std::string> _differences;
    std::mt19937_64 _rng;
    std::uint64_t _pacer_start = 0;
    std::uint64_t _paced = 0;
    std::uint64_t _last_save = 0;
    std::uint64_t _last_log = 0;
    std::string _last_line;
};

}  // namespace kythira
