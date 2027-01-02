// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

/// @file redis_rdb_import_unit_test.cpp
/// @brief `KYTHIRA.RDB IMPORT`'s driver over real `dump.rdb` files
///        (.kiro/specs/redis-migration-tooling/ task 3; Requirements 3.1-3.5,
///        1.3, 1.4).
///
/// Every file in `golden/rdb/` that Redis 7.2-8.4, Valkey 7.2-9.0,
/// ElastiCache or MemoryDB wrote is imported into a memory state machine
/// through the key writer and `KYTHIRA.LOAD`. Each server's own `DUMP`
/// listing (`<server>.keys`) says what the file holds; every key Kythira can
/// hold must arrive with its value and deadline, and every other key must be
/// refused by name with the right reason. Then: `DRYRUN`, `DB n`, `PREFIX`,
/// `ON-CONFLICT`, `STRICT`, expired keys, a damaged file, and an import
/// stopped at each checkpoint and resumed that ends where an uninterrupted
/// one does.

#define BOOST_TEST_MODULE redis_rdb_import_unit_test
#include <boost/test/unit_test.hpp>

#include <kythira/redis/redis_dump_restore.hpp>
#include <kythira/redis/redis_format_level.hpp>
#include <kythira/redis/redis_kv_state_machine.hpp>
#include <kythira/redis/redis_rdb_export.hpp>
#include <kythira/redis/redis_rdb_import.hpp>

#include <algorithm>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <map>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

#ifndef KYTHIRA_REDIS_RDB_GOLDEN_DIR
#error "KYTHIRA_REDIS_RDB_GOLDEN_DIR must name services/redis/tests/golden/rdb"
#endif

namespace {

using namespace kythira;
using sm_type = redis_kv_state_machine<std::uint64_t>;
namespace fs = std::filesystem;

const fs::path k_dir{KYTHIRA_REDIS_RDB_GOLDEN_DIR};
constexpr std::uint64_t k_now = 1'800'000'000'000ULL;  // 2027; the files' deadlines are 2100

/// Applies batches to a memory state machine, one group.
struct sm_sink {
    sm_type sm;
    std::uint64_t index = 0;
    std::size_t batches = 0;

    /// A group at format `level` (the newest this build has, unless a
    /// case asks for an older one).
    explicit sm_sink(std::uint16_t level = k_redis_format_level) {
        (void)sm.apply(encode_redis_kv_command(redis_kv_format_gate_command{"", 3}), ++index);
        (void)sm.apply(encode_redis_kv_command(redis_kv_format_gate_command{"", level}), ++index);
    }
    auto group_of(const std::string&) -> std::optional<std::uint64_t> { return 1; }
    /// As the gateway's migration sink: sorted sets are answered here while
    /// the group is below their level.
    auto write(redis_load_mode mode, std::vector<redis_load_item>& items)
        -> std::vector<redis_reply> {
        return redis_load_write_at_level(
            sm.format_level(), items, [&](const std::vector<redis_load_item>& batch) {
                ++batches;
                redis_kv_exec_command c;
                c._args = make_redis_load_args(mode, batch);
                c._key = batch.front()._key;
                c._command_id = static_cast<std::uint16_t>(redis_command_id::kythira_load);
                c._now_ms = k_now;
                return decode_redis_reply(sm.apply(encode_redis_kv_command(c), ++index))._elements;
            });
    }
};

auto unhex(std::string_view h) -> std::string {
    std::string out;
    for (std::size_t i = 0; i + 1 < h.size(); i += 2) {
        out.push_back(static_cast<char>(std::stoi(std::string(h.substr(i, 2)), nullptr, 16)));
    }
    return out;
}

struct listed_key {
    std::int64_t db = 0;
    std::string key;
    std::int64_t expire = -1;
    std::string dump;
};

auto listing(const fs::path& keys) -> std::vector<listed_key> {
    std::vector<listed_key> out;
    std::ifstream in(keys);
    std::string line;
    while (std::getline(in, line)) {
        std::istringstream f(line);
        std::string db;
        std::string key;
        std::string exp;
        std::string dump;
        if (f >> db >> key >> exp >> dump) {
            out.push_back({std::stoll(db), unhex(key), std::stoll(exp), unhex(dump)});
        }
    }
    return out;
}

/// Sets and hashes in byte order, no field deadlines: how both sides compare.
auto canonical(rdb_value v) -> rdb_value {
    if (v._kind == rdb_value_kind::set) {
        std::ranges::sort(v._elements);
    }
    if (v._kind == rdb_value_kind::hash) {
        std::ranges::sort(v._fields, {}, &rdb_hash_field::_field);
    }
    if (v._kind == rdb_value_kind::zset) {
        std::ranges::sort(v._scored, [](const rdb_zset_member& a, const rdb_zset_member& b) {
            return a._score != b._score ? a._score < b._score : a._member < b._member;
        });
    }
    return v;
}

auto stored(const sm_type& sm, const std::string& key) -> std::optional<rdb_value> {
    auto e = sm.lookup(key);
    if (!e) {
        return std::nullopt;
    }
    const std::string bytes(reinterpret_cast<const char*>(e->_value.data()), e->_value.size());
    return canonical(redis_rdb_value_of(*e, bytes));
}

auto import_file(const fs::path& rdb, sm_sink& sink, redis_rdb_import_options opt = {},
                 std::uint64_t resume_from = 0, std::uint64_t now = k_now,
                 std::function<void(const redis_key_writer_checkpoint&)> on_cp = {})
    -> redis_rdb_import_result {
    rdb_file_source src(rdb.string());
    redis_key_writer_options w;
    w._batch_keys = 4;
    return redis_rdb_import(
        src, sink, opt, w, resume_from, [now] { return now; },
        [&](const redis_key_writer_checkpoint& cp, const redis_key_writer_counts&) {
            if (on_cp) {
                on_cp(cp);
            }
        });
}

auto server_files() -> std::vector<fs::path> {
    std::vector<fs::path> out;
    for (const auto& e : fs::directory_iterator(k_dir)) {
        const auto name = e.path().filename().string();
        if (e.path().extension() == ".rdb" && !name.starts_with("writer-")) {
            out.push_back(e.path());
        }
    }
    std::ranges::sort(out);
    return out;
}

}  // namespace

// At the build's newest level every key Kythira can hold arrives; one level
// below sorted sets (or streams, hash field deadlines or JSON), each sorted
// set (or stream, hash with field deadlines or JSON document) is refused as
// `unsupported` and the keys beside it in its batch still arrive.
BOOST_AUTO_TEST_CASE(every_reference_file_imports_what_kythira_holds) {
    const auto files = server_files();
    BOOST_REQUIRE(files.size() >= 9U);
    std::vector<std::uint16_t> levels{k_redis_format_level};
    if (k_redis_format_level >= k_redis_zset_level) {
        levels.push_back(k_redis_zset_level - 1);
    }
    if (k_redis_format_level >= k_redis_stream_level) {
        levels.push_back(k_redis_stream_level - 1);
    }
    if (k_redis_format_level >= k_redis_hash_ttl_level) {
        levels.push_back(k_redis_hash_ttl_level - 1);
    }
    if (k_redis_format_level >= k_redis_json_level) {
        levels.push_back(k_redis_json_level - 1);
    }
    for (const auto level : levels) {
        for (const auto& rdb : files) {
            BOOST_TEST_CONTEXT(rdb.filename().string() << " at level " << level) {
                const bool zsets = level >= k_redis_zset_level;
                const bool streams = level >= k_redis_stream_level;
                const bool field_ttls = level >= k_redis_hash_ttl_level;
                const bool json = level >= k_redis_json_level;
                sm_sink sink(level);
                const auto r = import_file(rdb, sink);
                BOOST_TEST(r._error.empty(), r._error);
                BOOST_TEST(sink.batches > 0U);
                std::map<std::string, std::string> refused;
                for (const auto& f : r._refusals) {
                    refused[std::to_string(f._db) + "/" + f._key] = f._reason;
                }
                std::uint64_t expect_written = 0;
                for (const auto& k : listing(fs::path(rdb).replace_extension(".keys"))) {
                    BOOST_TEST_CONTEXT(k.key) {
                        const auto name = std::to_string(k.db) + "/" + k.key;
                        const auto parts = rdb_dump_unwrap(k.dump);
                        std::optional<rdb_value> want;
                        try {
                            want = rdb_decode_value(parts._format, parts._type, parts._payload);
                        } catch (const rdb_error& e) {
                            BOOST_TEST((e.kind() == rdb_error_kind::unsupported_type));
                        }
                        if (k.db != 0) {
                            BOOST_TEST(refused[name] == "database");
                        } else if (!want || (want->has_field_expiry() && !field_ttls) ||
                                   (want->_kind == rdb_value_kind::zset && !zsets) ||
                                   (want->_kind == rdb_value_kind::stream && !streams) ||
                                   (want->_kind == rdb_value_kind::json && !json)) {
                            BOOST_TEST(refused[name] == "unsupported");
                            BOOST_TEST(!stored(sink.sm, k.key).has_value());
                        } else {
                            ++expect_written;
                            BOOST_TEST(!refused.contains(name));
                            auto got = stored(sink.sm, k.key);
                            BOOST_TEST_REQUIRE(got.has_value());
                            BOOST_TEST((*got == canonical(*want)));
                            BOOST_TEST(sink.sm.lookup(k.key)->_expire_at_ms ==
                                       static_cast<std::uint64_t>(k.expire < 0 ? 0 : k.expire));
                        }
                    }
                }
                BOOST_TEST(r._counts._written == expect_written);
                BOOST_TEST(r._counts._refused == r._refusals.size());
                BOOST_TEST(r._checkpoint._position == r._bytes_read);
            }
        }
    }
}

BOOST_AUTO_TEST_CASE(cloud_backups_import_cleanly) {
    for (const auto& e : fs::directory_iterator(k_dir / "aws")) {
        if (e.path().extension() != ".rdb") {
            continue;
        }
        BOOST_TEST_CONTEXT(e.path().filename().string()) {
            sm_sink sink;
            const auto r = import_file(e.path(), sink);
            BOOST_TEST(r._error.empty(), r._error);
            BOOST_TEST(r._counts._seen > 0U);
            BOOST_TEST(r._counts._written + r._counts._refused + r._counts._expired ==
                       r._counts._seen);
        }
    }
}

BOOST_AUTO_TEST_CASE(dry_run_counts_and_writes_nothing) {
    sm_sink sink;
    redis_rdb_import_options opt;
    opt._dry_run = true;
    const auto r = import_file(k_dir / "redis-8.4.rdb", sink, opt);
    BOOST_TEST(r._error.empty());
    BOOST_TEST(sink.batches == 0U);
    BOOST_TEST(!sink.sm.lookup("s:short"));
    BOOST_TEST(r._counts._by_db_type.at("0:string") > 0U);
    BOOST_TEST(r._counts._by_db_type.at("0:hash") > 0U);
    BOOST_TEST(r._counts._refused_by_reason.at("database") == 4U);
    sm_sink real;
    const auto w = import_file(k_dir / "redis-8.4.rdb", real);
    // A dry run reports what the real run then does.
    BOOST_TEST(r._counts._written == w._counts._written);
    BOOST_TEST(r._counts._refused == w._counts._refused);
}

BOOST_AUTO_TEST_CASE(db_filter_prefix_and_expired_keys) {
    {
        sm_sink sink;
        redis_rdb_import_options opt;
        opt._db = 0;
        opt._prefix = std::make_pair(std::string("s:"), std::string("imported:"));
        const auto r = import_file(k_dir / "redis-8.4.rdb", sink, opt);
        BOOST_TEST(r._other_db == 4U);
        BOOST_TEST(!r._counts._refused_by_reason.contains("database"));
        BOOST_TEST(!sink.sm.lookup("s:short"));
        BOOST_TEST(sink.sm.lookup("imported:short"));
        BOOST_TEST(sink.sm.lookup("h:small"));
    }
    {
        // In 2101 the keys with deadlines have gone: skipped and counted.
        sm_sink sink;
        const auto r = import_file(k_dir / "redis-8.4.rdb", sink, {}, 0, 4'200'000'000'000ULL);
        BOOST_TEST(r._counts._expired == 2U);  // db 0's two; db 1's is refused first
        BOOST_TEST(!sink.sm.lookup("s:expire"));
        BOOST_TEST(sink.sm.lookup("s:short"));
    }
}

BOOST_AUTO_TEST_CASE(on_conflict_and_strict) {
    {
        sm_sink sink;
        (void)import_file(k_dir / "redis-7.2.rdb", sink);
        redis_rdb_import_options opt;
        opt._on_conflict = redis_on_conflict::skip;
        const auto r = import_file(k_dir / "redis-7.2.rdb", sink, opt);
        BOOST_TEST(r._error.empty());
        BOOST_TEST(r._counts._written == 0U);
        BOOST_TEST(r._counts._skipped_existing > 0U);
    }
    {
        sm_sink sink;
        (void)import_file(k_dir / "redis-7.2.rdb", sink);
        redis_rdb_import_options opt;
        opt._on_conflict = redis_on_conflict::fail;
        const auto r = import_file(k_dir / "redis-7.2.rdb", sink, opt);
        BOOST_TEST(!r._error.empty());
        BOOST_TEST(
            std::ranges::any_of(r._refusals, [](const auto& f) { return f._reason == "exists"; }));
    }
    {
        sm_sink sink;
        redis_rdb_import_options opt;
        opt._strict = true;
        const auto r = import_file(k_dir / "redis-8.4.rdb", sink, opt);
        BOOST_TEST(r._error.find("stopped at key") != std::string::npos, r._error);
        BOOST_TEST(r._refusals.size() == 1U);
    }
}

BOOST_AUTO_TEST_CASE(a_damaged_file_fails_the_import) {
    std::ifstream in(k_dir / "redis-7.2.rdb", std::ios::binary);
    std::string bytes((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    bytes[bytes.size() - 3] ^= 0x40;  // the checksum
    const auto path = fs::temp_directory_path() / "kythira-import-damaged.rdb";
    std::ofstream(path, std::ios::binary) << bytes;
    sm_sink sink;
    const auto r = import_file(path, sink);
    BOOST_TEST(r._error.find("checksum") != std::string::npos, r._error);
    fs::remove(path);
}

// redis-migration-tooling task 11b: FUNCTION2 records go to the job's
// loader; one it refuses is a refusal named after the library, and a dry
// run or a caller without a loader only counts them.
BOOST_AUTO_TEST_CASE(function_libraries_go_to_the_loader) {
    const auto path = fs::temp_directory_path() / "kythira-import-functions.rdb";
    {
        rdb_file_sink out(path.string());
        redis_rdb_export_writer w(out, *redis_rdb_export_format("11"), {});
        w.library("#!lua name=good\nredis.register_function('f', function() return 1 end)");
        w.library("#!lua name=bad\nnot lua");
        w.select_db(0);
        rdb_value v;
        v._kind = rdb_value_kind::string;
        v._string = "v";
        BOOST_REQUIRE(!w.add("k", v, 0));
        w.finish();
    }
    std::vector<std::string> loaded;
    redis_rdb_import_options opt;
    opt._load_library = [&](const std::string& code) -> std::optional<std::string> {
        if (code.find("not lua") != std::string::npos) {
            return std::string("ERR Error compiling function");
        }
        loaded.push_back(code);
        return std::nullopt;
    };
    sm_sink sink;
    auto r = import_file(path, sink, opt);
    BOOST_TEST(r._error.empty(), r._error);
    BOOST_TEST(r._functions_loaded == 1U);
    BOOST_TEST(r._functions == 0U);
    BOOST_REQUIRE_EQUAL(loaded.size(), 1U);
    BOOST_TEST(loaded[0].starts_with("#!lua name=good"));
    BOOST_REQUIRE_EQUAL(r._refusals.size(), 1U);
    BOOST_TEST(r._refusals[0]._key == "(function library) bad");
    BOOST_TEST(r._counts._written == 1U);
    const auto counts = redis_rdb_import_counts(r._counts, 0, r._functions, 0, r._functions_loaded);
    BOOST_TEST(counts.at("functions-loaded") == 1U);

    // Without a loader, or in a dry run, they are counted and left.
    sm_sink plain;
    auto skipped = import_file(path, plain);
    BOOST_TEST(skipped._functions == 2U);
    BOOST_TEST(skipped._functions_loaded == 0U);
    loaded.clear();
    opt._dry_run = true;
    sm_sink dry;
    auto dry_run = import_file(path, dry, opt);
    BOOST_TEST(dry_run._functions == 2U);
    BOOST_TEST(loaded.empty());
    fs::remove(path);
}

BOOST_AUTO_TEST_CASE(an_import_stopped_at_any_checkpoint_resumes_to_the_same_end) {
    for (const auto* name : {"redis-8.4.rdb", "valkey-9.0.rdb"}) {
        BOOST_TEST_CONTEXT(name) {
            sm_sink whole;
            (void)import_file(k_dir / name, whole);
            std::vector<std::string> keys;
            for (const auto& k : listing(fs::path(k_dir / name).replace_extension(".keys"))) {
                keys.push_back(k.key);
            }
            for (int stop_at = 1; stop_at < 12; ++stop_at) {
                sm_sink sink;
                int seen = 0;
                std::uint64_t resume = 0;
                struct stop {};
                try {
                    (void)import_file(k_dir / name, sink, {}, 0, k_now,
                                      [&](const redis_key_writer_checkpoint& cp) {
                                          resume = cp._position;
                                          if (++seen == stop_at) {
                                              throw stop{};
                                          }
                                      });
                } catch (const stop&) {
                }
                const auto r = import_file(k_dir / name, sink, {}, resume);
                BOOST_TEST(r._error.empty(), r._error);
                for (const auto& k : keys) {
                    BOOST_TEST((stored(sink.sm, k) == stored(whole.sm, k)), k);
                }
            }
        }
    }
}

BOOST_AUTO_TEST_CASE(import_options_parse_like_redis_arguments) {
    auto ok = [](std::vector<std::string> a) {
        auto r = parse_redis_rdb_import(a);
        BOOST_TEST_REQUIRE(std::holds_alternative<redis_rdb_import_options>(r));
        return std::get<redis_rdb_import_options>(r);
    };
    auto err = [](std::vector<std::string> a) {
        auto r = parse_redis_rdb_import(a);
        BOOST_TEST_REQUIRE(std::holds_alternative<std::string>(r));
        return std::get<std::string>(r);
    };
    auto o = ok({"KYTHIRA.RDB", "IMPORT", "dump.rdb", "db", "3", "prefix",
                 "a:", "b:", "on-conflict", "SKIP", "dryrun", "STRICT", "wait"});
    BOOST_TEST(o._source == "dump.rdb");
    BOOST_TEST(*o._db == 3);
    BOOST_TEST(o._prefix->second == "b:");
    BOOST_TEST((o._on_conflict == redis_on_conflict::skip));
    BOOST_TEST((o._dry_run && o._strict && o._wait));
    BOOST_TEST(!ok({"KYTHIRA.RDB", "IMPORT", "x", "DB", "ALL"})._db.has_value());
    BOOST_TEST(err({"KYTHIRA.RDB", "IMPORT"}).starts_with("ERR wrong number"));
    BOOST_TEST(err({"KYTHIRA.RDB", "IMPORT", "x", "DB", "-1"}) ==
               "ERR DB must be a database number or ALL");
    BOOST_TEST(err({"KYTHIRA.RDB", "IMPORT", "x", "ON-CONFLICT", "maybe"}) ==
               "ERR ON-CONFLICT must be replace, skip or fail");
    BOOST_TEST(err({"KYTHIRA.RDB", "IMPORT", "x", "PREFIX", "a"}) == "ERR syntax error");
    BOOST_TEST(err({"KYTHIRA.RDB", "IMPORT", "x", "BOGUS"}) == "ERR syntax error");
}
