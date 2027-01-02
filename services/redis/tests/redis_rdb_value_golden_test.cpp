// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

/// @file redis_rdb_value_golden_test.cpp
/// @brief The RDB value codec against values the real servers serialized
///        (.kiro/specs/redis-general-data-types/ task 43, Requirement 44.1).
///
/// `golden/rdb/<server>.keys` holds the `DUMP` reply of every key that
/// `generate_rdb_goldens.py` wrote into Redis 7.2, 7.4, 8.0, 8.2, 8.4 and
/// Valkey 7.2, 8.0, 8.1, 9.0. For each server:
///
/// - every `DUMP` unwraps (CRC64, version naming the server's format) and
///   every string, list, set, hash and sorted set decodes to exactly what the generator
///   wrote, field expirations included (Redis 7.4+ types 24/25, Valkey 9
///   type 22); the keys built from the generator's seeded random words
///   decode to the same value on every server;
/// - `st:empty` decodes to the stream XDEL emptied and `st` to its
///   entries and consumer groups (task 40); module values are refused as
///   `unsupported_type`, naming the type;
/// - every decoded value encodes at the server's format and decodes back
///   equal, and the encoding is pinned in `kythira-<server>.keys` (same
///   line format, Kythira's `DUMP` replies). `generate_rdb_goldens.py
///   --restore-check kythira-<server>.keys <server>` RESTOREs each of those
///   in the real server next to the server's own `DUMP` and compares type,
///   `OBJECT ENCODING`, contents and field expirations, so a change to the
///   encoder's output needs a new restore check. Set
///   KYTHIRA_RDB_WRITE_GOLDENS=1 to rewrite them;
/// - every key of every golden file (the servers' `dump.rdb`, the writer's
///   files and the ElastiCache/MemoryDB backups in `aws/`) that the file
///   reader yields decodes or is refused by type, never anything else.

#define BOOST_TEST_MODULE redis_rdb_value_golden_test
#include <boost/test/unit_test.hpp>

#include <kythira/redis/redis_rdb.hpp>
#include <kythira/redis/redis_rdb_file.hpp>

#include <algorithm>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <limits>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

#ifndef KYTHIRA_REDIS_RDB_GOLDEN_DIR
#error "KYTHIRA_REDIS_RDB_GOLDEN_DIR must name services/redis/tests/golden/rdb"
#endif

namespace {

using namespace kythira;

const std::string golden_dir = KYTHIRA_REDIS_RDB_GOLDEN_DIR;

const std::vector<std::string> server_names = {
    "redis-7.2",  "redis-7.4",  "redis-8.0",  "redis-8.2",  "redis-8.4",
    "valkey-7.2", "valkey-8.0", "valkey-8.1", "valkey-9.0",
};

auto read_file(const std::string& path) -> std::string {
    std::ifstream in(path, std::ios::binary);
    BOOST_REQUIRE_MESSAGE(in, "cannot open " << path);
    std::ostringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

auto unhex(std::string_view h) -> std::string {
    std::string out;
    out.reserve(h.size() / 2);
    for (std::size_t i = 0; i + 1 < h.size(); i += 2) {
        out.push_back(static_cast<char>(std::stoi(std::string(h.substr(i, 2)), nullptr, 16)));
    }
    return out;
}

auto hex(std::string_view s) -> std::string {
    static constexpr char digits[] = "0123456789abcdef";
    std::string out;
    out.reserve(s.size() * 2);
    for (const char ch : s) {
        const auto b = static_cast<std::uint8_t>(ch);
        out.push_back(digits[b >> 4U]);
        out.push_back(digits[b & 15U]);
    }
    return out;
}

struct listed_key {
    std::uint64_t _db = 0;
    std::string _key;
    std::int64_t _pexpiretime = -1;
    std::string _dump;
};

auto read_listing(const std::string& path) -> std::vector<listed_key> {
    std::vector<listed_key> out;
    std::istringstream in(read_file(path));
    std::string line;
    while (std::getline(in, line)) {
        if (line.empty()) {
            continue;
        }
        std::istringstream f(line);
        listed_key k;
        std::string key_hex;
        std::string dump_hex;
        f >> k._db >> key_hex >> k._pexpiretime >> dump_hex;
        k._key = unhex(key_hex);
        k._dump = unhex(dump_hex);
        out.push_back(std::move(k));
    }
    return out;
}

auto sorted(std::vector<std::string> v) -> std::vector<std::string> {
    std::ranges::sort(v);
    return v;
}

auto field_map(const rdb_value& v) -> std::map<std::string, std::pair<std::string, std::int64_t>> {
    std::map<std::string, std::pair<std::string, std::int64_t>> out;
    for (const auto& f : v._fields) {
        out[f._field] = {f._value, f._expire_ms};
    }
    return out;
}

/// Kinds the generator's keys hold, by name prefix; `nullopt`: refused.
auto expected_kind(std::string_view key) -> std::optional<rdb_value_kind> {
    if (key == "st" || key == "st:empty") {
        return rdb_value_kind::stream;
    }
    // Redis 8's JSON documents (task 49); the other modules' values stay
    // refused.
    if (key == "m:json") {
        return rdb_value_kind::json;
    }
    if (key.starts_with("m:")) {
        return std::nullopt;
    }
    if (key.starts_with("z:")) {
        return rdb_value_kind::zset;
    }
    if (key.starts_with("l:") || key == "db1:list") {
        return rdb_value_kind::list;
    }
    if (key.starts_with("set:")) {
        return rdb_value_kind::set;
    }
    if (key.starts_with("h:") || key.starts_with("hx:") || key == "db9:hash") {
        return rdb_value_kind::hash;
    }
    return rdb_value_kind::string;
}

auto canonical(rdb_value v) -> rdb_value;

/// `canonical(v)` with every consumer-group time zeroed: each server's
/// clock stamps its own delivery, seen and active times.
auto timeless(rdb_value v) -> rdb_value {
    for (auto& [name, g] : v._stream._groups) {
        for (auto& [id, nack] : g._pel) {
            nack._delivery_time = 0;
        }
        for (auto& [consumer, k] : g._consumers) {
            k = redis_stream_consumer{};
        }
    }
    return canonical(std::move(v));
}

/// The value with set members and hash fields in byte order, so values
/// from servers that store them in different orders compare equal.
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

/// The generator's deterministic values (generate_rdb_goldens.py populate).
void check_known_value(const std::string& key, const rdb_value& v) {
    const std::map<std::string, std::string> strings = {
        {"s:int8", "-7"},
        {"s:int16", "1234"},
        {"s:int32", "-2000000000"},
        {"s:int64", "9000000000000000000"},
        {"s:short", "hello"},
        {"s:binary", std::string("\x00\xff\r\n\x80key", 8)},
        {"s:empty", ""},
        {std::string("\xc3\xa9\x00k", 4), "binary key"},
        {"s:expire", "v"},
        {"s:expire2", std::string(40, 'w')},
        {"db1:key", "one"},
        {"db1:expire", "e"},
    };
    if (const auto it = strings.find(key); it != strings.end()) {
        BOOST_TEST(v._string == it->second);
    }
    if (key == "m:json") {
        BOOST_TEST(v._string == R"({"a":[1,2,{"b":"c"}],"n":null})");
    }
    if (key == "z:small") {
        BOOST_TEST((canonical(v)._scored == std::vector<rdb_zset_member>{
                                                {"three", -3},
                                                {"one", 1},
                                                {"two", 2.5},
                                                {"top", std::numeric_limits<double>::infinity()}}));
    }
    if (key == "z:big") {
        const auto c = canonical(v);
        BOOST_TEST_REQUIRE(c._scored.size() == 200U);
        for (std::size_t i = 0; i < c._scored.size(); ++i) {
            BOOST_TEST(c._scored[i]._member == "zm" + std::to_string(i));
            BOOST_TEST(c._scored[i]._score == static_cast<double>(i) * 1.25);
        }
    }
    if (key == "st") {
        // 50 entries less one deleted; g1 read 7 entries (alice 5, bob 2)
        // and acknowledged alice's second; g2 starts at the end. g1's
        // entries-read is unknown: its reads crossed the deleted entry.
        const auto& st = v._stream;
        BOOST_TEST(st._entries.size() == 49U);
        BOOST_TEST((st._last_id == redis_stream_id{1700000000049, 0}));
        BOOST_TEST((st._max_deleted_id == redis_stream_id{1700000000003, 0}));
        BOOST_TEST(st._entries_added == 50U);
        BOOST_TEST_REQUIRE(st._groups.size() == 2U);
        const auto& g1 = st._groups.at("g1");
        BOOST_TEST((g1._last_id == redis_stream_id{1700000000007, 0}));
        BOOST_TEST(g1._entries_read == redis_stream_group::k_invalid_entries_read);
        BOOST_TEST(g1._consumers.size() == 2U);
        BOOST_TEST(g1.pending_of("alice") == 4U);
        BOOST_TEST(g1.pending_of("bob") == 2U);
        BOOST_TEST(!g1._pel.contains(redis_stream_id{1700000000001, 0}));
        for (const auto& [id, nack] : g1._pel) {
            BOOST_TEST(nack._delivery_count == 1U);
        }
        const auto& g2 = st._groups.at("g2");
        BOOST_TEST((g2._last_id == st._last_id));
        BOOST_TEST(g2._pel.empty());
        BOOST_TEST(g2._consumers.empty());
    }
    if (key == "st:empty") {
        // XADD 1-1 then XDEL 1-1: no entries, but the stream remembers them.
        rdb_stream want;
        want._last_id = {1, 1};
        want._max_deleted_id = {1, 1};
        want._entries_added = 1;
        BOOST_TEST((v._stream == want));
    }
    if (key == "s:lzf") {
        std::string want;
        for (int i = 0; i < 300; ++i) {
            want += "abcabcabc";
        }
        BOOST_TEST(v._string == want);
    }
    if (key == "s:random") {
        BOOST_TEST(v._string.size() == 300U);
    }
    if (key == "l:small") {
        BOOST_TEST((v._elements == std::vector<std::string>{"a", "1", "-5", "bb"}));
    }
    if (key == "l:plain") {
        BOOST_TEST((v._elements == std::vector<std::string>{"x", std::string(20000, 'P'), "y"}));
    }
    if (key == "db1:list") {
        BOOST_TEST((v._elements == std::vector<std::string>{"x"}));
    }
    if (key == "l:big") {
        BOOST_REQUIRE_EQUAL(v._elements.size(), 3000U);
        for (std::size_t j = 0; j < v._elements.size(); ++j) {
            const std::string prefix = "item-" + std::to_string(j) + "-";
            BOOST_TEST(v._elements[j].starts_with(prefix));
            BOOST_TEST(v._elements[j].size() == prefix.size() + 4);
        }
    }
    if (key == "set:int") {
        BOOST_TEST((sorted(v._elements) == sorted({"1", "2", "3", "-100", "70000", "5000000000"})));
    }
    if (key == "set:small") {
        BOOST_TEST((sorted(v._elements) == std::vector<std::string>{"a", "b", "c"}));
    }
    if (key == "set:big") {
        std::vector<std::string> want;
        for (int i = 0; i < 300; ++i) {
            want.push_back("m" + std::to_string(i));
        }
        BOOST_TEST((sorted(v._elements) == sorted(want)));
    }
    using fields = std::map<std::string, std::pair<std::string, std::int64_t>>;
    if (key == "h:small") {
        BOOST_TEST((field_map(v) == fields{{"f1", {"v1", 0}}, {"f2", {"2", 0}}, {"f3", {"", 0}}}));
    }
    if (key == "db9:hash") {
        BOOST_TEST((field_map(v) == fields{{"f", {"v", 0}}}));
    }
    if (key == "h:big") {
        const auto m = field_map(v);
        BOOST_REQUIRE_EQUAL(m.size(), 200U);
        for (int i = 0; i < 200; ++i) {
            const auto it = m.find("field" + std::to_string(i));
            BOOST_REQUIRE(it != m.end());
            BOOST_TEST(it->second.first.starts_with("value" + std::to_string(i) + "-"));
            BOOST_TEST(it->second.second == 0);
        }
    }
    if (key == "h:huge" || key == "hx:huge") {
        const auto m = field_map(v);
        BOOST_REQUIRE_EQUAL(m.size(), 600U);
        for (int i = 0; i < 600; ++i) {
            const auto it = m.find("hf" + std::to_string(i));
            BOOST_REQUIRE(it != m.end());
            BOOST_TEST(it->second.first == std::to_string(i));
            const bool expires = key == "hx:huge" && (i == 7 || i == 500);
            BOOST_TEST(it->second.second == (expires ? 4102444801500 : 0));
        }
    }
    if (key == "hx:small") {
        BOOST_TEST(
            (field_map(v) ==
             fields{{"a", {"1", 4102444800500}}, {"b", {"2", 0}}, {"c", {"3", 4102444800500}}}));
    }
    if (key == "hx:big") {
        const auto m = field_map(v);
        BOOST_REQUIRE_EQUAL(m.size(), 200U);
        for (int i = 0; i < 200; ++i) {
            const auto it = m.find("xf" + std::to_string(i));
            BOOST_REQUIRE(it != m.end());
            BOOST_TEST(it->second.first == "xv" + std::to_string(i));
            const bool expires = i == 1 || i == 50 || i == 199;
            BOOST_TEST(it->second.second == (expires ? 4102444801000 : 0));
        }
    }
}

}  // namespace

BOOST_AUTO_TEST_CASE(every_server_dump_decodes_to_the_generated_values) {
    std::map<std::string, rdb_value> first_seen;
    for (const auto& name : server_names) {
        BOOST_TEST_CONTEXT(name) {
            const auto format = rdb_find_target(name).value();
            std::size_t decoded = 0;
            for (const auto& k : read_listing(golden_dir + "/" + name + ".keys")) {
                BOOST_TEST_CONTEXT("key " << k._key) {
                    const auto parts = rdb_dump_unwrap(k._dump);
                    BOOST_TEST((parts._format == format));
                    const auto kind = expected_kind(k._key);
                    if (!kind) {
                        try {
                            (void)rdb_decode_value(parts._format, parts._type, parts._payload);
                            BOOST_ERROR("a type Kythira does not hold decoded");
                        } catch (const rdb_error& e) {
                            BOOST_TEST((e.kind() == rdb_error_kind::unsupported_type));
                            BOOST_TEST(std::string(e.what()).find(std::string(rdb_type_name(
                                           format, parts._type))) != std::string::npos);
                        }
                        continue;
                    }
                    const auto v = rdb_decode_value(parts._format, parts._type, parts._payload);
                    BOOST_TEST((v._kind == *kind));
                    check_known_value(k._key, v);
                    BOOST_TEST((rdb_restore_value(k._dump) == v));
                    ++decoded;
                    // Same seed, same value on every server, but for the
                    // times each server's clock gave its consumer groups.
                    const auto [it, fresh] = first_seen.try_emplace(k._key, timeless(v));
                    if (!fresh) {
                        BOOST_TEST((it->second == timeless(v)));
                    }
                }
            }
            // 29 keys of the six kinds everywhere, plus hx:* where the server
            // has field expiry and m:json where it has JSON (Redis 8).
            const bool field_ttls = name.starts_with("redis-7.4") || name.starts_with("redis-8") ||
                                    name == "valkey-9.0";
            const bool json = name.starts_with("redis-8");
            BOOST_TEST(decoded == (field_ttls ? 32U : 29U) + (json ? 1U : 0U));
        }
    }
}

BOOST_AUTO_TEST_CASE(every_decoded_value_encodes_back_and_is_pinned) {
    const bool rewrite = std::getenv("KYTHIRA_RDB_WRITE_GOLDENS") != nullptr;
    for (const auto& name : server_names) {
        BOOST_TEST_CONTEXT(name) {
            const auto format = rdb_find_target(name).value();
            std::ostringstream pinned;
            for (const auto& k : read_listing(golden_dir + "/" + name + ".keys")) {
                if (!expected_kind(k._key)) {
                    continue;
                }
                BOOST_TEST_CONTEXT("key " << k._key) {
                    const auto v = rdb_restore_value(k._dump);
                    const std::string ours = rdb_dump_value(v, format);
                    const auto back = rdb_dump_unwrap(ours);
                    BOOST_TEST((back._format == format));
                    BOOST_TEST(rdb_type_known(format, back._type));
                    BOOST_TEST((rdb_decode_value(back._format, back._type, back._payload) == v));
                    // A value Kythira serializes from its own byte-ordered view
                    // round trips too.
                    const auto c = canonical(v);
                    BOOST_TEST((canonical(rdb_restore_value(rdb_dump_value(c, format))) == c));
                    pinned << k._db << ' ' << hex(k._key) << ' ' << k._pexpiretime << ' '
                           << hex(ours) << '\n';
                }
            }
            const std::string path = golden_dir + "/kythira-" + name + ".keys";
            if (rewrite) {
                std::ofstream(path, std::ios::binary) << pinned.str();
            }
            BOOST_TEST((pinned.str() == read_file(path)), "encoder output differs from " << path);
        }
    }
}

// streams.dumps (generate_rdb_goldens.py --streams): every server writes
// these payloads alike, with rdbcompression off. Kythira's encoder must
// write the same bytes for every stream without deleted entries (Redis
// keeps those as tombstones, Kythira does not), and every stream must
// decode, encode at each format and decode back to itself.
BOOST_AUTO_TEST_CASE(streams_encode_as_every_server_does) {
    std::istringstream in(read_file(golden_dir + "/streams.dumps"));
    std::string line;
    std::size_t checked = 0;
    std::size_t same_bytes = 0;
    while (std::getline(in, line)) {
        if (line.empty()) {
            continue;
        }
        std::istringstream f(line);
        std::string name;
        int deleted = 0;
        std::string dump_hex;
        f >> name >> deleted >> dump_hex;
        BOOST_TEST_CONTEXT("stream " << name) {
            const std::string dump = unhex(dump_hex);
            const auto parts = rdb_dump_unwrap(dump);
            const auto v = rdb_decode_value(parts._format, parts._type, parts._payload);
            BOOST_TEST((v._kind == rdb_value_kind::stream));
            rdb_encode_options plain;
            plain._compress = false;
            const auto ours = rdb_encode_value(v, parts._format, plain);
            if (deleted == 0) {
                BOOST_TEST(ours._type == parts._type);
                BOOST_TEST(hex(ours._payload) == hex(parts._payload));
                ++same_bytes;
            }
            for (const auto format : {rdb_format{rdb_magic::redis, 10}, parts._format,
                                      rdb_format{rdb_magic::valkey, rdb_valkey_version}}) {
                const std::string again = rdb_dump_value(v, format);
                const auto back = rdb_dump_unwrap(again);
                BOOST_TEST(back._type == (format._version == 10 ? rdb_type::stream_listpacks_2
                                                                : rdb_type::stream_listpacks_3));
                BOOST_TEST((rdb_decode_value(back._format, back._type, back._payload) == v));
            }
            ++checked;
        }
    }
    BOOST_TEST(checked == 21U);
    BOOST_TEST(same_bytes >= 10U);
}

BOOST_AUTO_TEST_CASE(every_key_in_every_golden_file_decodes_or_is_refused_by_type) {
    std::size_t files = 0;
    for (const auto& e : std::filesystem::recursive_directory_iterator(golden_dir)) {
        if (e.path().extension() != ".rdb") {
            continue;
        }
        BOOST_TEST_CONTEXT(e.path().filename().string()) {
            ++files;
            const std::string bytes = read_file(e.path().string());
            rdb_memory_source src(bytes);
            rdb_reader r(src);
            std::size_t keys = 0;
            while (auto rec = r.next()) {
                const auto* k = std::get_if<rdb_key>(&*rec);
                if (k == nullptr) {
                    continue;
                }
                ++keys;
                BOOST_TEST_CONTEXT("key " << k->_key) {
                    try {
                        const auto v = rdb_decode_value(r.format(), k->_type, k->_payload);
                        BOOST_TEST((rdb_restore_value(rdb_dump_value(v, r.format())) == v));
                    } catch (const rdb_error& err) {
                        BOOST_TEST((err.kind() == rdb_error_kind::unsupported_type), err.what());
                    }
                }
            }
            BOOST_TEST(keys > 0U);
        }
    }
    // Nine servers, nine writer files, four cloud backups.
    BOOST_TEST(files >= 22U);
}
