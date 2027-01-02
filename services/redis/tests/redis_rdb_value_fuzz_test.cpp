// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

/// @file redis_rdb_value_fuzz_test.cpp
/// @brief Seeded mutations of real `DUMP` payloads through the value codec
///        (.kiro/specs/redis-general-data-types/ task 43; Requirement 44.1;
///        design "Testing strategy": every parser of untrusted input is
///        fuzzed).
///
/// `RESTORE` hands the codec bytes from any client, so it must never read
/// out of bounds, allocate from a length it was given, or fail any way but
/// `rdb_error`. The seeds are every `DUMP` in `golden/rdb/*.keys` (each
/// encoding Redis 7.2-8.4 and Valkey 7.2-9.0 write, and Kythira's own)
/// and in `golden/rdb/streams.dumps` (every stream node shape).
/// Each mutation flips a bit, sets a byte, cuts the payload, inserts random
/// bytes, duplicates a range or splices bytes from another seed; the
/// footer is recomputed for half of them so the mutation reaches the value
/// decoder instead of stopping at the checksum. For every input:
///
/// - `rdb_restore_value` returns a value or throws `rdb_error`; the
///   sanitizer legs run this test, so nothing reads or writes out of
///   bounds;
/// - a value that decodes encodes at the same format and decodes back
///   equal, unless the format cannot express it (refused as
///   `unsupported_type` or `unsupported_version`).
///
/// KYTHIRA_RDB_FUZZ_ITERATIONS overrides the count (default 20000).

#define BOOST_TEST_MODULE redis_rdb_value_fuzz_test
#include <boost/test/unit_test.hpp>

#include <kythira/redis/redis_rdb.hpp>

#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <random>
#include <sstream>
#include <string>
#include <vector>

#ifndef KYTHIRA_REDIS_RDB_GOLDEN_DIR
#error "KYTHIRA_REDIS_RDB_GOLDEN_DIR must name services/redis/tests/golden/rdb"
#endif

namespace {

using namespace kythira;

auto iterations() -> int {
    if (const char* v = std::getenv("KYTHIRA_RDB_FUZZ_ITERATIONS")) {
        return std::atoi(v);
    }
    return 20000;
}

auto unhex(std::string_view h) -> std::string {
    std::string out;
    for (std::size_t i = 0; i + 1 < h.size(); i += 2) {
        out.push_back(static_cast<char>(std::stoi(std::string(h.substr(i, 2)), nullptr, 16)));
    }
    return out;
}

auto seeds() -> std::vector<std::string> {
    std::vector<std::string> out;
    for (const auto& e : std::filesystem::directory_iterator(KYTHIRA_REDIS_RDB_GOLDEN_DIR)) {
        if (e.path().filename() == "streams.dumps") {
            // `<key> <deleted> <DUMP hex>` (task 39c).
            std::ifstream in(e.path());
            std::string name;
            std::string deleted;
            std::string dump;
            while (in >> name >> deleted >> dump) {
                out.push_back(unhex(dump));
            }
            continue;
        }
        if (e.path().extension() != ".keys") {
            continue;
        }
        std::ifstream in(e.path());
        std::string line;
        while (std::getline(in, line)) {
            std::istringstream f(line);
            std::string db;
            std::string key;
            std::string exp;
            std::string dump;
            if (f >> db >> key >> exp >> dump) {
                out.push_back(unhex(dump));
            }
        }
    }
    return out;
}

/// Recompute a DUMP's CRC64 so a mutation reaches the decoder.
auto refooter(std::string d) -> std::string {
    if (d.size() < 11) {
        return d;
    }
    const std::size_t at = d.size() - 8;
    const std::uint64_t crc = rdb_crc64(0, std::string_view(d).substr(0, at));
    for (int i = 0; i < 8; ++i) {
        d[at + static_cast<std::size_t>(i)] =
            static_cast<char>((crc >> (8U * static_cast<unsigned>(i))) & 0xffU);
    }
    return d;
}

}  // namespace

BOOST_AUTO_TEST_CASE(mutated_dumps_restore_or_fail_cleanly) {
    const auto pool = seeds();
    BOOST_REQUIRE(pool.size() > 100U);
    std::mt19937_64 rng(20261130);
    const auto pick = [&](std::size_t n) {
        return n == 0 ? std::size_t{0} : static_cast<std::size_t>(rng() % n);
    };
    const int n = iterations();
    int decoded = 0;
    for (int i = 0; i < n; ++i) {
        std::string d = pool[pick(pool.size())];
        const int mutations = 1 + static_cast<int>(pick(3));
        for (int m = 0; m < mutations && !d.empty(); ++m) {
            switch (pick(6)) {
                case 0: {
                    auto& c = d[pick(d.size())];
                    c = static_cast<char>(static_cast<unsigned char>(c) ^ (1U << pick(8)));
                } break;
                case 1:
                    d[pick(d.size())] = static_cast<char>(rng());
                    break;
                case 2:
                    d.resize(pick(d.size()));
                    break;
                case 3: {
                    std::string ins(1 + pick(8), '\0');
                    for (auto& ch : ins) {
                        ch = static_cast<char>(rng());
                    }
                    d.insert(pick(d.size()), ins);
                    break;
                }
                case 4: {
                    const auto from = pick(d.size());
                    const auto len = pick(std::min<std::size_t>(64, d.size() - from));
                    d.insert(pick(d.size()), d.substr(from, len));
                    break;
                }
                default: {
                    const auto& other = pool[pick(pool.size())];
                    const auto from = pick(other.size());
                    d.replace(pick(d.size()), pick(16), other.substr(from, pick(32)));
                    break;
                }
            }
        }
        if (rng() % 2 == 0) {
            d = refooter(std::move(d));
        }
        try {
            const auto parts = rdb_dump_unwrap(d);
            const auto v = rdb_decode_value(parts._format, parts._type, parts._payload);
            ++decoded;
            try {
                const auto again = rdb_encode_value(v, parts._format);
                BOOST_TEST((rdb_decode_value(parts._format, again._type, again._payload) == v));
            } catch (const rdb_error& e) {
                BOOST_TEST((e.kind() == rdb_error_kind::unsupported_type ||
                            e.kind() == rdb_error_kind::unsupported_version),
                           e.what());
            }
        } catch (const rdb_error&) {
            // Refused cleanly.
        }
    }
    // Some mutations keep the structure (a changed byte inside a string).
    BOOST_TEST(decoded > 0);
}

BOOST_AUTO_TEST_CASE(random_blobs_never_overrun_the_blob_parsers) {
    std::mt19937_64 rng(43);
    const int n = iterations();
    for (int i = 0; i < n; ++i) {
        std::string b(static_cast<std::size_t>(rng() % 64), '\0');
        for (auto& ch : b) {
            ch = static_cast<char>(rng());
        }
        // Make the declared length right half the time so parsing goes deep.
        if (b.size() >= 4 && rng() % 2 == 0) {
            for (int k = 0; k < 4; ++k) {
                b[static_cast<std::size_t>(k)] =
                    static_cast<char>((b.size() >> (8U * static_cast<unsigned>(k))) & 0xffU);
            }
        }
        for (const auto parse :
             {+[](std::string_view s) { (void)rdb_value_detail::listpack_entries(s); },
              +[](std::string_view s) { (void)rdb_value_detail::ziplist_entries(s); },
              +[](std::string_view s) { (void)rdb_value_detail::intset_members(s); },
              +[](std::string_view s) { (void)rdb_value_detail::zipmap_fields(s); }}) {
            try {
                parse(b);
            } catch (const rdb_error&) {
            }
        }
    }
}
