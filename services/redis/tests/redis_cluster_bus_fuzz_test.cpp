// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

/// @file redis_cluster_bus_fuzz_test.cpp
/// @brief Seeded mutations of captured cluster bus frames through the
///        decoder and the stream reader
///        (.kiro/specs/redis-migration-tooling/ task 12).
///
/// The seeds are the frames real Redis and Valkey nodes sent each other
/// (`golden/cluster_bus/*/frames.bin`). Each mutation flips a bit, sets a
/// byte, rewrites a length or count field, cuts or extends the frame, or
/// splices bytes from another seed; the length field is usually patched to
/// match so the mutation reaches past the first check. For every input,
/// in every pinned dialect:
///
/// - the decoder returns a message or a `redis_bus_error`; nothing throws,
///   and the sanitizer legs run this test, so nothing reads out of bounds;
/// - a message that decodes re-encodes to bytes that decode to the same
///   message;
/// - the stream reader, fed the input in random pieces, never buffers more
///   than the frame limit and agrees with the decoder.
///
/// KYTHIRA_BUS_FUZZ_ITERATIONS overrides the count (default 20000).

#define BOOST_TEST_MODULE redis_cluster_bus_fuzz_test
#include <boost/test/unit_test.hpp>

#include <kythira/redis/redis_cluster_bus.hpp>

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <random>
#include <sstream>
#include <string>
#include <vector>

#ifndef KYTHIRA_REDIS_BUS_GOLDEN_DIR
#error "KYTHIRA_REDIS_BUS_GOLDEN_DIR must name services/redis/tests/golden/cluster_bus"
#endif

namespace {

using namespace kythira;

auto iterations() -> int {
    if (const char* v = std::getenv("KYTHIRA_BUS_FUZZ_ITERATIONS")) {
        return std::atoi(v);
    }
    return 20000;
}

auto seeds() -> std::vector<std::string> {
    std::vector<std::string> out;
    for (const auto& dir : std::filesystem::directory_iterator(KYTHIRA_REDIS_BUS_GOLDEN_DIR)) {
        const auto path = dir.path() / "frames.bin";
        if (!std::filesystem::exists(path)) {
            continue;
        }
        std::ifstream in(path, std::ios::binary);
        std::ostringstream s;
        s << in.rdbuf();
        const std::string all = s.str();
        std::string_view rest = all;
        while (rest.size() >= 8) {
            auto n = redis_bus_frame_length(rest);
            if (!n || !*n || **n > rest.size()) {
                break;
            }
            out.emplace_back(rest.substr(0, **n));
            rest.remove_prefix(**n);
        }
    }
    return out;
}

void set32(std::string& f, std::size_t at, std::uint32_t v) {
    if (at + 4 > f.size()) {
        return;
    }
    for (int i = 0; i < 4; ++i) {
        f[at + static_cast<std::size_t>(i)] = static_cast<char>((v >> (24U - 8U * i)) & 0xFFU);
    }
}

void set16(std::string& f, std::size_t at, std::uint16_t v) {
    if (at + 2 > f.size()) {
        return;
    }
    f[at] = static_cast<char>(v >> 8U);
    f[at + 1] = static_cast<char>(v & 0xFFU);
}

auto mutate(std::string f, const std::vector<std::string>& all, std::mt19937_64& rng)
    -> std::string {
    auto pick = [&](std::size_t n) { return n == 0 ? 0 : static_cast<std::size_t>(rng() % n); };
    const int rounds = 1 + static_cast<int>(rng() % 3);
    for (int r = 0; r < rounds; ++r) {
        switch (rng() % 9) {
            case 0:
                if (!f.empty()) {
                    auto& b = f[pick(f.size())];
                    b = static_cast<char>(static_cast<unsigned char>(b) ^ (1U << (rng() % 8)));
                }
                break;
            case 1:
                if (!f.empty()) {
                    f[pick(f.size())] = static_cast<char>(rng());
                }
                break;
            case 2:  // gossip count
                set16(f, 14, static_cast<std::uint16_t>(rng() % 8));
                break;
            case 3:  // extension count
                set16(f, 2214, static_cast<std::uint16_t>(rng() % 8));
                break;
            case 4: {  // an extension length or a publish length
                const std::size_t at = redis_bus_header_size + 8 * pick(64);
                set32(f, at, static_cast<std::uint32_t>(rng() % 4 == 0 ? rng() : rng() % 128));
                break;
            }
            case 5:
                f.resize(pick(f.size() + 1));
                break;
            case 6:
                f.append(pick(64), static_cast<char>(rng()));
                break;
            case 7: {
                const auto& other = all[pick(all.size())];
                const auto at = pick(f.size() + 1);
                const auto from = pick(other.size());
                f.replace(at, pick(64), other.substr(from, pick(256)));
                break;
            }
            default:  // message type, sometimes light
                set16(f, 12,
                      static_cast<std::uint16_t>((rng() % 13) | (rng() % 4 == 0 ? 0x8000 : 0)));
                break;
        }
    }
    if (rng() % 8 != 0) {
        set32(f, 4, static_cast<std::uint32_t>(f.size()));
    }
    return f;
}

}  // namespace

BOOST_AUTO_TEST_CASE(mutated_frames_never_escape_the_error_type) {
    const auto all = seeds();
    BOOST_REQUIRE_GE(all.size(), 100U);
    const std::vector<redis_bus_dialect> dialects{
        {redis_bus_flavour::redis, 7, 2},
        {redis_bus_flavour::redis, 8, 4},
        {redis_bus_flavour::valkey, 8, 1},
        {redis_bus_flavour::valkey, 9, 0},
    };
    std::mt19937_64 rng(0x6b797468697261ULL);
    const int n = iterations();
    int decoded = 0;
    for (int i = 0; i < n; ++i) {
        const auto input = mutate(all[rng() % all.size()], all, rng);
        const auto& dialect = dialects[rng() % dialects.size()];
        auto m = redis_bus_decode(input, dialect);
        if (m) {
            ++decoded;
            const auto again = redis_bus_encode(*m);
            auto back = redis_bus_decode(again, dialect);
            BOOST_REQUIRE_MESSAGE(back.has_value(),
                                  "re-encoded frame refused: " << (back ? "" : back.error()._what));
            BOOST_REQUIRE((*back == *m));
        }
        // The reader on the same bytes, in random pieces, with a small limit.
        constexpr std::uint32_t limit = 4096;
        redis_bus_reader reader(dialect, limit);
        std::size_t at = 0;
        bool stopped = false;
        int frames = 0;
        while (at < input.size() && !stopped) {
            const auto step = 1 + static_cast<std::size_t>(rng() % 700);
            reader.feed(std::string_view(input).substr(at, step));
            at += step;
            while (true) {
                auto r = reader.next();
                if (!r) {
                    stopped = true;
                    break;
                }
                if (!r->has_value()) {
                    break;
                }
                ++frames;
            }
            BOOST_REQUIRE_LE(reader.buffered(), limit + 700U);
        }
        if (m && input.size() <= limit) {
            BOOST_REQUIRE_EQUAL(frames, 1);
        }
    }
    BOOST_TEST_MESSAGE(decoded << " of " << n << " mutated frames decoded");
    BOOST_TEST(decoded > 0);
}
