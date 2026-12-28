// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Task 27b (.kiro/specs/khold-block-service/ Requirement 17.1, design
// "Phase 2: snapshots", "Upload"): seeded mutations of column part objects,
// which khold reads back from the object store as untrusted input. Every
// mutated part is refused or decodes to a part that encodes back to the
// same bytes, so no byte outside the codec's fields carries meaning,
// without reading out of bounds (the sanitizer legs run this test); random
// geometries build parts that round-trip. KYTHIRA_KHOLD_FUZZ_ITERATIONS
// overrides the count.

#define BOOST_TEST_MODULE khold_snapshot_geometry_fuzz_test

#include <boost/test/unit_test.hpp>

#include <kythira/khold/snapshot_geometry.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <random>
#include <span>
#include <vector>

namespace kh = kythira::khold;

namespace {

constexpr std::uint64_t fuzz_seed = 0x4B48504152;

auto iterations() -> int {
    constexpr int default_iterations = 4000;
    if (const char* v = std::getenv("KYTHIRA_KHOLD_FUZZ_ITERATIONS")) {
        return std::atoi(v);
    }
    return default_iterations;
}

// A random valid geometry, kept small so the chunk tables stay short.
auto random_geometry(std::mt19937_64& rng) -> kh::SnapshotGeometry {
    const auto block_size = (rng() % 2 == 0) ? std::uint32_t{512} : std::uint32_t{4096};
    const auto su_shift = static_cast<std::uint8_t>(16 + (rng() % 7));  // 64 KiB..4 MiB
    const auto chunk_shift = static_cast<std::uint8_t>(16 + (rng() % (su_shift - 15U)));
    const auto width = static_cast<std::uint16_t>(1 + (rng() % 64));
    const auto chunk_blocks = (std::uint64_t{1} << chunk_shift) / block_size;
    const auto capacity = 1 + (rng() % (chunk_blocks * 200));
    return kh::SnapshotGeometry::make(capacity, block_size, std::uint32_t{1} << su_shift, width,
                                      chunk_shift)
        .value();
}

auto random_part(std::mt19937_64& rng) -> kh::ColumnPart {
    const auto g = random_geometry(rng);
    kh::ColumnPart p{g,
                     static_cast<std::uint16_t>(rng() % g.width),
                     1 + (rng() % 1000),
                     1 + (rng() % 1000),
                     1 + (rng() % 1000),
                     {}};
    p.chunks.resize(g.column_chunks(p.group));
    for (auto& d : p.chunks) {
        if (rng() % 4 != 0) {  // a quarter are holes
            for (auto& b : d) {
                b = static_cast<std::byte>(rng());
            }
        }
    }
    return p;
}

// One random mutation: flip bits, set bytes, cut or extend, or rewrite a
// header field with a nearby value (so the field checks, not just the
// magic, see the bytes).
auto mutate(std::vector<std::byte> b, std::mt19937_64& rng) -> std::vector<std::byte> {
    switch (rng() % 4) {
        case 0: {
            const auto flips = 1 + (rng() % 4);
            for (std::uint64_t i = 0; i < flips && !b.empty(); ++i) {
                auto& at = b[rng() % b.size()];
                at ^= static_cast<std::byte>(1U << (rng() % 8));
            }
            break;
        }
        case 1:
            if (!b.empty()) {
                b[rng() % std::min<std::size_t>(b.size(), kh::part_format::header_size)] =
                    static_cast<std::byte>(rng());
            }
            break;
        case 2:
            b.resize(rng() % (b.size() + 40));
            break;
        default: {
            const auto at = rng() % kh::part_format::header_size;
            if (at < b.size()) {
                const auto delta = static_cast<std::uint8_t>((rng() % 5) - 2);
                b[at] = static_cast<std::byte>(static_cast<std::uint8_t>(b[at]) + delta);
            }
            break;
        }
    }
    return b;
}

}  // namespace

BOOST_AUTO_TEST_CASE(random_geometries_round_trip) {
    std::mt19937_64 rng{fuzz_seed};
    for (int i = 0; i < iterations() / 4; ++i) {
        const auto p = random_part(rng);
        const auto bytes = kh::encode_part(p).value();
        BOOST_TEST_REQUIRE((kh::decode_part(bytes).value() == p));
    }
}

BOOST_AUTO_TEST_CASE(mutated_parts_are_refused_or_canonical) {
    std::mt19937_64 rng{fuzz_seed + 1};
    int refused = 0;
    for (int i = 0; i < iterations(); ++i) {
        const auto good = kh::encode_part(random_part(rng)).value();
        const auto bad = mutate(good, rng);
        const auto decoded = kh::decode_part(bad);
        if (!decoded) {
            ++refused;
            continue;
        }
        // Accepted: it must be exactly what the encoder writes for it.
        const auto again = kh::encode_part(*decoded);
        BOOST_TEST_REQUIRE(again.has_value());
        BOOST_TEST_REQUIRE(std::ranges::equal(*again, bad));
        BOOST_TEST_REQUIRE(decoded->chunks.size() ==
                           decoded->geometry.column_chunks(decoded->group));
    }
    // Most mutations must hit a check, or the test is not exercising them.
    BOOST_TEST(refused > iterations() / 4);
}

BOOST_AUTO_TEST_CASE(random_bytes_never_crash_the_decoder) {
    std::mt19937_64 rng{fuzz_seed + 2};
    for (int i = 0; i < iterations(); ++i) {
        std::vector<std::byte> b(rng() % 200);
        for (auto& x : b) {
            x = static_cast<std::byte>(rng());
        }
        if (i % 2 == 0 && b.size() >= kh::part_format::magic.size()) {
            std::ranges::copy(kh::part_format::magic, b.begin());
        }
        const auto decoded = kh::decode_part(b);
        if (decoded) {
            BOOST_TEST_REQUIRE(std::ranges::equal(kh::encode_part(*decoded).value(), b));
        }
    }
}
