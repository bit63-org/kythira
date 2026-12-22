// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Task 6 (.kiro/specs/khold-block-service/ Requirement 20.3): seeded
// mutations of the block store's meta header slot, the one structure the
// store decodes from disk. Every mutated slot is refused or decodes to a
// header inside the format's bounds that encodes back to the same bytes
// (so nothing but the CRC-covered fields carries meaning), without reading
// out of bounds (the sanitizer legs run this test). A store whose both
// slots are mutated opens as bad_meta or as a valid store, never crashes.
// KYTHIRA_KHOLD_FUZZ_ITERATIONS overrides the count.

#define BOOST_TEST_MODULE khold_block_store_fuzz_test

#include <boost/test/unit_test.hpp>

#include <kythira/khold/block_store.hpp>
#include <kythira/khold/file_layer.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <random>
#include <span>
#include <vector>

namespace kh = kythira::khold;
namespace fmt = kythira::khold::block_store_format;

namespace {

constexpr std::uint64_t fuzz_seed = 0x6B686F6C64;
constexpr std::uint64_t test_capacity = 1024;
constexpr std::uint32_t test_block = 4096;

auto iterations() -> int {
    constexpr int default_iterations = 4000;
    if (const char* v = std::getenv("KYTHIRA_KHOLD_FUZZ_ITERATIONS")) {
        return std::atoi(v);
    }
    return default_iterations;
}

auto seed_header() -> kh::BlockStoreHeader {
    constexpr std::uint64_t group = 77;
    constexpr std::uint64_t member = 5;
    constexpr std::uint64_t seq = 9;
    constexpr std::uint64_t mark = 4242;
    return {{group, member, test_capacity, test_block},
            seq,
            mark,
            {{3, 2}, {10, 1}, {500, 20}},
            {{4, 1}, {505, 3}}};
}

// One random mutation of the slot: flip bits, set bytes, or recompute the
// CRC after changing the fields (so the decoder's field checks, not just
// its CRC, see the bytes).
auto mutate(std::vector<std::byte>& slot, std::mt19937_64& rng) -> void {
    auto pick = [&](std::size_t n) {
        return std::uniform_int_distribution<std::size_t>(0, n - 1)(rng);
    };
    // Most changes land in the fixed fields and the first ranges.
    constexpr std::size_t hot = fmt::fixed_size + 8 * fmt::range_size;
    const auto mutations = 1 + pick(4);
    for (std::size_t i = 0; i < mutations; ++i) {
        const auto at = pick(4) == 0 ? pick(slot.size()) : pick(hot);
        switch (pick(3)) {
            case 0:
                slot[at] ^= static_cast<std::byte>(1U << pick(8));
                break;
            case 1:
                slot[at] = static_cast<std::byte>(rng());
                break;
            default:
                slot[at] = std::byte{0};
                break;
        }
    }
    if (pick(4) != 0) {
        const auto crc = ak::crc32c::of(std::span{slot}.first(fmt::slot_size - fmt::crc_size));
        for (std::size_t i = 0; i < fmt::crc_size; ++i) {
            slot[fmt::slot_size - fmt::crc_size + i] =
                static_cast<std::byte>((crc >> (8U * i)) & 0xFFU);
        }
    }
}

}  // namespace

BOOST_AUTO_TEST_CASE(header_round_trips, *boost::unit_test::timeout(30)) {
    const auto h = seed_header();
    const auto slot = fmt::encode_header(h);
    auto back = fmt::decode_header(slot);
    BOOST_REQUIRE(back.has_value());
    BOOST_CHECK(*back == h);
}

BOOST_AUTO_TEST_CASE(mutated_headers_are_refused_or_canonical, *boost::unit_test::timeout(120)) {
    std::mt19937_64 rng{fuzz_seed};
    const auto base = fmt::encode_header(seed_header());
    int decoded = 0;
    for (int i = 0; i < iterations(); ++i) {
        std::vector<std::byte> slot(base.begin(), base.end());
        mutate(slot, rng);
        auto h = fmt::decode_header(slot);
        if (!h) {
            continue;
        }
        ++decoded;
        BOOST_REQUIRE(fmt::block_shift(h->config.block_size).has_value());
        BOOST_REQUIRE(h->config.capacity_blocks > 0);
        BOOST_REQUIRE(h->config.capacity_blocks <= fmt::max_capacity_blocks);
        BOOST_REQUIRE(h->suspect.size() <= fmt::max_suspect);
        for (std::size_t r = 0; r < h->suspect.size(); ++r) {
            BOOST_REQUIRE(h->suspect[r].blocks > 0);
            BOOST_REQUIRE(h->suspect[r].end() <= h->config.capacity_blocks);
            if (r > 0) {
                BOOST_REQUIRE(h->suspect[r - 1].end() < h->suspect[r].lba);
            }
        }
        BOOST_REQUIRE(h->unreadable.size() <= fmt::max_unreadable);
        for (const auto& u : h->unreadable) {
            BOOST_REQUIRE(std::ranges::any_of(h->suspect, [&](const kh::BlockRange& x) {
                return x.lba <= u.lba && u.end() <= x.end();
            }));
        }
        const auto again = fmt::encode_header(*h);
        BOOST_REQUIRE(std::ranges::equal(again, slot));
    }
    BOOST_TEST_MESSAGE(decoded << " of " << iterations() << " mutated slots decoded");
}

BOOST_AUTO_TEST_CASE(stores_with_mutated_slots_open_or_refuse, *boost::unit_test::timeout(120)) {
    constexpr int store_iterations_divisor = 20;
    std::mt19937_64 rng{fuzz_seed + 1};
    for (int i = 0; i < iterations() / store_iterations_divisor; ++i) {
        kh::MemFileLayer files;
        BOOST_REQUIRE(files.make_dir("/d").has_value());
        {
            auto s = kh::BlockStore::create(files, "/d/s", {1, 1, test_capacity, test_block});
            BOOST_REQUIRE(s.has_value());
            (*s)->set_apply_mark(1);
            BOOST_REQUIRE((*s)->sync().has_value());
        }
        auto meta = files.open(std::filesystem::path{"/d/s/meta"}, false);
        BOOST_REQUIRE(meta.has_value());
        for (std::size_t slot_index = 0; slot_index < fmt::slot_count; ++slot_index) {
            std::vector<std::byte> slot(fmt::slot_size);
            BOOST_REQUIRE((*meta)->pread(slot_index * fmt::slot_size, slot).has_value());
            mutate(slot, rng);
            BOOST_REQUIRE((*meta)->pwrite(slot_index * fmt::slot_size, slot).has_value());
        }
        auto o = kh::BlockStore::open(files, "/d/s");
        if (o) {
            // A slot that decodes must still describe these files.
            BOOST_CHECK_EQUAL((*o)->capacity_blocks(), test_capacity);
            BOOST_CHECK_EQUAL((*o)->block_size(), test_block);
        } else {
            BOOST_CHECK(o.error() == kh::StoreError::bad_meta);
        }
    }
}
