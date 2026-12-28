// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Task 27b (.kiro/specs/khold-block-service/ Requirement 17.1, design
// "Phase 2: snapshots"): the snapshot geometry agrees with the stripe
// group's block mapping for every shape tried, the column part codec
// reproduces its vector byte for byte, round-trips and refuses every
// malformed field, and parts interleave into the manifest's chunk table.

#define BOOST_TEST_MODULE khold_snapshot_geometry_test

#include <boost/test/unit_test.hpp>

#include <kythira/khold/snapshot_geometry.hpp>
#include <kythira/khold/stripe_group.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>
#include <vector>

namespace kh = kythira::khold;
namespace proto = ak::proto;

namespace {

auto from_hex(std::string_view hex) -> std::vector<std::byte> {
    const auto nibble = [](char c) {
        return static_cast<std::uint8_t>(c <= '9' ? c - '0' : c - 'a' + 10);
    };
    std::vector<std::byte> out;
    for (std::size_t i = 0; i + 1 < hex.size(); i += 2) {
        out.push_back(static_cast<std::byte>((nibble(hex[i]) << 4U) | nibble(hex[i + 1])));
    }
    return out;
}

auto digest(std::uint8_t fill) -> kh::ChunkDigest {
    kh::ChunkDigest d{};
    std::ranges::fill(d, std::byte{fill});
    return d;
}

// 1000 4 KiB blocks over 3 groups, SU 128 KiB: 128 KiB chunks (32
// blocks), 32 volume chunks, the last short; group 1 holds 11 of them.
auto vector_geometry() -> kh::SnapshotGeometry {
    constexpr std::uint64_t capacity = 1000;
    constexpr std::uint32_t su = 128U * 1024U;
    constexpr std::uint8_t shift = 17;
    return kh::SnapshotGeometry::make(capacity, proto::block_size_4096, su, 3, shift).value();
}

auto vector_part() -> kh::ColumnPart {
    constexpr std::uint64_t volume = 0x77;
    constexpr std::uint64_t lineage = 0x2EE;
    constexpr std::uint64_t cut = 9;
    kh::ColumnPart p{vector_geometry(), 1, volume, lineage, cut, {}};
    for (std::uint8_t i = 0; i < 11; ++i) {
        p.chunks.push_back(i == 4 ? kh::ChunkDigest{} : digest(static_cast<std::uint8_t>(i + 1)));
    }
    return p;
}

// The vector's header, written independently of the codec.
constexpr std::string_view vector_header_hex =
    "4b48504152540000"   // magic
    "0100"               // version
    "0000"               // flags
    "00100000"           // block size 4096
    "11"                 // chunk shift 17
    "00"                 // reserved
    "0300"               // width 3
    "0100"               // group 1
    "0000"               // reserved
    "00000200"           // stripe unit 128 KiB
    "0b000000"           // 11 chunks
    "7700000000000000"   // volume
    "ee02000000000000"   // lineage
    "0900000000000000"   // cut
    "e803000000000000";  // 1000 blocks

auto layout(std::uint64_t capacity, std::uint32_t block_size, std::uint32_t su, std::size_t width)
    -> proto::VolumeLayout {
    proto::VolumeLayout l;
    l.capacity_blocks = capacity;
    l.block_size = block_size;
    l.stripe_unit = su;
    for (std::size_t i = 0; i < width; ++i) {
        proto::StripeGroup g;
        g.group_id = 0x100 + i;
        l.groups.push_back(g);
    }
    return l;
}

}  // namespace

BOOST_AUTO_TEST_CASE(chunk_size_is_min_of_one_mib_and_su_or_the_sources) {
    using G = kh::SnapshotGeometry;
    BOOST_TEST(G::of(layout(1U << 20U, 4096, 4U << 20U, 4)).value().chunk_shift == 20);
    BOOST_TEST(G::of(layout(1U << 20U, 4096, 1U << 20U, 4)).value().chunk_shift == 20);
    BOOST_TEST(G::of(layout(1U << 20U, 512, 64U << 10U, 4)).value().chunk_shift == 16);
    auto sourced = layout(1U << 20U, 4096, 4U << 20U, 4);
    sourced.source = proto::LayoutSource{.kind = proto::LayoutSourceKind::snapshot,
                                         .chunk_shift = 22,
                                         .flags = 0,
                                         .store_id = 1,
                                         .hydrate_mib_per_s = 100,
                                         .manifest_name = {},
                                         .source_volume = 0,
                                         .cut_id = 0};
    BOOST_TEST(G::of(sourced).value().chunk_shift == 22);
    // A chunk above SU, a bad block size, no groups, an empty volume.
    BOOST_TEST((G::make(100, 4096, 1U << 20U, 2, 21).error() == kh::GeometryError::bad_chunk));
    BOOST_TEST((G::make(100, 4096, 1U << 20U, 2, 15).error() == kh::GeometryError::bad_chunk));
    BOOST_TEST((G::make(100, 1024, 1U << 20U, 2, 20).error() == kh::GeometryError::bad_layout));
    BOOST_TEST((G::make(100, 4096, 1U << 20U, 0, 20).error() == kh::GeometryError::bad_layout));
    BOOST_TEST((G::make(0, 4096, 1U << 20U, 2, 20).error() == kh::GeometryError::bad_layout));
    BOOST_TEST((G::make(100, 4096, 3U << 19U, 2, 19).error() == kh::GeometryError::bad_layout));
    BOOST_TEST(!G::of(layout(100, 4096, 1U << 20U, 0)).has_value());
}

BOOST_AUTO_TEST_CASE(manifest_bound_is_two_to_the_twenty_four_chunks) {
    using G = kh::SnapshotGeometry;
    constexpr std::uint64_t sixteen_tib_blocks = std::uint64_t{1} << 32U;  // 4 KiB blocks
    BOOST_TEST(G::make(sixteen_tib_blocks, 4096, 1U << 20U, 8, 20).has_value());
    BOOST_TEST((G::make(sixteen_tib_blocks + 1, 4096, 1U << 20U, 8, 20).error() ==
                kh::GeometryError::too_large));
    BOOST_TEST(G::make(sixteen_tib_blocks * 4, 4096, 4U << 20U, 8, 22).has_value());
}

// Every volume chunk maps to the group, and column chunk, that the stripe
// group's own block mapping puts its first block in; every block of the
// chunk is in the same column chunk; and each group's column holds exactly
// column_chunks() of them, as 0 .. n - 1.
BOOST_AUTO_TEST_CASE(chunks_follow_the_stripe_groups_block_mapping) {
    struct Shape {
        std::uint64_t capacity;
        std::uint32_t block_size;
        std::uint32_t su;
        std::uint16_t width;
        std::uint8_t shift;
    };
    const std::vector<Shape> shapes{
        {1000, 4096, 128U << 10U, 3, 17}, {1000, 4096, 128U << 10U, 3, 16},
        {4096, 512, 64U << 10U, 1, 16},   {12345, 512, 1U << 20U, 5, 18},
        {777, 4096, 4U << 20U, 7, 20},    {(1U << 20U) + 3, 4096, 4U << 20U, 4, 20},
        {64, 4096, 256U << 10U, 64, 16},
    };
    for (const auto& s : shapes) {
        BOOST_TEST_CONTEXT("capacity " << s.capacity << " bs " << s.block_size << " su " << s.su
                                       << " width " << s.width << " shift " << int{s.shift}) {
            const auto g =
                kh::SnapshotGeometry::make(s.capacity, s.block_size, s.su, s.width, s.shift)
                    .value();
            std::vector<std::uint64_t> next(s.width, 0);
            for (std::uint64_t c = 0; c < g.volume_chunks(); ++c) {
                const auto at = g.to_column(c);
                BOOST_TEST(g.to_volume(at.group, at.chunk) == c);
                BOOST_TEST(at.chunk == next[at.group]);
                ++next[at.group];
                const kh::ColumnGeometry col{s.capacity, s.block_size, s.su, s.width, at.group};
                const auto first = c * g.chunk_blocks();
                const auto blocks = g.chunk_length_blocks(c);
                const auto column_lba = col.to_column(first, blocks);
                BOOST_TEST_REQUIRE(column_lba.has_value());
                BOOST_TEST(g.column_chunk_of(*column_lba) == at.chunk);
                BOOST_TEST(g.column_chunk_of(*column_lba + blocks - 1) == at.chunk);
            }
            for (std::uint16_t i = 0; i < s.width; ++i) {
                BOOST_TEST(g.column_chunks(i) == next[i]);
            }
        }
    }
}

BOOST_AUTO_TEST_CASE(part_vector_reproduces_byte_for_byte) {
    const auto p = vector_part();
    BOOST_TEST(p.geometry.volume_chunks() == 32U);
    BOOST_TEST(p.geometry.column_chunks(1) == 11U);
    const auto bytes = kh::encode_part(p).value();
    BOOST_TEST_REQUIRE(bytes.size() == kh::part_format::header_size + (11U * 32U));
    const auto header = from_hex(vector_header_hex);
    BOOST_TEST(std::ranges::equal(std::span{bytes}.first(header.size()), header));
    for (std::size_t i = 0; i < 11; ++i) {
        const auto d = std::span{bytes}.subspan(kh::part_format::header_size + (i * 32U), 32U);
        const auto want = i == 4 ? std::byte{0} : static_cast<std::byte>(i + 1);
        BOOST_TEST(std::ranges::all_of(d, [&](std::byte b) { return b == want; }));
    }
    const auto back = kh::decode_part(bytes).value();
    BOOST_TEST((back == p));
    BOOST_TEST(kh::ColumnPart::is_hole(back.chunks[4]));
    BOOST_TEST(!kh::ColumnPart::is_hole(back.chunks[3]));
}

BOOST_AUTO_TEST_CASE(part_refuses_every_malformed_field) {
    const auto good = kh::encode_part(vector_part()).value();
    const auto refused = [&](std::size_t at, std::byte value) {
        auto b = good;
        b[at] = value;
        return kh::decode_part(b).error();
    };
    using E = kh::PartError;
    BOOST_TEST((refused(0, std::byte{'X'}) == E::bad_magic));
    BOOST_TEST((refused(7, std::byte{1}) == E::bad_magic));
    BOOST_TEST((refused(8, std::byte{2}) == E::bad_version));
    BOOST_TEST((refused(10, std::byte{1}) == E::bad_flags));
    BOOST_TEST((refused(13, std::byte{0x04}) == E::bad_geometry));  // block size 1024
    BOOST_TEST((refused(16, std::byte{18}) == E::bad_geometry));    // chunk above SU
    BOOST_TEST((refused(16, std::byte{15}) == E::bad_geometry));
    BOOST_TEST((refused(17, std::byte{1}) == E::nonzero_reserved));
    BOOST_TEST((refused(18, std::byte{0}) == E::bad_geometry));  // width 0
    BOOST_TEST((refused(18, std::byte{65}) == E::bad_geometry));
    BOOST_TEST((refused(20, std::byte{3}) == E::bad_group));
    BOOST_TEST((refused(22, std::byte{1}) == E::nonzero_reserved));
    BOOST_TEST((refused(26, std::byte{3}) == E::bad_geometry));  // SU 0x30000: not a power of two
    BOOST_TEST((refused(28, std::byte{12}) == E::bad_chunk_count));
    BOOST_TEST((refused(28, std::byte{10}) == E::bad_chunk_count));
    BOOST_TEST((refused(32, std::byte{0}) == E::bad_id));
    BOOST_TEST((refused(48, std::byte{0}) == E::bad_id));
    BOOST_TEST((refused(56, std::byte{0}) == E::bad_chunk_count));  // 768 blocks: 24 chunks
    // Lineage zero.
    {
        auto b = good;
        b[40] = std::byte{0};
        b[41] = std::byte{0};
        BOOST_TEST((kh::decode_part(b).error() == E::bad_id));
    }
    // Every prefix is truncated, one more byte is too long.
    for (std::size_t n = 0; n < good.size(); ++n) {
        BOOST_TEST_CONTEXT("prefix " << n) {
            BOOST_TEST((kh::decode_part(std::span{good}.first(n)).error() == E::truncated));
        }
    }
    auto longer = good;
    longer.push_back(std::byte{0});
    BOOST_TEST((kh::decode_part(longer).error() == E::wrong_size));
}

BOOST_AUTO_TEST_CASE(encode_refuses_a_part_that_would_not_decode) {
    using E = kh::PartError;
    auto p = vector_part();
    p.chunks.pop_back();
    BOOST_TEST((kh::encode_part(p).error() == E::bad_chunk_count));
    p = vector_part();
    p.group = 3;
    BOOST_TEST((kh::encode_part(p).error() == E::bad_group));
    p = vector_part();
    p.cut_id = 0;
    BOOST_TEST((kh::encode_part(p).error() == E::bad_id));
    p = vector_part();
    p.geometry.chunk_shift = 18;
    BOOST_TEST((kh::encode_part(p).error() == E::bad_geometry));
}

BOOST_AUTO_TEST_CASE(parts_interleave_into_the_manifest_chunk_table) {
    const auto g = vector_geometry();
    std::vector<kh::ColumnPart> parts;
    for (std::uint16_t i = 0; i < g.width; ++i) {
        kh::ColumnPart p{g, i, 0x77, 0x2EE, 9, {}};
        for (std::uint64_t c = 0; c < g.column_chunks(i); ++c) {
            // Name each digest by its volume chunk, so order shows.
            p.chunks.push_back(digest(static_cast<std::uint8_t>(g.to_volume(i, c) + 1)));
        }
        parts.push_back(p);
    }
    const auto table = kh::assemble_chunks(parts).value();
    BOOST_TEST_REQUIRE(table.size() == g.volume_chunks());
    for (std::size_t c = 0; c < table.size(); ++c) {
        BOOST_TEST((table[c] == digest(static_cast<std::uint8_t>(c + 1))));
    }
    using E = kh::PartError;
    auto swapped = parts;
    std::swap(swapped[0], swapped[1]);
    BOOST_TEST((kh::assemble_chunks(swapped).error() == E::mismatch));
    auto other_cut = parts;
    other_cut[2].cut_id = 10;
    BOOST_TEST((kh::assemble_chunks(other_cut).error() == E::mismatch));
    BOOST_TEST((kh::assemble_chunks(std::span{parts}.first(2)).error() == E::mismatch));
    BOOST_TEST((kh::assemble_chunks({}).error() == E::mismatch));
}
