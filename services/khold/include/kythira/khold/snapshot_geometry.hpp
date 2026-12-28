// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// Where a khold volume's snapshot chunks sit, and the column part object
// that carries one stripe group's share of a snapshot
// (.kiro/specs/khold-block-service/ task 27b; design "Phase 2:
// snapshots", "Chunks and columns", "Upload", "Manifest").
//
// Geometry. A volume's snapshot chunk is min(1 MiB, SU) for a volume made
// empty, and its source's chunk for a volume restored or cloned
// (LayoutSource::chunk_shift, which the layout codec already bounds by
// SU). SU and the chunk are both powers of two and the chunk is never
// larger than SU, so a chunk lies inside one stripe unit, hence inside one
// group's column: volume chunk `c` is column chunk `c'` of group `g`
// with
//
//     unit = c / per_unit        (per_unit = SU / chunk)
//     g    = unit mod G
//     c'   = (unit / G) * per_unit + c mod per_unit
//
// which is ColumnGeometry's block mapping (stripe_group.hpp) at chunk
// granularity. Chunks within a group's column keep volume order, so the
// chunks of group g inside the volume are exactly its column chunks
// 0 .. column_chunks(g) - 1. The last volume chunk may be short.
//
// A snapshot's manifest (antikythera's image manifest version 2) holds at
// most ak::objstore::max_snapshot_chunks chunks, so a volume above 2^24
// chunks (16 TiB at 1 MiB chunks) has no snapshot geometry. A manifest
// that size is 512 MiB: readers stream it (objstore/manifest_stream.hpp).
//
// Part. Each group's leader uploads its column's chunks and then one part
// object, lineage-<id>/parts/<volume>/<cut>/<group>, naming the digest of
// every column chunk (unchanged ones taken from the group's base part).
// The controller's host interleaves the parts into the manifest. The
// part's SHA-256 is recorded in the group's cut_done(ok) entry, so a part
// read back is checked against its name before it is decoded, as a
// manifest is; it is still untrusted input, decoded strictly with ak::wire
// (khold_snapshot_geometry_fuzz_test). Layout, little-endian:
//
//   0   8   magic "KHPART\0\0"
//   8   2   version 1
//   10  2   flags: zero
//   12  4   block size: 512 or 4096
//   16  1   chunk shift: 16..22, at most log2(stripe unit)
//   17  1   zero
//   18  2   width G: 1..64
//   20  2   group index: < G
//   22  2   zero
//   24  4   stripe unit: a power of two, 64 KiB..4 MiB
//   28  4   chunk count: column_chunks(group index), from the fields above
//   32  8   volume ID: non-zero
//   40  8   lineage ID: non-zero
//   48  8   cut ID: non-zero
//   56  8   capacity in blocks: non-zero
//   64  32 x chunk count: SHA-256 of each column chunk as stored; all zero
//           = hole
//
// The geometry fields are repeated in the part so the host can interleave
// parts without the layout and refuse a part that disagrees with the
// others (or with the manifest it is building) instead of misplacing it.

#include "objstore/image_manifest.hpp"
#include "proto/hold_wire_v2.hpp"
#include "proto/replica_config.hpp"
#include "proto/volume_layout.hpp"

#include "common/wire.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>
#include <vector>

namespace kythira::khold {

using ChunkDigest = ak::objstore::ImageDigest;

enum class GeometryError : std::uint8_t {
    bad_layout,  // no groups, a bad block size or stripe unit, zero capacity
    bad_chunk,   // the chunk shift is outside 16..22 or larger than SU
    too_large,   // more chunks than a version 2 manifest holds (2^24)
};

// ---------------------------------------------------------------------------
// Geometry.

struct SnapshotGeometry {
    static constexpr std::uint8_t default_chunk_shift = 20;  // 1 MiB

    std::uint64_t capacity_blocks{0};
    std::uint32_t block_size{0};
    std::uint32_t stripe_unit{0};
    std::uint16_t width{0};
    std::uint8_t chunk_shift{0};  // log2 of the chunk's bytes

    // From the fields, checked.
    [[nodiscard]] static auto make(std::uint64_t capacity_blocks, std::uint32_t block_size,
                                   std::uint32_t stripe_unit, std::uint16_t width,
                                   std::uint8_t chunk_shift)
        -> std::expected<SnapshotGeometry, GeometryError> {
        if (capacity_blocks == 0 ||
            (block_size != ak::proto::block_size_512 && block_size != ak::proto::block_size_4096) ||
            !ak::proto::valid_stripe_unit(stripe_unit) || width == 0 ||
            width > ak::proto::max_stripe_width) {
            return std::unexpected(GeometryError::bad_layout);
        }
        if (chunk_shift < ak::objstore::min_chunk_shift ||
            chunk_shift > ak::objstore::max_chunk_shift ||
            (std::uint64_t{1} << chunk_shift) > stripe_unit) {
            return std::unexpected(GeometryError::bad_chunk);
        }
        const SnapshotGeometry g{capacity_blocks, block_size, stripe_unit, width, chunk_shift};
        if (capacity_blocks >
            (std::uint64_t{ak::objstore::max_snapshot_chunks} * g.chunk_blocks())) {
            return std::unexpected(GeometryError::too_large);
        }
        return g;
    }

    // The volume's: its source's chunk when it has one, else min(1 MiB, SU).
    [[nodiscard]] static auto of(const ak::proto::VolumeLayout& l)
        -> std::expected<SnapshotGeometry, GeometryError> {
        if (l.groups.empty() || l.groups.size() > ak::proto::max_stripe_width ||
            !ak::proto::valid_stripe_unit(l.stripe_unit)) {
            return std::unexpected(GeometryError::bad_layout);
        }
        const auto shift = l.source
                               ? l.source->chunk_shift
                               : std::min<std::uint8_t>(
                                     default_chunk_shift,
                                     static_cast<std::uint8_t>(std::countr_zero(l.stripe_unit)));
        return make(l.capacity_blocks, l.block_size, l.stripe_unit,
                    static_cast<std::uint16_t>(l.groups.size()), shift);
    }

    [[nodiscard]] constexpr auto chunk_bytes() const noexcept -> std::uint64_t {
        return std::uint64_t{1} << chunk_shift;
    }
    [[nodiscard]] constexpr auto chunk_blocks() const noexcept -> std::uint64_t {
        return chunk_bytes() / block_size;
    }
    [[nodiscard]] constexpr auto chunks_per_unit() const noexcept -> std::uint64_t {
        return stripe_unit / chunk_bytes();
    }
    [[nodiscard]] constexpr auto volume_bytes() const noexcept -> std::uint64_t {
        return capacity_blocks * block_size;
    }
    // Chunks of the whole volume (the manifest's chunk count).
    [[nodiscard]] constexpr auto volume_chunks() const noexcept -> std::uint64_t {
        return (capacity_blocks + chunk_blocks() - 1) / chunk_blocks();
    }
    // Blocks in volume chunk `c`: chunk_blocks(), or less for the last.
    [[nodiscard]] constexpr auto chunk_length_blocks(std::uint64_t c) const noexcept
        -> std::uint64_t {
        const auto first = c * chunk_blocks();
        return std::min(chunk_blocks(), capacity_blocks - first);
    }

    struct ColumnChunk {
        std::uint16_t group{0};  // index in stripe order
        std::uint64_t chunk{0};  // in the group's column
        friend auto operator==(const ColumnChunk&, const ColumnChunk&) -> bool = default;
    };
    [[nodiscard]] constexpr auto to_column(std::uint64_t volume_chunk) const noexcept
        -> ColumnChunk {
        const auto unit = volume_chunk / chunks_per_unit();
        return {static_cast<std::uint16_t>(unit % width),
                ((unit / width) * chunks_per_unit()) + (volume_chunk % chunks_per_unit())};
    }
    [[nodiscard]] constexpr auto to_volume(std::uint16_t group,
                                           std::uint64_t column_chunk) const noexcept
        -> std::uint64_t {
        const auto unit = column_chunk / chunks_per_unit();
        return (((unit * width) + group) * chunks_per_unit()) + (column_chunk % chunks_per_unit());
    }
    // How many of the volume's chunks group `group`'s column holds.
    [[nodiscard]] constexpr auto column_chunks(std::uint16_t group) const noexcept
        -> std::uint64_t {
        const auto total = volume_chunks();
        const auto per_row = chunks_per_unit() * width;  // one unit per group
        const auto rows = total / per_row;
        const auto rest = total % per_row;  // chunks in the last, partial row
        const auto start = std::uint64_t{group} * chunks_per_unit();
        const auto partial =
            rest > start ? std::min(chunks_per_unit(), rest - start) : std::uint64_t{0};
        return (rows * chunks_per_unit()) + partial;
    }
    // The column chunk holding column block `column_lba`.
    [[nodiscard]] constexpr auto column_chunk_of(std::uint64_t column_lba) const noexcept
        -> std::uint64_t {
        return column_lba / chunk_blocks();
    }

    friend auto operator==(const SnapshotGeometry&, const SnapshotGeometry&) -> bool = default;
};

// ---------------------------------------------------------------------------
// The column part.

namespace part_format {
inline constexpr std::array<std::byte, 8> magic{std::byte{'K'}, std::byte{'H'}, std::byte{'P'},
                                                std::byte{'A'}, std::byte{'R'}, std::byte{'T'},
                                                std::byte{0},   std::byte{0}};
inline constexpr std::uint16_t version = 1;
inline constexpr std::size_t header_size = 64;
inline constexpr std::size_t digest_size = ak::objstore::image_digest_size;
// The largest part: one group holding every chunk of a manifest.
inline constexpr std::size_t max_size =
    header_size + (std::size_t{ak::objstore::max_snapshot_chunks} * digest_size);
}  // namespace part_format

struct ColumnPart {
    SnapshotGeometry geometry;
    std::uint16_t group{0};
    std::uint64_t volume_id{0};
    std::uint64_t lineage_id{0};
    std::uint64_t cut_id{0};
    std::vector<ChunkDigest> chunks;  // column order; all zero = hole

    [[nodiscard]] static auto is_hole(const ChunkDigest& d) noexcept -> bool {
        return std::ranges::all_of(d, [](std::byte b) { return b == std::byte{0}; });
    }

    friend auto operator==(const ColumnPart&, const ColumnPart&) -> bool = default;
};

enum class PartError : std::uint8_t {
    truncated,   // shorter than its header or its chunk table
    wrong_size,  // longer than the header + 32 x chunk count
    bad_magic,
    bad_version,
    bad_flags,
    nonzero_reserved,
    bad_geometry,     // the geometry fields fail SnapshotGeometry::make
    bad_group,        // group index >= width
    bad_chunk_count,  // not column_chunks(group index)
    bad_id,           // a zero volume, lineage or cut ID
    mismatch,         // parts that disagree, or are missing (assemble_chunks)
};

[[nodiscard]] constexpr auto to_string(PartError e) noexcept -> const char* {
    switch (e) {
        case PartError::truncated:
            return "truncated";
        case PartError::wrong_size:
            return "wrong_size";
        case PartError::bad_magic:
            return "bad_magic";
        case PartError::bad_version:
            return "bad_version";
        case PartError::bad_flags:
            return "bad_flags";
        case PartError::nonzero_reserved:
            return "nonzero_reserved";
        case PartError::bad_geometry:
            return "bad_geometry";
        case PartError::bad_group:
            return "bad_group";
        case PartError::bad_chunk_count:
            return "bad_chunk_count";
        case PartError::bad_id:
            return "bad_id";
        case PartError::mismatch:
            return "mismatch";
    }
    return "unknown";
}

// Encodes a part, or refuses one that would not decode.
[[nodiscard]] inline auto encode_part(const ColumnPart& p)
    -> std::expected<std::vector<std::byte>, PartError> {
    const auto& g = p.geometry;
    if (!SnapshotGeometry::make(g.capacity_blocks, g.block_size, g.stripe_unit, g.width,
                                g.chunk_shift)) {
        return std::unexpected(PartError::bad_geometry);
    }
    if (p.group >= g.width) {
        return std::unexpected(PartError::bad_group);
    }
    if (p.chunks.size() != g.column_chunks(p.group)) {
        return std::unexpected(PartError::bad_chunk_count);
    }
    if (p.volume_id == 0 || p.lineage_id == 0 || p.cut_id == 0) {
        return std::unexpected(PartError::bad_id);
    }
    std::vector<std::byte> out;
    out.reserve(part_format::header_size + (p.chunks.size() * part_format::digest_size));
    ak::wire::Writer w{out};
    w.bytes(part_format::magic);
    w.le16(part_format::version);
    w.le16(0);
    w.le32(g.block_size);
    w.u8(g.chunk_shift);
    w.u8(0);
    w.le16(g.width);
    w.le16(p.group);
    w.le16(0);
    w.le32(g.stripe_unit);
    w.le32(static_cast<std::uint32_t>(p.chunks.size()));
    w.le64(p.volume_id);
    w.le64(p.lineage_id);
    w.le64(p.cut_id);
    w.le64(g.capacity_blocks);
    for (const auto& d : p.chunks) {
        w.bytes(d);
    }
    return out;
}

[[nodiscard]] inline auto decode_part(std::span<const std::byte> bytes)
    -> std::expected<ColumnPart, PartError> {
    ak::wire::Reader r{bytes};
    const auto magic = r.bytes(part_format::magic.size());
    const auto version = r.le16();
    const auto flags = r.le16();
    const auto block_size = r.le32();
    const auto shift = r.u8();
    const auto rsvd1 = r.u8();
    const auto width = r.le16();
    const auto group = r.le16();
    const auto rsvd2 = r.le16();
    const auto su = r.le32();
    const auto count = r.le32();
    const auto volume = r.le64();
    const auto lineage = r.le64();
    const auto cut = r.le64();
    const auto capacity = r.le64();
    if (!magic || !version || !flags || !block_size || !shift || !rsvd1 || !width || !group ||
        !rsvd2 || !su || !count || !volume || !lineage || !cut || !capacity) {
        return std::unexpected(PartError::truncated);
    }
    if (!std::ranges::equal(*magic, part_format::magic)) {
        return std::unexpected(PartError::bad_magic);
    }
    if (*version != part_format::version) {
        return std::unexpected(PartError::bad_version);
    }
    if (*flags != 0) {
        return std::unexpected(PartError::bad_flags);
    }
    if (*rsvd1 != 0 || *rsvd2 != 0) {
        return std::unexpected(PartError::nonzero_reserved);
    }
    auto geometry = SnapshotGeometry::make(*capacity, *block_size, *su, *width, *shift);
    if (!geometry) {
        return std::unexpected(PartError::bad_geometry);
    }
    if (*group >= *width) {
        return std::unexpected(PartError::bad_group);
    }
    if (*count != geometry->column_chunks(*group)) {
        return std::unexpected(PartError::bad_chunk_count);
    }
    if (*volume == 0 || *lineage == 0 || *cut == 0) {
        return std::unexpected(PartError::bad_id);
    }
    const auto table = std::size_t{*count} * part_format::digest_size;
    if (r.remaining() < table) {
        return std::unexpected(PartError::truncated);
    }
    if (r.remaining() > table) {
        return std::unexpected(PartError::wrong_size);
    }
    ColumnPart p{*geometry, *group, *volume, *lineage, *cut, {}};
    p.chunks.resize(*count);
    for (auto& d : p.chunks) {
        const auto b = r.bytes(part_format::digest_size);
        if (!b) {
            return std::unexpected(PartError::truncated);
        }
        std::ranges::copy(*b, d.begin());
    }
    return p;
}

// The manifest's chunk table from one part per group, in volume order:
// `parts[i]` must be group i's, and every part must name the same volume,
// lineage, cut and geometry.
[[nodiscard]] inline auto assemble_chunks(std::span<const ColumnPart> parts)
    -> std::expected<std::vector<ChunkDigest>, PartError> {
    if (parts.empty()) {
        return std::unexpected(PartError::mismatch);
    }
    const auto& first = parts.front();
    const auto& g = first.geometry;
    if (parts.size() != g.width) {
        return std::unexpected(PartError::mismatch);
    }
    for (std::size_t i = 0; i < parts.size(); ++i) {
        const auto& p = parts[i];
        if (p.group != i || p.geometry != g || p.volume_id != first.volume_id ||
            p.lineage_id != first.lineage_id || p.cut_id != first.cut_id ||
            p.chunks.size() != g.column_chunks(p.group)) {
            return std::unexpected(PartError::mismatch);
        }
    }
    std::vector<ChunkDigest> out(g.volume_chunks());
    for (std::uint64_t c = 0; c < out.size(); ++c) {
        const auto at = g.to_column(c);
        out[c] = parts[at.group].chunks[at.chunk];
    }
    return out;
}

}  // namespace kythira::khold
