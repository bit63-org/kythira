// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// One data replica's block store (.kiro/specs/khold-block-service/ task 6;
// design "Thin provisioning and reservations", "The log carries
// descriptors; payloads are written once", "Failure cases"; Requirements
// 2.4, 4.1, 4.2, 4.5, 8.4, 9.3, 9.4 and 20.3).
//
// A stripe group's data replica keeps its column of the volume in a
// directory on its assigned drive:
//
//   data   sparse, block `b` at byte b * block_size; never-written blocks
//          are holes, so a replica uses space only for what was written
//   meta   two header slots, then one 8-byte entry per block
//
// meta layout (little-endian):
//
//   [0, 64 KiB)        header slot 0
//   [64 KiB, 128 KiB)  header slot 1
//   [128 KiB, ...)     entry per block: crc32c u32, flags u32
//                      (bit 0: written); all zeros = never written
//
// Each header slot:
//
//   0x00 magic u64 "KHOLDBLK"    0x08 version u16 = 1
//   0x0A block_shift u8 (9|12)   0x0B flags u8 = 0
//   0x0C reserved u32 = 0        0x10 group_id u64
//   0x18 member_id u64           0x20 capacity_blocks u64
//   0x28 header_seq u64          0x30 apply_mark u64
//   0x38 suspect_count u32       0x3C unreadable_count u32
//   0x40 suspect ranges, {lba u64, blocks u64} each, sorted, disjoint,
//        not adjacent; then the unreadable ranges, the same way, each
//        inside a suspect range; zero to the slot's last 4 bytes
//   slot end - 4: CRC32C over the rest of the slot
//
// An update writes the slot not holding the newest copy with
// header_seq + 1, so a torn header write leaves the other copy; open()
// takes the valid slot with the higher seq.
//
// **Writes land in place and are durable at sync().** write(), zero() and
// hydrate() change the files but sync nothing; sync() is the append
// sink's sync (include/raft/append_sink.hpp): data, then meta, durable
// together, so a stripe group's group commit costs two fsyncs however many
// entries it covers. A crash between syncs can leave any block written
// since the last sync old, new, or torn. The block store does not track
// which: the stripe group knows from its log (entries past the apply
// mark) and records their ranges as *suspect* (add_suspect, durable on
// return) before acknowledging anything else, and a torn block reads back
// as a bad block, never as silently good data. The store's crash tests
// check exactly that contract at every step of every operation.
//
// **Unreadable** ranges are suspect ranges recorded as suspect only
// because a leader's read of them failed (add_unreadable): their content
// was current, so once they read clean again they may settle from this
// copy. The reason lives in the header beside the suspect ranges, so it
// survives a restart and is never durable without them; anything else
// that makes a block suspect forgets it (forget_unreadable) before that
// new reason is recorded. Losing the reason is always safe (the block
// stays suspect and needs a peer); the set never widens.
//
// **Never-written blocks** read as zeros with a CRC of 0 (Requirement
// 4.1). zero() serves DISCARD and WRITE_ZEROES: it clears the blocks'
// entries and punches the data, freeing every whole file-system block
// inside the range and zeroing the parts at either end, and the cleared
// entries' own meta pages are punched too (Requirement 4.2).
//
// **Space.** check_space() is asked before an entry is appended: a write
// that needs blocks it does not hold yet, on a drive without room for
// them (and the configured reserve), is refused with no_space and never
// enters the log (Requirement 4.5). Writes to blocks already held need no
// space and always pass.
//
// **I/O errors** (Requirements 9.3 and 9.4). An error writing data or
// meta, punching, syncing, or reading meta is a *store failure*: the
// store refuses everything from then on (StoreError::failed), and its
// owner stops acknowledging writes, gives up leadership and reports
// media_error. mark_failed() lets the owner record a failure the store
// did not see itself, the Raft log's own device among them. An EIO
// reading one block's data is a *bad block*: read() reports it with the
// CRC mismatches, and the leader repairs it from a peer (repair()).
//
// **Snapshot tracking** (task 27c; design "Phase 2: snapshots"). Once
// the stripe group turns it on, the store also keeps a `changes` bitmap
// of the column chunks changed since the last cut, and for each open cut
// a copy-on-write side copy of the chunks the cut still has to upload,
// so a cut reads as it stood while later writes go on (see
// snapshot_format and "Snapshot tracking" below).
//
// **Hydration** (task 28b; design "Phase 2: restore, hydration and
// clones"). A replica of a volume made from a source (a snapshot, an
// image or another volume's cut) also keeps a `hydration` bitmap, set
// for every column chunk whose source content is in place: holes in the
// source from the start (if the caller knows them), the rest when the
// stripe group applies a committed `hydrated` entry after the chunk's
// `hydrate` entries. It is written only inside sync(), after `data` and `meta`
// are durable, so a durable bit always means durable content; a bit lost
// to a crash only costs fetching the chunk again (hydrate never
// overwrites written blocks). See "Hydration" below.
//
// Not thread-safe: the stripe group serializes calls.

#include <kythira/khold/file_layer.hpp>

#include "common/crc32c.hpp"
#include "common/wire.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <expected>
#include <filesystem>
#include <limits>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>

namespace kythira::khold {

enum class StoreError : std::uint8_t {
    failed,       // the store has failed (an I/O error, now or before)
    exists,       // create: the directory is already there
    bad_meta,     // open: no valid header, or files of the wrong size
    bad_request,  // a range outside the store, a length not in whole blocks
    bad_crc,      // a block's data does not match the CRC32C it came with
    no_space,     // the drive lacks room for the blocks a write would add
};

[[nodiscard]] constexpr auto to_string(StoreError e) noexcept -> const char* {
    switch (e) {
        case StoreError::failed:
            return "failed";
        case StoreError::exists:
            return "exists";
        case StoreError::bad_meta:
            return "bad_meta";
        case StoreError::bad_request:
            return "bad_request";
        case StoreError::bad_crc:
            return "bad_crc";
        case StoreError::no_space:
            return "no_space";
    }
    return "unknown";
}

// A run of blocks.
struct BlockRange {
    std::uint64_t lba{0};
    std::uint64_t blocks{0};
    [[nodiscard]] constexpr auto end() const noexcept -> std::uint64_t { return lba + blocks; }
    friend constexpr auto operator==(const BlockRange&, const BlockRange&) -> bool = default;
};

// Who the replica is and its shape, fixed at create.
struct BlockStoreConfig {
    std::uint64_t group_id{0};
    std::uint64_t member_id{0};
    std::uint64_t capacity_blocks{0};
    std::uint32_t block_size{0};  // 512 or 4096
    friend constexpr auto operator==(const BlockStoreConfig&, const BlockStoreConfig&)
        -> bool = default;
};

// The decoded header of a block store's meta file.
struct BlockStoreHeader {
    BlockStoreConfig config;
    std::uint64_t seq{0};
    std::uint64_t apply_mark{0};
    std::vector<BlockRange> suspect;
    std::vector<BlockRange> unreadable;  // within `suspect`
    friend auto operator==(const BlockStoreHeader&, const BlockStoreHeader&) -> bool = default;
};

namespace block_store_format {

inline constexpr std::uint64_t magic = 0x4B4C'4244'4C4F'484B;  // "KHOLDBLK"
inline constexpr std::uint16_t version = 1;
inline constexpr std::size_t slot_size = std::size_t{64} * 1024;
inline constexpr std::size_t slot_count = 2;
inline constexpr std::uint64_t entries_offset = slot_size * slot_count;
inline constexpr std::size_t entry_size = 8;
inline constexpr std::size_t fixed_size = 0x40;
inline constexpr std::size_t range_size = 16;
inline constexpr std::size_t crc_size = 4;
inline constexpr std::size_t max_ranges = (slot_size - fixed_size - crc_size) / range_size;
// Unreadable ranges take at most this many of the slot's ranges; past it
// a block stays only suspect, which is safe.
inline constexpr std::size_t max_unreadable = 256;
inline constexpr std::size_t max_suspect = max_ranges - max_unreadable;
inline constexpr std::uint32_t flag_written = 1;
// The block's content is gone (no replica held a copy that passed its CRC):
// it reads bad, needs space again to be written, and is not to be repaired.
inline constexpr std::uint32_t flag_lost = 2;
inline constexpr std::uint8_t shift_512 = 9;
inline constexpr std::uint8_t shift_4k = 12;
// 16 TiB of 512-byte blocks, twice over: a group holds at most a volume.
inline constexpr std::uint64_t max_capacity_blocks = std::uint64_t{1} << 36U;

[[nodiscard]] constexpr auto block_shift(std::uint32_t block_size) noexcept
    -> std::optional<std::uint8_t> {
    if (block_size == (1U << shift_512)) {
        return shift_512;
    }
    if (block_size == (1U << shift_4k)) {
        return shift_4k;
    }
    return std::nullopt;
}

[[nodiscard]] inline auto encode_header(const BlockStoreHeader& h)
    -> std::array<std::byte, slot_size> {
    std::array<std::byte, slot_size> slot{};
    std::vector<std::byte> buf;
    buf.reserve(fixed_size + (h.suspect.size() + h.unreadable.size()) * range_size);
    ak::wire::Writer w{buf};
    w.le64(magic);
    w.le16(version);
    w.u8(block_shift(h.config.block_size).value_or(0));
    w.u8(0);
    w.le32(0);
    w.le64(h.config.group_id);
    w.le64(h.config.member_id);
    w.le64(h.config.capacity_blocks);
    w.le64(h.seq);
    w.le64(h.apply_mark);
    w.le32(static_cast<std::uint32_t>(h.suspect.size()));
    w.le32(static_cast<std::uint32_t>(h.unreadable.size()));
    for (const auto& r : h.suspect) {
        w.le64(r.lba);
        w.le64(r.blocks);
    }
    for (const auto& r : h.unreadable) {
        w.le64(r.lba);
        w.le64(r.blocks);
    }
    std::memcpy(slot.data(), buf.data(), std::min(buf.size(), slot_size - crc_size));
    const auto crc = ak::crc32c::of(std::span{slot}.first(slot_size - crc_size));
    for (std::size_t i = 0; i < crc_size; ++i) {
        slot[slot_size - crc_size + i] = static_cast<std::byte>((crc >> (8U * i)) & 0xFFU);
    }
    return slot;
}

// Strict: every reserved byte zero, every field in range, the ranges
// sorted, disjoint and inside the capacity. A slot fails to decode as a
// whole; nothing in it is trusted.
[[nodiscard]] inline auto decode_header(std::span<const std::byte> slot)
    -> std::optional<BlockStoreHeader> {
    if (slot.size() != slot_size) {
        return std::nullopt;
    }
    std::uint32_t stored_crc = 0;
    for (std::size_t i = 0; i < crc_size; ++i) {
        stored_crc |= std::to_integer<std::uint32_t>(slot[slot_size - crc_size + i]) << (8U * i);
    }
    if (ak::crc32c::of(slot.first(slot_size - crc_size)) != stored_crc) {
        return std::nullopt;
    }
    ak::wire::Reader r{slot.first(slot_size - crc_size)};
    BlockStoreHeader h;
    const auto m = r.le64();
    const auto v = r.le16();
    const auto shift = r.u8();
    const auto flags = r.u8();
    const auto rsvd = r.le32();
    const auto gid = r.le64();
    const auto mid = r.le64();
    const auto cap = r.le64();
    const auto seq = r.le64();
    const auto mark = r.le64();
    const auto count = r.le32();
    const auto ucount = r.le32();
    if (!m || !v || !shift || !flags || !rsvd || !gid || !mid || !cap || !seq || !mark || !count ||
        !ucount) {
        return std::nullopt;
    }
    if (*m != magic || *v != version || *flags != 0 || *rsvd != 0) {
        return std::nullopt;
    }
    if (*shift != shift_512 && *shift != shift_4k) {
        return std::nullopt;
    }
    if (*cap == 0 || *cap > max_capacity_blocks || *count > max_suspect ||
        *ucount > max_unreadable) {
        return std::nullopt;
    }
    h.config = {*gid, *mid, *cap, std::uint32_t{1} << *shift};
    h.seq = *seq;
    h.apply_mark = *mark;
    const auto ranges = [&](std::uint32_t n, std::vector<BlockRange>& out) -> bool {
        out.reserve(n);
        std::uint64_t prev_end = 0;
        for (std::uint32_t i = 0; i < n; ++i) {
            const auto lba = r.le64();
            const auto blocks = r.le64();
            if (!lba || !blocks || *blocks == 0 || *lba > *cap || *blocks > *cap - *lba) {
                return false;
            }
            if (i > 0 && *lba <= prev_end) {  // unsorted, overlapping or adjacent
                return false;
            }
            prev_end = *lba + *blocks;
            out.push_back({*lba, *blocks});
        }
        return true;
    };
    if (!ranges(*count, h.suspect) || !ranges(*ucount, h.unreadable)) {
        return std::nullopt;
    }
    for (const auto& u : h.unreadable) {
        const bool inside = std::ranges::any_of(
            h.suspect, [&](const BlockRange& s) { return s.lba <= u.lba && u.end() <= s.end(); });
        if (!inside) {
            return std::nullopt;
        }
    }
    for (const auto b : r.rest()) {
        if (b != std::byte{0}) {
            return std::nullopt;
        }
    }
    return h;
}

struct Entry {
    std::uint32_t crc{0};
    std::uint32_t flags{0};
};

[[nodiscard]] inline auto load_entry(std::span<const std::byte> raw) noexcept -> Entry {
    Entry e;
    for (std::size_t i = 0; i < 4; ++i) {
        e.crc |= std::to_integer<std::uint32_t>(raw[i]) << (8U * i);
        e.flags |= std::to_integer<std::uint32_t>(raw[4 + i]) << (8U * i);
    }
    return e;
}

inline auto store_entry(std::span<std::byte> raw, Entry e) noexcept -> void {
    for (std::size_t i = 0; i < 4; ++i) {
        raw[i] = static_cast<std::byte>((e.crc >> (8U * i)) & 0xFFU);
        raw[4 + i] = static_cast<std::byte>((e.flags >> (8U * i)) & 0xFFU);
    }
}

// Adds `r` to sorted, disjoint, non-adjacent `ranges`, merging what it
// touches; past `cap` ranges, merges the two closest neighbours (widening
// the set, which is always safe for suspect ranges) until it fits.
inline auto add_range(std::vector<BlockRange>& ranges, BlockRange r, std::size_t cap) -> void {
    if (r.blocks == 0) {
        return;
    }
    std::vector<BlockRange> out;
    out.reserve(ranges.size() + 1);
    bool placed = false;
    for (const auto& x : ranges) {
        if (x.end() < r.lba) {
            out.push_back(x);
        } else if (r.end() < x.lba) {
            if (!placed) {
                out.push_back(r);
                placed = true;
            }
            out.push_back(x);
        } else {
            const auto lo = std::min(x.lba, r.lba);
            const auto hi = std::max(x.end(), r.end());
            r = {lo, hi - lo};
        }
    }
    if (!placed) {
        out.push_back(r);
    }
    while (out.size() > cap && out.size() > 1) {
        std::size_t best = 0;
        std::uint64_t gap = std::numeric_limits<std::uint64_t>::max();
        for (std::size_t i = 0; i + 1 < out.size(); ++i) {
            const auto g = out[i + 1].lba - out[i].end();
            if (g < gap) {
                gap = g;
                best = i;
            }
        }
        out[best] = {out[best].lba, out[best + 1].end() - out[best].lba};
        out.erase(out.begin() + static_cast<std::ptrdiff_t>(best) + 1);
    }
    ranges = std::move(out);
}

// Removes `r` from `ranges`.
inline auto remove_range(std::vector<BlockRange>& ranges, BlockRange r) -> void {
    std::vector<BlockRange> out;
    out.reserve(ranges.size() + 1);
    for (const auto& x : ranges) {
        if (x.end() <= r.lba || r.end() <= x.lba) {
            out.push_back(x);
            continue;
        }
        if (x.lba < r.lba) {
            out.push_back({x.lba, r.lba - x.lba});
        }
        if (r.end() < x.end()) {
            out.push_back({r.end(), x.end() - r.end()});
        }
    }
    ranges = std::move(out);
}

}  // namespace block_store_format

// ── Snapshot tracking files (task 27c, design "Phase 2: snapshots") ─────────
//
// Beside `data` and `meta`, once the stripe group turns tracking on:
//
//   changes   one bit per column chunk, set before a write, a zero or a
//             lost record first changes the chunk since the last cut
//             (durable before the change itself is made):
//     [0, 64)       magic u64 "KHCHANGE" | version u16 = 1 |
//                   chunk_shift u8 (log2 of the chunk's blocks) | 0 u8 |
//                   0 u32 | chunk_count u64 | 0 [32] | crc32c u32 at 60
//     [4096, ...)   the bitmap, bit c % 8 of byte c / 8
//   cut<slot>/  an open cut (slot 0 to max_open_cuts - 1):
//     state         written last, once, durable before the cut is used:
//       [0, 64)     magic u64 "KHCUTSTA" | version u16 = 1 | kind u8 |
//                   0 u8 | 0 u32 | cut_id u64 | index u64 |
//                   chunk_count u64 | 0 [20] | crc32c u32 at 60 over the
//                   header's first 60 bytes and the bitmap
//       [64, ...)   the pending bitmap: the chunks the cut must upload
//     preserved     bitmap of the pending chunks copied aside
//     frozen.data   the copies, at the same offsets as `data` and `meta`
//     frozen.meta   (sparse: only preserved chunks hold anything)
//
// A cut directory missing a file, or with a state that does not decode,
// is one begin_cut() never finished or end_cut() was removing: open()
// removes it.
namespace snapshot_format {

inline constexpr std::uint64_t hydration_magic = 0x5441'5244'5948'484B;  // "KHHYDRAT"
inline constexpr std::uint64_t changes_magic = 0x4547'4E41'4843'484B;    // "KHCHANGE"
inline constexpr std::uint64_t cut_magic = 0x4154'5354'5543'484B;        // "KHCUTSTA"
inline constexpr std::uint16_t version = 1;
inline constexpr std::size_t header_size = 64;
inline constexpr std::size_t crc_at = 60;
inline constexpr std::uint64_t changes_bitmap_offset = 4096;
inline constexpr std::size_t max_open_cuts = 4;
inline constexpr std::uint8_t max_chunk_shift = 22 - 9;  // 4 MiB of 512-byte blocks
inline constexpr std::uint8_t kind_snapshot = 1;
inline constexpr std::uint8_t kind_clone = 2;

[[nodiscard]] inline auto bitmap_bytes(std::uint64_t chunks) noexcept -> std::size_t {
    return static_cast<std::size_t>((chunks + 7) / 8);
}
[[nodiscard]] inline auto bit(std::span<const std::uint8_t> map, std::uint64_t c) noexcept -> bool {
    return (map[c / 8] & (1U << (c % 8))) != 0;
}
inline auto set_bit(std::span<std::uint8_t> map, std::uint64_t c) noexcept -> void {
    map[c / 8] = static_cast<std::uint8_t>(map[c / 8] | (1U << (c % 8)));
}
// Chunks of `capacity` blocks in chunks of 2^shift blocks.
[[nodiscard]] constexpr auto chunk_count(std::uint64_t capacity, std::uint8_t shift) noexcept
    -> std::uint64_t {
    return (capacity + (std::uint64_t{1} << shift) - 1) >> shift;
}
// Whether any bit past `chunks` is set (they must not be).
[[nodiscard]] inline auto stray_bits(std::span<const std::uint8_t> map,
                                     std::uint64_t chunks) noexcept -> bool {
    return chunks % 8 != 0 && !map.empty() && (map.back() >> (chunks % 8)) != 0;
}

inline auto put_crc(std::span<std::byte> header, std::uint32_t crc) noexcept -> void {
    for (std::size_t i = 0; i < 4; ++i) {
        header[crc_at + i] = static_cast<std::byte>((crc >> (8U * i)) & 0xFFU);
    }
}
[[nodiscard]] inline auto get_crc(std::span<const std::byte> header) noexcept -> std::uint32_t {
    std::uint32_t crc = 0;
    for (std::size_t i = 0; i < 4; ++i) {
        crc |= std::to_integer<std::uint32_t>(header[crc_at + i]) << (8U * i);
    }
    return crc;
}
[[nodiscard]] inline auto all_zero(std::span<const std::byte> b) noexcept -> bool {
    return std::ranges::all_of(b, [](std::byte x) { return x == std::byte{0}; });
}

[[nodiscard]] inline auto encode_changes_header(std::uint8_t chunk_shift, std::uint64_t chunks)
    -> std::array<std::byte, header_size> {
    std::array<std::byte, header_size> h{};
    std::vector<std::byte> buf;
    ak::wire::Writer w{buf};
    w.le64(changes_magic);
    w.le16(version);
    w.u8(chunk_shift);
    w.u8(0);
    w.le32(0);
    w.le64(chunks);
    std::memcpy(h.data(), buf.data(), buf.size());
    put_crc(h, ak::crc32c::of(std::span{h}.first(crc_at)));
    return h;
}

// The chunk shift, if the header is valid for a store of `capacity`
// blocks. Strict: every reserved byte zero.
[[nodiscard]] inline auto decode_changes_header(std::span<const std::byte> h,
                                                std::uint64_t capacity)
    -> std::optional<std::uint8_t> {
    if (h.size() != header_size || ak::crc32c::of(h.first(crc_at)) != get_crc(h)) {
        return std::nullopt;
    }
    ak::wire::Reader r{h.first(crc_at)};
    const auto m = r.le64();
    const auto v = r.le16();
    const auto shift = r.u8();
    const auto z0 = r.u8();
    const auto z1 = r.le32();
    const auto n = r.le64();
    if (!m || !v || !shift || !z0 || !z1 || !n || *m != changes_magic || *v != version ||
        *z0 != 0 || *z1 != 0 || *shift > max_chunk_shift || *n != chunk_count(capacity, *shift) ||
        !all_zero(r.rest())) {
        return std::nullopt;
    }
    return *shift;
}

// `hydration` (task 28b), beside `changes`, the same way:
//   [0, 64)       magic u64 "KHHYDRAT" | version u16 = 1 |
//                 chunk_shift u8 | 0 u8 | 0 u32 | chunk_count u64 |
//                 source_chunks u64 (chunks the source holds, not holes) |
//                 0 [24] | crc32c u32 at 60
//   [4096, ...)   the bitmap, set = hydrated
struct HydrationHeader {
    std::uint8_t chunk_shift{0};
    std::uint64_t source_chunks{0};
};

[[nodiscard]] inline auto encode_hydration_header(const HydrationHeader& hh, std::uint64_t chunks)
    -> std::array<std::byte, header_size> {
    std::array<std::byte, header_size> h{};
    std::vector<std::byte> buf;
    ak::wire::Writer w{buf};
    w.le64(hydration_magic);
    w.le16(version);
    w.u8(hh.chunk_shift);
    w.u8(0);
    w.le32(0);
    w.le64(chunks);
    w.le64(hh.source_chunks);
    std::memcpy(h.data(), buf.data(), buf.size());
    put_crc(h, ak::crc32c::of(std::span{h}.first(crc_at)));
    return h;
}

[[nodiscard]] inline auto decode_hydration_header(std::span<const std::byte> h,
                                                  std::uint64_t capacity)
    -> std::optional<HydrationHeader> {
    if (h.size() != header_size || ak::crc32c::of(h.first(crc_at)) != get_crc(h)) {
        return std::nullopt;
    }
    ak::wire::Reader r{h.first(crc_at)};
    const auto m = r.le64();
    const auto v = r.le16();
    const auto shift = r.u8();
    const auto z0 = r.u8();
    const auto z1 = r.le32();
    const auto n = r.le64();
    const auto src = r.le64();
    if (!m || !v || !shift || !z0 || !z1 || !n || !src || *m != hydration_magic || *v != version ||
        *z0 != 0 || *z1 != 0 || *shift > max_chunk_shift || *n != chunk_count(capacity, *shift) ||
        *src > *n || !all_zero(r.rest())) {
        return std::nullopt;
    }
    return HydrationHeader{*shift, *src};
}

// A state file's CRC: over its header's first 60 bytes and its bitmap.
[[nodiscard]] inline auto state_crc(std::span<const std::byte> s) noexcept -> std::uint32_t {
    namespace c = ak::crc32c;
    return c::finish(c::extend(c::extend(c::init, s.first(crc_at)), s.subspan(header_size)));
}

// A cut's state file: its header, then its pending bitmap.
[[nodiscard]] inline auto encode_cut_state(std::uint8_t kind, std::uint64_t cut_id,
                                           std::uint64_t index,
                                           std::span<const std::uint8_t> pending,
                                           std::uint64_t chunks) -> std::vector<std::byte> {
    std::vector<std::byte> out;
    ak::wire::Writer w{out};
    w.le64(cut_magic);
    w.le16(version);
    w.u8(kind);
    w.u8(0);
    w.le32(0);
    w.le64(cut_id);
    w.le64(index);
    w.le64(chunks);
    out.resize(header_size);
    const auto bits = std::as_bytes(pending);
    out.insert(out.end(), bits.begin(), bits.end());
    put_crc(out, state_crc(out));
    return out;
}

struct CutState {
    std::uint8_t kind{0};
    std::uint64_t cut_id{0};
    std::uint64_t index{0};
    std::vector<std::uint8_t> pending;
};

// Strict, for a store with `chunks` chunks.
[[nodiscard]] inline auto decode_cut_state(std::span<const std::byte> s, std::uint64_t chunks)
    -> std::optional<CutState> {
    if (s.size() != header_size + bitmap_bytes(chunks)) {
        return std::nullopt;
    }
    if (state_crc(s) != get_crc(s)) {
        return std::nullopt;
    }
    ak::wire::Reader r{s.first(crc_at)};
    const auto m = r.le64();
    const auto v = r.le16();
    const auto kind = r.u8();
    const auto z0 = r.u8();
    const auto z1 = r.le32();
    const auto id = r.le64();
    const auto index = r.le64();
    const auto n = r.le64();
    if (!m || !v || !kind || !z0 || !z1 || !id || !index || !n || *m != cut_magic ||
        *v != version || (*kind != kind_snapshot && *kind != kind_clone) || *z0 != 0 || *z1 != 0 ||
        *id == 0 || *n != chunks || !all_zero(r.rest())) {
        return std::nullopt;
    }
    CutState out{*kind, *id, *index, {}};
    const auto bits = s.subspan(header_size);
    out.pending.resize(bits.size());
    std::memcpy(out.pending.data(), bits.data(), bits.size());
    if (stray_bits(out.pending, chunks)) {
        return std::nullopt;
    }
    return out;
}

}  // namespace snapshot_format

// The kinds of cut (design "The cut"): a snapshot cut uploads the chunks
// changed since the last one; a clone cut keeps every written chunk for
// a clone to hydrate from.
enum class CutKind : std::uint8_t {
    snapshot = snapshot_format::kind_snapshot,
    clone = snapshot_format::kind_clone,
};

// An open cut as the store knows it.
struct CutInfo {
    std::uint64_t cut_id{0};
    std::uint64_t index{0};  // the log index of its `cut` entry
    CutKind kind{CutKind::snapshot};
    friend constexpr auto operator==(const CutInfo&, const CutInfo&) -> bool = default;
};

// A chunk still to hydrate at its cut (task 28): in its frozen view a
// block never written reads as zeros with CRC 0, and stands for the
// source's block. Whether `out` holds any such block.
[[nodiscard]] inline auto any_unwritten(std::span<const std::byte> out,
                                        std::span<const std::uint32_t> crcs) -> bool {
    const auto bs = crcs.empty() ? 0 : out.size() / crcs.size();
    for (std::size_t i = 0; i < crcs.size(); ++i) {
        if (crcs[i] == 0 && std::ranges::all_of(out.subspan(i * bs, bs),
                                                [](std::byte b) { return b == std::byte{0}; })) {
            return true;
        }
    }
    return false;
}

// Fills those blocks of `out` from `source`, the source's column chunk
// (empty: a hole, whose blocks are zeros already), starting `offset`
// blocks into it, with their CRC32Cs; written blocks stay as they are.
// False if `source` is too short to hold them.
[[nodiscard]] inline auto fill_unwritten(std::span<const std::byte> source, std::uint64_t offset,
                                         std::span<std::byte> out, std::span<std::uint32_t> crcs)
    -> bool {
    if (source.empty() || crcs.empty()) {
        return true;
    }
    const auto bs = out.size() / crcs.size();
    if (source.size() < (offset + crcs.size()) * bs) {
        return false;
    }
    for (std::size_t i = 0; i < crcs.size(); ++i) {
        const auto block = out.subspan(i * bs, bs);
        if (crcs[i] != 0 ||
            !std::ranges::all_of(block, [](std::byte b) { return b == std::byte{0}; })) {
            continue;
        }
        const auto from = source.subspan((offset + i) * bs, bs);
        if (std::ranges::all_of(from, [](std::byte b) { return b == std::byte{0}; })) {
            continue;  // zeros either way: left unwritten, so a hole stays one
        }
        std::ranges::copy(from, block.begin());
        crcs[i] = ak::crc32c::of(from);
    }
    return true;
}

class BlockStore {
public:
    // What read() found: the blocks it could not vouch for, by LBA (an EIO
    // reading their data, or data that does not match their CRC32C).
    using BadBlocks = std::vector<std::uint64_t>;

    // A new, empty replica in `dir`, which must not exist.
    [[nodiscard]] static auto create(FileLayer& files, const std::filesystem::path& dir,
                                     BlockStoreConfig config)
        -> std::expected<std::unique_ptr<BlockStore>, StoreError> {
        namespace f = block_store_format;
        if (!f::block_shift(config.block_size) || config.capacity_blocks == 0 ||
            config.capacity_blocks > f::max_capacity_blocks) {
            return std::unexpected(StoreError::bad_request);
        }
        if (auto r = files.make_dir(dir); !r) {
            return std::unexpected(r.error() == EEXIST ? StoreError::exists : StoreError::failed);
        }
        auto data = files.open(dir / data_name, true);
        auto meta = files.open(dir / meta_name, true);
        if (!data || !meta) {
            return std::unexpected(StoreError::failed);
        }
        BlockStoreHeader h{config, 1, 0, {}};
        const auto slot = f::encode_header(h);
        if (!(*data)->truncate(config.capacity_blocks * config.block_size) ||
            !(*meta)->truncate(f::entries_offset + config.capacity_blocks * f::entry_size) ||
            !(*meta)->pwrite(slot_offset(h.seq), slot) || !(*data)->sync() || !(*meta)->sync() ||
            !files.sync_dir(dir)) {
            return std::unexpected(StoreError::failed);
        }
        auto fs_block = files.block_size(dir);
        return std::unique_ptr<BlockStore>{new BlockStore{files, dir, std::move(h),
                                                          std::move(*data), std::move(*meta),
                                                          fs_block.value_or(config.block_size)}};
    }

    [[nodiscard]] static auto open(FileLayer& files, const std::filesystem::path& dir)
        -> std::expected<std::unique_ptr<BlockStore>, StoreError> {
        namespace f = block_store_format;
        auto data = files.open(dir / data_name, false);
        auto meta = files.open(dir / meta_name, false);
        if (!data || !meta) {
            return std::unexpected(StoreError::bad_meta);
        }
        std::optional<BlockStoreHeader> best;
        std::vector<std::byte> slot(f::slot_size);
        for (std::size_t i = 0; i < f::slot_count; ++i) {
            if (!(*meta)->pread(i * f::slot_size, slot)) {
                return std::unexpected(StoreError::failed);
            }
            auto h = f::decode_header(slot);
            if (h && h->seq % f::slot_count == i && (!best || h->seq > best->seq)) {
                best = std::move(h);
            }
        }
        if (!best) {
            return std::unexpected(StoreError::bad_meta);
        }
        const auto& c = best->config;
        auto data_size = (*data)->size();
        auto meta_size = (*meta)->size();
        if (!data_size || !meta_size || *data_size != c.capacity_blocks * c.block_size ||
            *meta_size != f::entries_offset + c.capacity_blocks * f::entry_size) {
            return std::unexpected(StoreError::bad_meta);
        }
        auto fs_block = files.block_size(dir);
        std::unique_ptr<BlockStore> store{new BlockStore{files, dir, std::move(*best),
                                                         std::move(*data), std::move(*meta),
                                                         fs_block.value_or(c.block_size)}};
        if (auto r = store->count_written(); !r) {
            return std::unexpected(r.error());
        }
        if (auto r = store->load_tracking(); !r) {
            return std::unexpected(r.error());
        }
        if (auto r = store->load_hydration(); !r) {
            return std::unexpected(r.error());
        }
        return store;
    }

    // The directory and everything in it.
    [[nodiscard]] static auto destroy(FileLayer& files, const std::filesystem::path& dir)
        -> std::expected<void, StoreError> {
        if (!files.remove_all(dir)) {
            return std::unexpected(StoreError::failed);
        }
        if (dir.has_parent_path() && !files.sync_dir(dir.parent_path())) {
            return std::unexpected(StoreError::failed);
        }
        return {};
    }

    BlockStore(const BlockStore&) = delete;
    auto operator=(const BlockStore&) -> BlockStore& = delete;
    BlockStore(BlockStore&&) = delete;
    auto operator=(BlockStore&&) -> BlockStore& = delete;
    ~BlockStore() = default;

    [[nodiscard]] auto config() const noexcept -> const BlockStoreConfig& { return _header.config; }
    [[nodiscard]] auto block_size() const noexcept -> std::uint32_t {
        return _header.config.block_size;
    }
    [[nodiscard]] auto capacity_blocks() const noexcept -> std::uint64_t {
        return _header.config.capacity_blocks;
    }
    [[nodiscard]] auto failed() const noexcept -> bool { return _failed_errno != 0; }
    // Whether sync() has anything to make durable.
    [[nodiscard]] auto needs_sync() const noexcept -> bool {
        return _dirty || _header_dirty || _changes_dirty || _hydration_dirty;
    }
    // The errno of the failure; 0 while the store is healthy.
    [[nodiscard]] auto failure() const noexcept -> int { return _failed_errno; }
    // Blocks holding written data (allocated bytes = this * block size).
    [[nodiscard]] auto written_blocks() const noexcept -> std::uint64_t { return _written_blocks; }
    // Bytes the replica occupies on its drive: data and meta, as the file
    // system counts them (Requirement 4.6's per-replica allocated bytes).
    [[nodiscard]] auto physical_bytes() const -> std::expected<std::uint64_t, StoreError> {
        auto d = _data->allocated_bytes();
        auto m = _meta->allocated_bytes();
        if (!d || !m) {
            return std::unexpected(StoreError::failed);
        }
        auto total = *d + *m;
        std::vector<const File*> more;
        if (_changes) {
            more.push_back(_changes.get());
        }
        if (_hydration) {
            more.push_back(_hydration.get());
        }
        for (const auto& c : _cuts) {
            more.insert(more.end(),
                        {c.preserved_file.get(), c.frozen_data.get(), c.frozen_meta.get()});
        }
        for (const auto* f : more) {
            auto b = f->allocated_bytes();
            if (!b) {
                return std::unexpected(StoreError::failed);
            }
            total += *b;
        }
        return total;
    }

    // Records a failure the store did not see itself (the Raft log's
    // device, a fail-slow verdict). Keeps the first errno.
    auto mark_failed(int err) noexcept -> void {
        if (_failed_errno == 0) {
            _failed_errno = err != 0 ? err : EIO;
        }
    }

    // How many bytes beyond a write's own needs must stay free on the
    // drive (other replicas, the log, meta growth). Not persisted.
    auto set_space_reserve(std::uint64_t bytes) noexcept -> void { _space_reserve = bytes; }

    // Whether writing [lba, lba + blocks) fits: blocks already written need
    // no space; the rest need room on the drive beyond the reserve.
    [[nodiscard]] auto check_space(std::uint64_t lba, std::uint64_t blocks)
        -> std::expected<void, StoreError> {
        if (auto r = usable(lba, blocks); !r) {
            return r;
        }
        auto entries = read_entries(lba, blocks);
        if (!entries) {
            return std::unexpected(entries.error());
        }
        std::uint64_t fresh = 0;
        for (const auto& e : *entries) {
            fresh += (e.flags & block_store_format::flag_written) != 0 ? 0 : 1;
        }
        if (fresh == 0) {
            return {};
        }
        auto free = _files->free_bytes(_dir);
        if (!free) {
            return fail(free.error());
        }
        // Whole file-system blocks for the data, plus the meta pages the
        // entries may add.
        const auto need = round_up(fresh * block_size(), _fs_block) +
                          round_up(fresh * block_store_format::entry_size, _fs_block);
        if (need > *free || *free - need < _space_reserve) {
            return std::unexpected(StoreError::no_space);
        }
        return {};
    }

    // Writes whole blocks at `lba` in place, with their CRC32Cs (checked
    // here; a mismatch changes nothing). Durable at the next sync().
    [[nodiscard]] auto write(std::uint64_t lba, std::span<const std::byte> data,
                             std::span<const std::uint32_t> crcs)
        -> std::expected<void, StoreError> {
        return store_blocks(lba, data, crcs, true);
    }

    // Fills the blocks of [lba, ...) that were never written (or were
    // zeroed since), leaving written ones as they are: a mirror
    // migration's copier (task 18), and a sourced volume's hydration
    // (task 28b; mark_hydrated() says when a chunk is complete). Returns
    // how many blocks it filled.
    [[nodiscard]] auto hydrate(std::uint64_t lba, std::span<const std::byte> data,
                               std::span<const std::uint32_t> crcs)
        -> std::expected<std::uint64_t, StoreError> {
        if (auto r = check_payload(lba, data, crcs); !r) {
            return std::unexpected(r.error());
        }
        auto entries = read_entries(lba, crcs.size());
        if (!entries) {
            return std::unexpected(entries.error());
        }
        const auto fills = [&](std::size_t i) { return (*entries)[i].flags == 0; };
        std::optional<std::size_t> lo;
        std::size_t hi = 0;
        for (std::size_t i = 0; i < crcs.size(); ++i) {
            if (fills(i)) {
                lo = lo.value_or(i);
                hi = i;
            }
        }
        if (lo) {
            if (auto r = before_change(lba + *lo, hi - *lo + 1, true, false); !r) {
                return std::unexpected(r.error());
            }
        }
        std::uint64_t filled = 0;
        std::array<std::byte, block_store_format::entry_size> raw{};
        for (std::size_t i = 0; i < crcs.size(); ++i) {
            if (!fills(i)) {
                continue;
            }
            const auto b = lba + i;
            if (auto r =
                    _data->pwrite(b * block_size(), data.subspan(i * block_size(), block_size()));
                !r) {
                return fail(r.error());
            }
            block_store_format::store_entry(raw, {crcs[i], block_store_format::flag_written});
            if (auto r = _meta->pwrite(entry_offset(b), raw); !r) {
                return fail(r.error());
            }
            ++filled;
        }
        _written_blocks += filled;
        _dirty = _dirty || filled > 0;
        return filled;
    }

    // DISCARD and WRITE_ZEROES: [lba, lba + blocks) reads as zeros with
    // CRC 0 from now on, and its space is freed. Durable at the next
    // sync().
    [[nodiscard]] auto zero(std::uint64_t lba, std::uint64_t blocks)
        -> std::expected<void, StoreError> {
        if (auto r = usable(lba, blocks); !r) {
            return r;
        }
        // In pieces, so a large range never holds its entries in memory.
        static constexpr std::uint64_t piece_blocks = std::uint64_t{1} << 16U;
        for (std::uint64_t at = lba; at < lba + blocks;) {
            // Skip what holds no entry at all: nothing to clear or free.
            auto next = _meta->next_data(entry_offset(at));
            if (!next) {
                return fail(next.error());
            }
            if (!*next || **next >= entry_offset(lba + blocks)) {
                break;
            }
            const auto from = std::max(
                at, (**next - block_store_format::entries_offset) / block_store_format::entry_size);
            const auto n = std::min(piece_blocks, lba + blocks - from);
            auto entries = read_entries(from, n);
            if (!entries) {
                return std::unexpected(entries.error());
            }
            std::uint64_t gone = 0;
            for (const auto& e : *entries) {
                gone += (e.flags & block_store_format::flag_written) != 0 ? 1 : 0;
            }
            const auto held = [](const auto& e) { return e.flags != 0 || e.crc != 0; };
            const auto first = std::ranges::find_if(*entries, held);
            if (first != entries->end()) {
                // Only the chunks this clears change (a DISCARD of what
                // was never written changes nothing).
                const auto last = std::find_if(entries->rbegin(), entries->rend(), held);
                const auto lo = from + static_cast<std::uint64_t>(first - entries->begin());
                const auto hi = from + n - 1 - static_cast<std::uint64_t>(last - entries->rbegin());
                if (auto r = before_change(lo, hi - lo + 1, false, true); !r) {
                    return r;
                }
                if (auto r = _meta->punch(entry_offset(from), n * block_store_format::entry_size);
                    !r) {
                    return fail(r.error());
                }
                if (auto r = _data->punch(from * block_size(), n * block_size()); !r) {
                    return fail(r.error());
                }
                _written_blocks -= std::min(gone, _written_blocks);
                _dirty = true;
            }
            at = from + n;
        }
        return {};
    }

    // Reads blocks [lba, lba + out / block_size) and their stored CRC32Cs.
    // Returns the blocks it could not vouch for; their bytes in `out` are
    // not to be served. A never-written block reads as zeros with CRC 0.
    [[nodiscard]] auto read(std::uint64_t lba, std::span<std::byte> out,
                            std::span<std::uint32_t> crcs) -> std::expected<BadBlocks, StoreError> {
        return read_from(*_data, *_meta, lba, out, crcs);
    }

    // Records blocks as lost (command_flags::lost): their bytes are freed
    // and they read bad until written or zeroed. Durable at the next
    // sync().
    [[nodiscard]] auto mark_lost(std::uint64_t lba, std::uint64_t blocks)
        -> std::expected<void, StoreError> {
        if (auto r = usable(lba, blocks); !r) {
            return r;
        }
        auto entries = read_entries(lba, blocks);
        if (!entries) {
            return std::unexpected(entries.error());
        }
        if (auto r = before_change(lba, blocks, false, true); !r) {
            return r;
        }
        std::array<std::byte, block_store_format::entry_size> raw{};
        block_store_format::store_entry(raw, {0, block_store_format::flag_lost});
        for (std::uint64_t i = 0; i < blocks; ++i) {
            const auto e = (*entries)[i];
            if (e.flags == block_store_format::flag_lost) {
                continue;
            }
            if ((e.flags & block_store_format::flag_written) != 0) {
                --_written_blocks;
            }
            if (auto r = _data->punch((lba + i) * block_size(), block_size()); !r) {
                return fail(r.error());
            }
            if (auto r = _meta->pwrite(entry_offset(lba + i), raw); !r) {
                return fail(r.error());
            }
        }
        _dirty = true;
        return {};
    }

    // Which of `blocks` are recorded lost.
    [[nodiscard]] auto lost_blocks(std::span<const std::uint64_t> blocks)
        -> std::expected<std::vector<std::uint64_t>, StoreError> {
        std::vector<std::uint64_t> out;
        for (const auto b : blocks) {
            if (auto r = usable(b, 1); !r) {
                return std::unexpected(r.error());
            }
            auto e = read_entries(b, 1);
            if (!e) {
                return std::unexpected(e.error());
            }
            if ((*e)[0].flags == block_store_format::flag_lost) {
                out.push_back(b);
            }
        }
        return out;
    }

    // Replaces one block with a good copy from a peer (checksum repair,
    // Requirement 8.4): durable on return.
    [[nodiscard]] auto repair(std::uint64_t lba, std::span<const std::byte> block,
                              std::uint32_t crc) -> std::expected<void, StoreError> {
        const std::array<std::uint32_t, 1> crcs{crc};
        if (auto r = store_blocks(lba, block, crcs, false); !r) {
            return r;
        }
        return sync();
    }

    // Makes everything written so far durable, with the apply mark and the
    // suspect ranges as they stand. The header goes first: it only ever
    // names entries whose payloads an earlier sync made durable.
    [[nodiscard]] auto sync() -> std::expected<void, StoreError> {
        if (failed()) {
            return std::unexpected(StoreError::failed);
        }
        if (_changes_dirty) {
            if (auto r = _changes->sync(); !r) {
                return fail(r.error());
            }
            _changes_dirty = false;
        }
        if (_header_dirty) {
            if (auto r = write_header(); !r) {
                return r;
            }
        }
        if (!_dirty && !_header_dirty) {
            return sync_hydration();
        }
        if (auto r = _data->sync(); !r) {
            return fail(r.error());
        }
        if (auto r = _meta->sync(); !r) {
            return fail(r.error());
        }
        _dirty = false;
        _header_dirty = false;
        return sync_hydration();
    }

    // The highest log index whose entry the replica has applied durably.
    // set_apply_mark() takes effect at the next sync(); the caller only
    // names entries whose payloads are already durable.
    [[nodiscard]] auto apply_mark() const noexcept -> std::uint64_t { return _header.apply_mark; }
    auto set_apply_mark(std::uint64_t index) noexcept -> void {
        if (index != _header.apply_mark) {
            _header.apply_mark = index;
            _header_dirty = true;
        }
    }

    // Ranges that may hold bytes no committed entry wrote.
    [[nodiscard]] auto suspect() const noexcept -> const std::vector<BlockRange>& {
        return _header.suspect;
    }
    // Records ranges as suspect, durably, before returning: the stripe
    // group calls this before acknowledging anything after a truncation
    // or a restart with entries past the apply mark.
    [[nodiscard]] auto add_suspect(std::span<const BlockRange> ranges)
        -> std::expected<void, StoreError> {
        for (const auto& r : ranges) {
            if (auto ok = usable(r.lba, r.blocks); !ok) {
                return ok;
            }
        }
        for (const auto& r : ranges) {
            block_store_format::add_range(_header.suspect, r, block_store_format::max_suspect);
        }
        _header_dirty = true;
        return sync();
    }
    // A range the leader's reconcile rewrote: no longer suspect. Durable
    // at the next sync() (until then it stays suspect after a crash,
    // which is safe).
    [[nodiscard]] auto clear_suspect(BlockRange range) -> std::expected<void, StoreError> {
        if (auto ok = usable(range.lba, range.blocks); !ok) {
            return ok;
        }
        auto before = _header.suspect;
        block_store_format::remove_range(_header.suspect, range);
        _header_dirty = _header_dirty || before != _header.suspect;
        forget_unreadable(range);
        return {};
    }

    // Suspect ranges that are suspect only because a read of them failed
    // (see the file comment).
    [[nodiscard]] auto unreadable() const noexcept -> const std::vector<BlockRange>& {
        return _header.unreadable;
    }
    // Records ranges as suspect and unreadable, durably, before returning.
    // A range past max_unreadable is recorded only suspect.
    [[nodiscard]] auto add_unreadable(std::span<const BlockRange> ranges)
        -> std::expected<void, StoreError> {
        for (const auto& r : ranges) {
            if (auto ok = usable(r.lba, r.blocks); !ok) {
                return ok;
            }
        }
        for (const auto& r : ranges) {
            block_store_format::add_range(_header.suspect, r, block_store_format::max_suspect);
            auto next = _header.unreadable;
            block_store_format::add_range(next, r, std::numeric_limits<std::size_t>::max());
            if (next.size() <= block_store_format::max_unreadable) {
                _header.unreadable = std::move(next);
            }
        }
        _header_dirty = true;
        return sync();
    }
    // `range` is no longer suspect only because a read failed (something
    // else made it suspect, or it settled). Durable at the next sync(),
    // which the caller's add_suspect() makes at once; never narrower than
    // safe, since a split past max_unreadable drops ranges.
    auto forget_unreadable(BlockRange range) -> void {
        if (range.blocks == 0 || _header.unreadable.empty()) {
            return;
        }
        auto before = _header.unreadable;
        block_store_format::remove_range(_header.unreadable, range);
        while (_header.unreadable.size() > block_store_format::max_unreadable) {
            _header.unreadable.pop_back();
        }
        _header_dirty = _header_dirty || before != _header.unreadable;
    }

    // Whether any block of [lba, lba + blocks) holds written data.
    [[nodiscard]] auto written(std::uint64_t lba, std::uint64_t blocks)
        -> std::expected<bool, StoreError> {
        auto next = next_written(lba);
        if (!next) {
            return std::unexpected(next.error());
        }
        return next->has_value() && **next < lba + blocks;
    }

    // The first written block at or after `lba`, skipping holes in meta
    // without reading them: what region copy and rebuild walk.
    [[nodiscard]] auto next_written(std::uint64_t lba)
        -> std::expected<std::optional<std::uint64_t>, StoreError> {
        static constexpr std::uint64_t scan_blocks = std::uint64_t{1} << 12U;
        if (failed()) {
            return std::unexpected(StoreError::failed);
        }
        auto at = lba;
        while (at < capacity_blocks()) {
            auto next = _meta->next_data(entry_offset(at));
            if (!next) {
                return fail(next.error());
            }
            if (!*next) {
                return std::optional<std::uint64_t>{};
            }
            const auto from = std::max(
                at, (**next - block_store_format::entries_offset) / block_store_format::entry_size);
            if (from >= capacity_blocks()) {
                break;
            }
            const auto n = std::min(scan_blocks, capacity_blocks() - from);
            auto entries = read_entries(from, n);
            if (!entries) {
                return std::unexpected(entries.error());
            }
            for (std::size_t i = 0; i < entries->size(); ++i) {
                // Lost blocks count: they are not zeros, and a rebuild
                // must carry their state, not skip them as sparse.
                if ((*entries)[i].flags != 0) {
                    return std::optional<std::uint64_t>{from + i};
                }
            }
            at = from + n;
        }
        return std::optional<std::uint64_t>{};
    }

    // ── Hydration (task 28b; design "Phase 2: restore, hydration and
    // clones") ──────────────────────────────────────────────────────────────
    //
    // A sourced volume's replica knows which column chunks hold their
    // source content. The leader asks before it appends: a read that
    // touches a never-written block of an unhydrated chunk waits for that
    // chunk (read_waits_for), and so does a zero that touches an
    // unhydrated chunk at all (zero_waits_for), because a zeroed block is
    // unwritten and a later hydrate would fill it with the old content.
    // A write needs no wait: hydrate never overwrites it.

    // Turns hydration on with column chunks of `chunk_blocks` blocks;
    // `hydrated` is the starting bitmap (bitmap_bytes(chunks) bytes, set
    // for every chunk the source holds as a hole). Durable on return.
    // Again with the same chunk size it changes nothing (a restart sees
    // the layout again): the bitmap on disk is newer than the source's.
    [[nodiscard]] auto enable_hydration(std::uint64_t chunk_blocks,
                                        std::span<const std::uint8_t> hydrated)
        -> std::expected<void, StoreError> {
        namespace s = snapshot_format;
        if (failed()) {
            return std::unexpected(StoreError::failed);
        }
        if (!std::has_single_bit(chunk_blocks) ||
            std::countr_zero(chunk_blocks) > s::max_chunk_shift) {
            return std::unexpected(StoreError::bad_request);
        }
        const auto shift = static_cast<std::uint8_t>(std::countr_zero(chunk_blocks));
        if (_hydration) {
            if (shift != _hydration_header.chunk_shift) {
                return std::unexpected(StoreError::bad_request);
            }
            return {};
        }
        const auto chunks = s::chunk_count(capacity_blocks(), shift);
        if (hydrated.size() != s::bitmap_bytes(chunks) || s::stray_bits(hydrated, chunks)) {
            return std::unexpected(StoreError::bad_request);
        }
        std::vector<std::uint8_t> bits(hydrated.begin(), hydrated.end());
        const auto unhydrated = count_clear(bits, chunks);
        const s::HydrationHeader hh{shift, unhydrated};
        auto file = _files->open(_dir / hydration_name, true);
        if (!file) {
            return fail(file.error());
        }
        // The bitmap, then the header, as for `changes`.
        if (auto r = (*file)->truncate(0); !r) {
            return fail(r.error());
        }
        if (auto r = (*file)->pwrite(s::changes_bitmap_offset, std::as_bytes(std::span{bits}));
            !r) {
            return fail(r.error());
        }
        if (auto r = (*file)->sync(); !r) {
            return fail(r.error());
        }
        if (auto r = (*file)->pwrite(0, s::encode_hydration_header(hh, chunks)); !r) {
            return fail(r.error());
        }
        if (auto r = (*file)->sync(); !r) {
            return fail(r.error());
        }
        if (auto r = _files->sync_dir(_dir); !r) {
            return fail(r.error());
        }
        _hydration_header = hh;
        _hydration_bits = std::move(bits);
        _unhydrated = unhydrated;
        _hydration = std::move(*file);
        return {};
    }

    [[nodiscard]] auto hydrating() const noexcept -> bool { return _hydration != nullptr; }
    // Blocks per hydration chunk (1 while not hydrating).
    [[nodiscard]] auto hydration_chunk_blocks() const noexcept -> std::uint64_t {
        return std::uint64_t{1} << _hydration_header.chunk_shift;
    }
    // Whether column chunk `c` holds its source content (always, for a
    // volume with no source).
    [[nodiscard]] auto hydrated(std::uint64_t c) const noexcept -> bool {
        return !_hydration ||
               c >=
                   snapshot_format::chunk_count(capacity_blocks(), _hydration_header.chunk_shift) ||
               snapshot_format::bit(_hydration_bits, c);
    }
    // The hydration bitmap, a bit per column chunk set once it holds its
    // source content (empty while not hydrating): what a group snapshot
    // carries to a replica that joins mid-copy.
    [[nodiscard]] auto hydration_bitmap() const noexcept -> std::span<const std::uint8_t> {
        return _hydration ? std::span<const std::uint8_t>{_hydration_bits}
                          : std::span<const std::uint8_t>{};
    }
    [[nodiscard]] auto hydration_chunk_shift() const noexcept -> std::uint8_t {
        return _hydration_header.chunk_shift;
    }
    // group_status: chunks still to fetch, and progress over the chunks
    // the source holds (whole chunks, so a short last chunk counts whole).
    [[nodiscard]] auto unhydrated_chunks() const noexcept -> std::uint64_t { return _unhydrated; }
    [[nodiscard]] auto source_bytes() const noexcept -> std::uint64_t {
        return _hydration_header.source_chunks * hydration_chunk_blocks() * block_size();
    }
    [[nodiscard]] auto hydrated_bytes() const noexcept -> std::uint64_t {
        return (_hydration_header.source_chunks - _unhydrated) * hydration_chunk_blocks() *
               block_size();
    }

    // The unhydrated chunks a read of [lba, lba + blocks) waits for: those
    // where the range touches a block never written (or zeroed). Written
    // blocks are current whatever the source holds.
    [[nodiscard]] auto read_waits_for(std::uint64_t lba, std::uint64_t blocks)
        -> std::expected<std::vector<std::uint64_t>, StoreError> {
        if (auto r = usable(lba, blocks); !r) {
            return std::unexpected(r.error());
        }
        std::vector<std::uint64_t> out;
        if (!_hydration || _unhydrated == 0 || blocks == 0) {
            return out;
        }
        const auto shift = _hydration_header.chunk_shift;
        for (auto c = lba >> shift; c <= (lba + blocks - 1) >> shift; ++c) {
            if (hydrated(c)) {
                continue;
            }
            const auto from = std::max(lba, c << shift);
            const auto to = std::min(lba + blocks, (c + 1) << shift);
            auto entries = read_entries(from, to - from);
            if (!entries) {
                return std::unexpected(entries.error());
            }
            if (std::ranges::any_of(*entries, [](const auto& e) {
                    return (e.flags & block_store_format::flag_written) == 0;
                })) {
                out.push_back(c);
            }
        }
        return out;
    }

    // The unhydrated chunks a zero of [lba, lba + blocks) waits for: every
    // one it touches.
    [[nodiscard]] auto zero_waits_for(std::uint64_t lba, std::uint64_t blocks) const
        -> std::vector<std::uint64_t> {
        std::vector<std::uint64_t> out;
        if (!_hydration || _unhydrated == 0 || blocks == 0 || lba >= capacity_blocks()) {
            return out;
        }
        const auto shift = _hydration_header.chunk_shift;
        const auto last = std::min(lba + blocks, capacity_blocks()) - 1;
        for (auto c = lba >> shift; c <= last >> shift; ++c) {
            if (!hydrated(c)) {
                out.push_back(c);
            }
        }
        return out;
    }

    // The next unhydrated chunk at or after `from` (the background
    // walker's cursor), if any.
    [[nodiscard]] auto next_unhydrated(std::uint64_t from) const noexcept
        -> std::optional<std::uint64_t> {
        if (!_hydration || _unhydrated == 0) {
            return std::nullopt;
        }
        const auto chunks =
            snapshot_format::chunk_count(capacity_blocks(), _hydration_header.chunk_shift);
        for (auto c = from; c < chunks; ++c) {
            if (!snapshot_format::bit(_hydration_bits, c)) {
                return c;
            }
        }
        return std::nullopt;
    }

    // Marks every column chunk [lba, lba + blocks) touches hydrated, durably
    // at the next sync() (an applied `hydrated` entry). The caller marks a
    // chunk only once everything the source holds for it has been stored
    // by hydrate() and committed: the bit is written after `data` and
    // `meta` are durable, so a durable bit always means durable content.
    // Marking at commit rather than at append matters, because an appended
    // entry can still be truncated and its range rewritten by a reconcile
    // from a leader that never had the source's blocks. Without hydration
    // this does nothing; a range past the end is bad_request.
    [[nodiscard]] auto mark_hydrated(std::uint64_t lba, std::uint64_t blocks)
        -> std::expected<void, StoreError> {
        if (blocks == 0 || lba >= capacity_blocks() || blocks > capacity_blocks() - lba) {
            return std::unexpected(StoreError::bad_request);
        }
        if (!_hydration) {
            return {};
        }
        const auto shift = _hydration_header.chunk_shift;
        for (auto c = lba >> shift; c <= (lba + blocks - 1) >> shift; ++c) {
            if (!snapshot_format::bit(_hydration_bits, c)) {
                snapshot_format::set_bit(_hydration_bits, c);
                --_unhydrated;
                _hydration_lo = std::min(_hydration_lo, c / 8);
                _hydration_hi = std::max(_hydration_hi, c / 8);
                _hydration_dirty = true;
            }
        }
        return {};
    }

    // ── Snapshot tracking (task 27c; design "Phase 2: snapshots") ──────────
    //
    // Once enable_changes() has been called, the store keeps a bitmap of
    // the column chunks changed since the last cut, and copies a chunk
    // aside before the first change after a cut that still has to upload
    // it, so the cut can be read as it stood for as long as it is open.
    //
    // Both are durable before the change they guard is made: the changes
    // bit before the first write, zero or lost record in its chunk since
    // the last cut, and a cut's copy (data, entries, then its preserved
    // bit) before the change that would overwrite it. So a durable change
    // always implies a durable bit and a durable copy, whatever a crash
    // keeps. Each costs one or three fsyncs on the first change to a chunk
    // in a cut interval, not on every write.
    //
    // What counts as after a cut is the log's order, not the call's: the
    // stripe group stores payloads at append, so it sets the entry index
    // before each command (set_entry_index), and only a change for an
    // entry past a cut's index copies the chunk aside for that cut.
    // hydrate() always copies (it has no entry), and is no change for
    // `changes`: it fills what the source already held. repair() neither
    // copies nor marks: it puts back the committed content (a chunk no
    // later entry changed holds that content already as of the cut).

    // Turns tracking on with column chunks of `chunk_blocks` blocks (a
    // power of two, at most max_chunk_shift). A volume with no base (made
    // empty) starts with every chunk changed, so its first cut uploads
    // everything; one made from a snapshot or a clone starts with none.
    // Durable on return; again with the same size it does nothing.
    [[nodiscard]] auto enable_changes(std::uint64_t chunk_blocks, bool all_changed)
        -> std::expected<void, StoreError> {
        namespace s = snapshot_format;
        if (failed()) {
            return std::unexpected(StoreError::failed);
        }
        if (!std::has_single_bit(chunk_blocks) ||
            std::countr_zero(chunk_blocks) > s::max_chunk_shift) {
            return std::unexpected(StoreError::bad_request);
        }
        const auto shift = static_cast<std::uint8_t>(std::countr_zero(chunk_blocks));
        if (_changes) {
            if (shift != _chunk_shift) {
                return std::unexpected(StoreError::bad_request);
            }
            return {};
        }
        const auto chunks = s::chunk_count(capacity_blocks(), shift);
        auto file = _files->open(_dir / changes_name, true);
        if (!file) {
            return fail(file.error());
        }
        std::vector<std::uint8_t> bits(s::bitmap_bytes(chunks), all_changed ? 0xFF : 0);
        if (all_changed && chunks % 8 != 0) {
            bits.back() = static_cast<std::uint8_t>((1U << (chunks % 8)) - 1);
        }
        // The bitmap, then the header: a file without a valid header (a
        // crash in between) is not tracking yet, and is started again.
        const auto header = s::encode_changes_header(shift, chunks);
        if (auto r = (*file)->truncate(0); !r) {
            return fail(r.error());
        }
        if (auto r = (*file)->pwrite(s::changes_bitmap_offset, std::as_bytes(std::span{bits}));
            !r) {
            return fail(r.error());
        }
        if (auto r = (*file)->sync(); !r) {
            return fail(r.error());
        }
        if (auto r = (*file)->pwrite(0, header); !r) {
            return fail(r.error());
        }
        if (auto r = (*file)->sync(); !r) {
            return fail(r.error());
        }
        if (auto r = _files->sync_dir(_dir); !r) {
            return fail(r.error());
        }
        _chunk_shift = shift;
        _changes_bits = std::move(bits);
        _changes = std::move(*file);
        return {};
    }

    [[nodiscard]] auto tracking() const noexcept -> bool { return _changes != nullptr; }
    // Blocks per column chunk (1 until tracking is on).
    [[nodiscard]] auto chunk_blocks() const noexcept -> std::uint64_t {
        return std::uint64_t{1} << _chunk_shift;
    }
    [[nodiscard]] auto chunk_count() const noexcept -> std::uint64_t {
        return snapshot_format::chunk_count(capacity_blocks(), _chunk_shift);
    }
    // Whether chunk `c` changed since the last cut.
    [[nodiscard]] auto changed(std::uint64_t c) const noexcept -> bool {
        return _changes && c < chunk_count() && snapshot_format::bit(_changes_bits, c);
    }

    // The log index of the entry whose command the next calls store (see
    // above). Left alone, every change counts as after every open cut,
    // which is safe: it only copies more.
    auto set_entry_index(std::uint64_t index) noexcept -> void { _entry_index = index; }

    // Opens a cut for the `cut` entry at log index `index`. Its pending
    // chunks are the changed ones for a snapshot cut, every written one
    // for a clone cut; `changes` starts again empty. Durable on return
    // (the cleared bitmap at the next sync: until then a crash keeps the
    // old bits, a superset, which only uploads more). A cut already open
    // under `cut_id` (its entry stored again) is left as it is.
    [[nodiscard]] auto begin_cut(std::uint64_t cut_id, std::uint64_t index, CutKind kind)
        -> std::expected<void, StoreError> {
        namespace s = snapshot_format;
        if (failed()) {
            return std::unexpected(StoreError::failed);
        }
        if (!_changes || cut_id == 0 || (kind != CutKind::snapshot && kind != CutKind::clone)) {
            return std::unexpected(StoreError::bad_request);
        }
        if (find_cut(cut_id) != nullptr) {
            return {};
        }
        std::size_t slot = 0;
        while (slot < s::max_open_cuts &&
               std::ranges::any_of(_cuts, [&](const Cut& c) { return c.slot == slot; })) {
            ++slot;
        }
        if (slot == s::max_open_cuts) {
            return std::unexpected(StoreError::bad_request);
        }
        const auto chunks = chunk_count();
        Cut cut{.info = {cut_id, index, kind},
                .slot = slot,
                .pending = _changes_bits,
                .preserved = std::vector<std::uint8_t>(s::bitmap_bytes(chunks), 0),
                .unhydrated = std::nullopt,
                .preserved_file = nullptr,
                .frozen_data = nullptr,
                .frozen_meta = nullptr};
        if (kind == CutKind::clone) {
            std::ranges::fill(cut.pending, std::uint8_t{0});
            for (std::uint64_t at = 0; at < capacity_blocks();) {
                auto next = next_written(at);
                if (!next) {
                    return std::unexpected(next.error());
                }
                if (!*next) {
                    break;
                }
                const auto c = **next >> _chunk_shift;
                s::set_bit(cut.pending, c);
                at = (c + 1) << _chunk_shift;
            }
        }
        if (auto r = make_cut_files(cut); !r) {
            return r;
        }
        _cuts.push_back(std::move(cut));
        if (std::ranges::any_of(_changes_bits, [](std::uint8_t b) { return b != 0; })) {
            std::ranges::fill(_changes_bits, std::uint8_t{0});
            if (auto r = _changes->pwrite(s::changes_bitmap_offset,
                                          std::as_bytes(std::span{_changes_bits}));
                !r) {
                return fail(r.error());
            }
            _changes_dirty = true;
        }
        return {};
    }

    // Marks the chunks of [lba, lba + blocks) changed, durably, without
    // copying anything aside: for content that may have changed in ways
    // the store did not see (a stripe group installing a leader's
    // snapshot over regions it missed).
    [[nodiscard]] auto mark_changed(std::uint64_t lba, std::uint64_t blocks)
        -> std::expected<void, StoreError> {
        if (auto r = usable(lba, blocks); !r) {
            return r;
        }
        if (!_changes) {
            return {};
        }
        return mark_bits(lba >> _chunk_shift, (lba + blocks - 1) >> _chunk_shift);
    }

    // The open cuts, by log index.
    [[nodiscard]] auto cuts() const -> std::vector<CutInfo> {
        std::vector<CutInfo> out;
        out.reserve(_cuts.size());
        for (const auto& c : _cuts) {
            out.push_back(c.info);
        }
        std::ranges::sort(out, {}, &CutInfo::index);
        return out;
    }

    // The chunks an open cut must upload, in order.
    [[nodiscard]] auto pending_chunks(std::uint64_t cut_id) const
        -> std::expected<std::vector<std::uint64_t>, StoreError> {
        const auto* cut = find_cut(cut_id);
        if (cut == nullptr) {
            return std::unexpected(StoreError::bad_request);
        }
        std::vector<std::uint64_t> out;
        for (std::uint64_t c = 0; c < chunk_count(); ++c) {
            if (snapshot_format::bit(cut->pending, c)) {
                out.push_back(c);
            }
        }
        return out;
    }

    // Closes a cut and frees its copies. One that did not complete (`ok`
    // false) gives its pending chunks back to `changes` first, durably,
    // so the next cut uploads them. Durable on return; a cut not open
    // (closed already) is fine.
    [[nodiscard]] auto end_cut(std::uint64_t cut_id, bool ok) -> std::expected<void, StoreError> {
        namespace s = snapshot_format;
        if (failed()) {
            return std::unexpected(StoreError::failed);
        }
        const auto it =
            std::ranges::find_if(_cuts, [&](const Cut& c) { return c.info.cut_id == cut_id; });
        if (it == _cuts.end()) {
            return {};
        }
        if (!ok) {
            bool more = false;
            for (std::size_t i = 0; i < _changes_bits.size(); ++i) {
                const auto merged = static_cast<std::uint8_t>(_changes_bits[i] | it->pending[i]);
                more = more || merged != _changes_bits[i];
                _changes_bits[i] = merged;
            }
            if (more || _changes_dirty) {
                if (auto r = _changes->pwrite(s::changes_bitmap_offset,
                                              std::as_bytes(std::span{_changes_bits}));
                    !r) {
                    return fail(r.error());
                }
                if (auto r = _changes->sync(); !r) {
                    return fail(r.error());
                }
                _changes_dirty = false;
            }
        }
        const auto dir = cut_dir(it->slot);
        _cuts.erase(it);
        if (auto r = _files->remove_all(dir); !r) {
            return fail(r.error());
        }
        if (auto r = _files->sync_dir(_dir); !r) {
            return fail(r.error());
        }
        return {};
    }

    // Closes, as not completed, every cut at or after log index `index`:
    // its entry was truncated, or never reached the log before a crash.
    [[nodiscard]] auto drop_cuts_from(std::uint64_t index) -> std::expected<void, StoreError> {
        for (const auto& c : cuts()) {
            if (c.index >= index) {
                if (auto r = end_cut(c.cut_id, false); !r) {
                    return r;
                }
            }
        }
        return {};
    }

    // Reads [lba, lba + out / block_size) as it stood at the cut: a chunk
    // copied aside from its copy, any other from the live store, as read()
    // does (bad blocks reported, never served). Every block must be in a
    // pending chunk: the rest are the base's, or never written.
    [[nodiscard]] auto read_frozen(std::uint64_t cut_id, std::uint64_t lba,
                                   std::span<std::byte> out, std::span<std::uint32_t> crcs)
        -> std::expected<BadBlocks, StoreError> {
        namespace s = snapshot_format;
        const auto* cut = find_cut(cut_id);
        const auto bs = block_size();
        if (cut == nullptr || out.size() % bs != 0 || crcs.size() != out.size() / bs) {
            return std::unexpected(StoreError::bad_request);
        }
        const auto blocks = crcs.size();
        if (auto r = usable(lba, blocks); !r) {
            return std::unexpected(r.error());
        }
        // A clone cut's pending set is every chunk written at the cut, so
        // any other chunk was unwritten then and reads as zeros (whatever
        // the guest wrote there since). A snapshot cut's other chunks are
        // in the group's base part, not here.
        const bool clone = cut->info.kind == CutKind::clone;
        for (auto c = lba >> _chunk_shift; c <= (lba + blocks - 1) >> _chunk_shift; ++c) {
            if (!clone && !s::bit(cut->pending, c)) {
                return std::unexpected(StoreError::bad_request);
            }
        }
        BadBlocks bad;
        for (std::uint64_t at = lba; at < lba + blocks;) {
            const auto c = at >> _chunk_shift;
            const auto end = std::min(lba + blocks, (c + 1) << _chunk_shift);
            const auto part = out.subspan((at - lba) * bs, (end - at) * bs);
            const auto part_crcs = crcs.subspan(at - lba, end - at);
            if (!s::bit(cut->pending, c)) {
                std::ranges::fill(part, std::byte{0});
                std::ranges::fill(part_crcs, std::uint32_t{0});  // unwritten, as read_from says
                at = end;
                continue;
            }
            auto r = s::bit(cut->preserved, c)
                         ? read_from(*cut->frozen_data, *cut->frozen_meta, at, part, part_crcs)
                         : read_from(*_data, *_meta, at, part, part_crcs);
            if (!r) {
                return std::unexpected(r.error());
            }
            bad.insert(bad.end(), r->begin(), r->end());
            at = end;
        }
        return bad;
    }

    // ── snapshots of a volume still hydrating (task 28) ─────────────────────
    //
    // In a frozen view, a block never written reads as zeros. In a chunk
    // that was hydrated at the cut that is what it held (a hole of the
    // source, or a block the guest zeroed); in one that was not, it held
    // the source's content, which the upload must fetch. hydrate() copies
    // a chunk aside before filling it, so the frozen view keeps the chunk
    // as it stood either way: only the chunk's hydration bit at the cut
    // tells the two apart. The bit as of the cut is the one after every
    // entry before the cut's applied, which is when the stripe group
    // applies the cut entry (at append, a follower may not have applied
    // a `hydrated` entry before it yet).

    // Records, durably, which chunks are not hydrated as of now, for open
    // cut `cut_id`. Again for the same cut it changes nothing (a replayed
    // log applies the cut entry again, later bits set). A store not
    // hydrating records that none are.
    [[nodiscard]] auto capture_cut_hydration(std::uint64_t cut_id)
        -> std::expected<void, StoreError> {
        namespace s = snapshot_format;
        if (failed()) {
            return std::unexpected(StoreError::failed);
        }
        const auto it =
            std::ranges::find_if(_cuts, [&](const Cut& c) { return c.info.cut_id == cut_id; });
        if (it == _cuts.end() || it->unhydrated) {
            return {};
        }
        const auto chunks = chunk_count();
        std::vector<std::uint8_t> bits(s::bitmap_bytes(chunks), 0);
        if (_hydration) {
            if (_hydration_header.chunk_shift != _chunk_shift) {
                return std::unexpected(StoreError::bad_request);
            }
            for (std::uint64_t c = 0; c < chunks; ++c) {
                if (!hydrated(c)) {
                    s::set_bit(bits, c);
                }
            }
        }
        const auto dir = cut_dir(it->slot);
        auto f = _files->open(dir / unhydrated_name, true);
        if (!f) {
            return fail(f.error());
        }
        if (auto r = (*f)->pwrite(0, std::as_bytes(std::span{bits})); !r) {
            return fail(r.error());
        }
        if (auto r = (*f)->sync(); !r) {
            return fail(r.error());
        }
        if (auto r = _files->sync_dir(dir); !r) {
            return fail(r.error());
        }
        it->unhydrated = std::move(bits);
        return {};
    }

    // Whether chunk `c` was not yet hydrated at open cut `cut_id`. A store
    // not hydrating answers false before any capture; a hydrating one
    // cannot answer until the cut entry applied (bad_request).
    [[nodiscard]] auto unhydrated_at_cut(std::uint64_t cut_id, std::uint64_t c) const
        -> std::expected<bool, StoreError> {
        const auto* cut = find_cut(cut_id);
        if (cut == nullptr || c >= chunk_count()) {
            return std::unexpected(StoreError::bad_request);
        }
        if (!cut->unhydrated) {
            if (_hydration) {
                return std::unexpected(StoreError::bad_request);
            }
            return false;
        }
        return snapshot_format::bit(*cut->unhydrated, c);
    }

private:
    static constexpr const char* data_name = "data";
    static constexpr const char* meta_name = "meta";
    static constexpr const char* changes_name = "changes";
    static constexpr const char* hydration_name = "hydration";
    static constexpr const char* state_name = "state";
    static constexpr const char* preserved_name = "preserved";
    static constexpr const char* frozen_data_name = "frozen.data";
    static constexpr const char* frozen_meta_name = "frozen.meta";
    static constexpr const char* unhydrated_name = "unhydrated";

    BlockStore(FileLayer& files, std::filesystem::path dir, BlockStoreHeader header,
               std::unique_ptr<File> data, std::unique_ptr<File> meta, std::uint64_t fs_block)
        : _files{&files},
          _dir{std::move(dir)},
          _header{std::move(header)},
          _data{std::move(data)},
          _meta{std::move(meta)},
          _fs_block{std::max<std::uint64_t>(fs_block, 1)} {}

    [[nodiscard]] static constexpr auto slot_offset(std::uint64_t seq) noexcept -> std::uint64_t {
        return (seq % block_store_format::slot_count) * block_store_format::slot_size;
    }
    [[nodiscard]] static constexpr auto entry_offset(std::uint64_t lba) noexcept -> std::uint64_t {
        return block_store_format::entries_offset + lba * block_store_format::entry_size;
    }
    [[nodiscard]] static constexpr auto round_up(std::uint64_t v, std::uint64_t unit) noexcept
        -> std::uint64_t {
        return (v + unit - 1) / unit * unit;
    }
    // Errors that mean the medium could not return these bytes, as
    // opposed to the store's files being unusable.
    [[nodiscard]] static constexpr auto media_error(int err) noexcept -> bool {
        return err == EIO || err == EILSEQ || err == ENODATA;
    }

    auto fail(int err) -> std::unexpected<StoreError> {
        mark_failed(err);
        return std::unexpected(StoreError::failed);
    }

    [[nodiscard]] auto usable(std::uint64_t lba, std::uint64_t blocks) const
        -> std::expected<void, StoreError> {
        if (failed()) {
            return std::unexpected(StoreError::failed);
        }
        if (blocks == 0 || lba >= capacity_blocks() || blocks > capacity_blocks() - lba) {
            return std::unexpected(StoreError::bad_request);
        }
        return {};
    }

    [[nodiscard]] auto check_payload(std::uint64_t lba, std::span<const std::byte> data,
                                     std::span<const std::uint32_t> crcs) const
        -> std::expected<void, StoreError> {
        const auto bs = block_size();
        if (data.size() % bs != 0 || crcs.size() != data.size() / bs) {
            return std::unexpected(StoreError::bad_request);
        }
        if (auto r = usable(lba, crcs.size()); !r) {
            return r;
        }
        for (std::size_t i = 0; i < crcs.size(); ++i) {
            if (ak::crc32c::of(data.subspan(i * bs, bs)) != crcs[i]) {
                return std::unexpected(StoreError::bad_crc);
            }
        }
        return {};
    }

    [[nodiscard]] auto read_entries(std::uint64_t lba, std::uint64_t blocks)
        -> std::expected<std::vector<block_store_format::Entry>, StoreError> {
        return read_entries_from(*_meta, lba, blocks);
    }
    [[nodiscard]] auto read_entries_from(File& meta, std::uint64_t lba, std::uint64_t blocks)
        -> std::expected<std::vector<block_store_format::Entry>, StoreError> {
        std::vector<std::byte> raw(blocks * block_store_format::entry_size);
        if (auto r = meta.pread(entry_offset(lba), raw); !r) {
            return fail(r.error());
        }
        std::vector<block_store_format::Entry> out(blocks);
        for (std::size_t i = 0; i < blocks; ++i) {
            out[i] = block_store_format::load_entry(std::span{raw}.subspan(
                i * block_store_format::entry_size, block_store_format::entry_size));
        }
        return out;
    }

    // write(), and repair() with `track` false (see "Snapshot tracking").
    [[nodiscard]] auto store_blocks(std::uint64_t lba, std::span<const std::byte> data,
                                    std::span<const std::uint32_t> crcs, bool track)
        -> std::expected<void, StoreError> {
        if (auto r = check_payload(lba, data, crcs); !r) {
            return r;
        }
        const auto blocks = crcs.size();
        if (track) {
            if (auto r = before_change(lba, blocks, false, true); !r) {
                return r;
            }
        }
        auto entries = read_entries(lba, blocks);
        if (!entries) {
            return std::unexpected(entries.error());
        }
        std::uint64_t fresh = 0;
        std::vector<std::byte> raw(blocks * block_store_format::entry_size);
        for (std::size_t i = 0; i < blocks; ++i) {
            fresh += ((*entries)[i].flags & block_store_format::flag_written) != 0 ? 0 : 1;
            block_store_format::store_entry(
                std::span{raw}.subspan(i * block_store_format::entry_size,
                                       block_store_format::entry_size),
                {crcs[i], block_store_format::flag_written});
        }
        if (auto r = _data->pwrite(lba * block_size(), data); !r) {
            return fail(r.error());
        }
        if (auto r = _meta->pwrite(entry_offset(lba), raw); !r) {
            return fail(r.error());
        }
        _written_blocks += fresh;
        _dirty = true;
        return {};
    }

    // read() over a pair of data and meta files: the live ones or a cut's
    // copies.
    [[nodiscard]] auto read_from(File& data, File& meta, std::uint64_t lba,
                                 std::span<std::byte> out, std::span<std::uint32_t> crcs)
        -> std::expected<BadBlocks, StoreError> {
        const auto bs = block_size();
        if (out.size() % bs != 0 || crcs.size() != out.size() / bs) {
            return std::unexpected(StoreError::bad_request);
        }
        const auto blocks = crcs.size();
        if (auto r = usable(lba, blocks); !r) {
            return std::unexpected(r.error());
        }
        auto entries = read_entries_from(meta, lba, blocks);
        if (!entries) {
            return std::unexpected(entries.error());
        }
        BadBlocks bad;
        // One read for the whole range; on a media error, block by block,
        // so only the blocks that fail are bad.
        auto whole = data.pread(lba * bs, out);
        if (!whole && !media_error(whole.error())) {
            return fail(whole.error());
        }
        for (std::size_t i = 0; i < blocks; ++i) {
            const auto e = (*entries)[i];
            auto block = out.subspan(i * bs, bs);
            crcs[i] = 0;
            if (e.flags == 0 && e.crc == 0) {
                std::ranges::fill(block, std::byte{0});
                continue;
            }
            crcs[i] = e.crc;
            if (e.flags != block_store_format::flag_written) {
                bad.push_back(lba + i);
                continue;
            }
            if (!whole) {
                if (auto r = data.pread((lba + i) * bs, block); !r) {
                    if (!media_error(r.error())) {
                        return fail(r.error());
                    }
                    bad.push_back(lba + i);
                    continue;
                }
            }
            if (ak::crc32c::of(block) != e.crc) {
                bad.push_back(lba + i);
            }
        }
        return bad;
    }

    [[nodiscard]] auto write_header() -> std::expected<void, StoreError> {
        auto next = _header;
        ++next.seq;
        const auto slot = block_store_format::encode_header(next);
        if (auto r = _meta->pwrite(slot_offset(next.seq), slot); !r) {
            return fail(r.error());
        }
        _header.seq = next.seq;
        _dirty = true;  // the header rides on the meta sync that follows
        return {};
    }

    [[nodiscard]] auto count_written() -> std::expected<void, StoreError> {
        static constexpr std::uint64_t scan_blocks = std::uint64_t{1} << 14U;
        _written_blocks = 0;
        std::uint64_t at = 0;
        while (at < capacity_blocks()) {
            auto next = _meta->next_data(entry_offset(at));
            if (!next) {
                return fail(next.error());
            }
            if (!*next) {
                break;
            }
            const auto from = std::max(
                at, (**next - block_store_format::entries_offset) / block_store_format::entry_size);
            if (from >= capacity_blocks()) {
                break;
            }
            const auto n = std::min(scan_blocks, capacity_blocks() - from);
            auto entries = read_entries(from, n);
            if (!entries) {
                return std::unexpected(entries.error());
            }
            for (const auto& e : *entries) {
                _written_blocks += (e.flags & block_store_format::flag_written) != 0 ? 1 : 0;
            }
            at = from + n;
        }
        return {};
    }

    // An open cut and its files.
    struct Cut {
        CutInfo info;
        std::size_t slot{0};
        std::vector<std::uint8_t> pending;
        std::vector<std::uint8_t> preserved;
        // The chunks not yet hydrated as of the cut (capture_cut_hydration);
        // none until captured.
        std::optional<std::vector<std::uint8_t>> unhydrated;
        std::unique_ptr<File> preserved_file;
        std::unique_ptr<File> frozen_data;
        std::unique_ptr<File> frozen_meta;
    };

    [[nodiscard]] auto cut_dir(std::size_t slot) const -> std::filesystem::path {
        return _dir / ("cut" + std::to_string(slot));
    }
    [[nodiscard]] auto find_cut(std::uint64_t cut_id) const -> const Cut* {
        const auto it =
            std::ranges::find_if(_cuts, [&](const Cut& c) { return c.info.cut_id == cut_id; });
        return it == _cuts.end() ? nullptr : &*it;
    }
    [[nodiscard]] auto meta_size() const noexcept -> std::uint64_t {
        return block_store_format::entries_offset +
               capacity_blocks() * block_store_format::entry_size;
    }

    // Creates a cut's directory: the copies' files and the preserved
    // bitmap, durable, then the state last, so a valid state means the
    // rest is there.
    [[nodiscard]] auto make_cut_files(Cut& cut) -> std::expected<void, StoreError> {
        namespace s = snapshot_format;
        const auto dir = cut_dir(cut.slot);
        if (_files->exists(dir)) {
            if (auto r = _files->remove_all(dir); !r) {
                return fail(r.error());
            }
        }
        if (auto r = _files->make_dir(dir); !r) {
            return fail(r.error());
        }
        const auto make = [&](const char* name,
                              std::uint64_t size) -> std::expected<std::unique_ptr<File>, int> {
            auto f = _files->open(dir / name, true);
            if (!f) {
                return std::unexpected(f.error());
            }
            if (auto r = (*f)->truncate(size); !r) {
                return std::unexpected(r.error());
            }
            if (auto r = (*f)->sync(); !r) {
                return std::unexpected(r.error());
            }
            return std::move(*f);
        };
        auto preserved = make(preserved_name, cut.preserved.size());
        if (!preserved) {
            return fail(preserved.error());
        }
        auto fdata = make(frozen_data_name, capacity_blocks() * block_size());
        if (!fdata) {
            return fail(fdata.error());
        }
        auto fmeta = make(frozen_meta_name, meta_size());
        if (!fmeta) {
            return fail(fmeta.error());
        }
        auto state = _files->open(dir / state_name, true);
        if (!state) {
            return fail(state.error());
        }
        const auto bytes =
            s::encode_cut_state(static_cast<std::uint8_t>(cut.info.kind), cut.info.cut_id,
                                cut.info.index, cut.pending, chunk_count());
        if (auto r = (*state)->pwrite(0, bytes); !r) {
            return fail(r.error());
        }
        if (auto r = (*state)->sync(); !r) {
            return fail(r.error());
        }
        if (auto r = _files->sync_dir(dir); !r) {
            return fail(r.error());
        }
        if (auto r = _files->sync_dir(_dir); !r) {
            return fail(r.error());
        }
        cut.preserved_file = std::move(*preserved);
        cut.frozen_data = std::move(*fdata);
        cut.frozen_meta = std::move(*fmeta);
        return {};
    }

    [[nodiscard]] static auto count_clear(std::span<const std::uint8_t> bits,
                                          std::uint64_t chunks) noexcept -> std::uint64_t {
        std::uint64_t set = 0;
        for (const auto b : bits) {
            set += static_cast<std::uint64_t>(std::popcount(b));
        }
        return chunks - set;
    }

    // The hydration bits set since the last sync, after `data` and `meta`
    // made their content durable (sync()).
    [[nodiscard]] auto sync_hydration() -> std::expected<void, StoreError> {
        if (!_hydration_dirty) {
            return {};
        }
        const auto bytes = std::as_bytes(
            std::span{_hydration_bits}.subspan(_hydration_lo, _hydration_hi - _hydration_lo + 1));
        if (auto r =
                _hydration->pwrite(snapshot_format::changes_bitmap_offset + _hydration_lo, bytes);
            !r) {
            return fail(r.error());
        }
        if (auto r = _hydration->sync(); !r) {
            return fail(r.error());
        }
        _hydration_dirty = false;
        _hydration_lo = std::numeric_limits<std::size_t>::max();
        _hydration_hi = 0;
        return {};
    }

    // Loads `hydration` (open()). A file without a valid header is one
    // enable_hydration() never finished: the volume is not hydrating
    // yet, and the next layout turns it on again.
    [[nodiscard]] auto load_hydration() -> std::expected<void, StoreError> {
        namespace s = snapshot_format;
        if (!_files->exists(_dir / hydration_name)) {
            return {};
        }
        auto file = _files->open(_dir / hydration_name, false);
        if (!file) {
            return fail(file.error());
        }
        std::array<std::byte, s::header_size> header{};
        auto size = (*file)->size();
        if (!size) {
            return fail(size.error());
        }
        if (*size >= s::changes_bitmap_offset) {
            if (auto r = (*file)->pread(0, header); !r) {
                return fail(r.error());
            }
        }
        const auto hh = s::decode_hydration_header(header, capacity_blocks());
        if (!hh) {
            return {};
        }
        const auto chunks = s::chunk_count(capacity_blocks(), hh->chunk_shift);
        std::vector<std::uint8_t> bits(s::bitmap_bytes(chunks));
        if (*size != s::changes_bitmap_offset + bits.size()) {
            return std::unexpected(StoreError::bad_meta);
        }
        if (auto r =
                (*file)->pread(s::changes_bitmap_offset, std::as_writable_bytes(std::span{bits}));
            !r) {
            return fail(r.error());
        }
        if (s::stray_bits(bits, chunks)) {
            return std::unexpected(StoreError::bad_meta);
        }
        const auto unhydrated = count_clear(bits, chunks);
        if (unhydrated > hh->source_chunks) {
            return std::unexpected(StoreError::bad_meta);
        }
        _hydration_header = *hh;
        _hydration_bits = std::move(bits);
        _unhydrated = unhydrated;
        _hydration = std::move(*file);
        return {};
    }

    // Loads `changes` and the open cuts (open()), removing what a crash
    // left half made.
    [[nodiscard]] auto load_tracking() -> std::expected<void, StoreError> {
        namespace s = snapshot_format;
        if (_files->exists(_dir / changes_name)) {
            auto file = _files->open(_dir / changes_name, false);
            if (!file) {
                return fail(file.error());
            }
            std::array<std::byte, s::header_size> header{};
            auto size = (*file)->size();
            if (!size) {
                return fail(size.error());
            }
            if (*size >= s::changes_bitmap_offset) {
                if (auto r = (*file)->pread(0, header); !r) {
                    return fail(r.error());
                }
            }
            if (auto shift = s::decode_changes_header(header, capacity_blocks())) {
                const auto chunks = s::chunk_count(capacity_blocks(), *shift);
                std::vector<std::uint8_t> bits(s::bitmap_bytes(chunks));
                if (*size != s::changes_bitmap_offset + bits.size()) {
                    return std::unexpected(StoreError::bad_meta);
                }
                if (auto r = (*file)->pread(s::changes_bitmap_offset,
                                            std::as_writable_bytes(std::span{bits}));
                    !r) {
                    return fail(r.error());
                }
                if (s::stray_bits(bits, chunks)) {
                    return std::unexpected(StoreError::bad_meta);
                }
                _chunk_shift = *shift;
                _changes_bits = std::move(bits);
                _changes = std::move(*file);
            }
        }
        for (std::size_t slot = 0; slot < s::max_open_cuts; ++slot) {
            const auto dir = cut_dir(slot);
            if (!_files->exists(dir)) {
                continue;
            }
            auto cut = load_cut(slot);
            if (!cut) {
                return std::unexpected(cut.error());
            }
            if (*cut && _changes && find_cut((*cut)->info.cut_id) == nullptr) {
                _cuts.push_back(std::move(**cut));
                continue;
            }
            if (auto r = _files->remove_all(dir); !r) {
                return fail(r.error());
            }
            if (auto r = _files->sync_dir(_dir); !r) {
                return fail(r.error());
            }
        }
        return {};
    }

    // One cut directory, if it is whole.
    [[nodiscard]] auto load_cut(std::size_t slot) -> std::expected<std::optional<Cut>, StoreError> {
        namespace s = snapshot_format;
        const auto dir = cut_dir(slot);
        const auto chunks = chunk_count();
        for (const char* name : {state_name, preserved_name, frozen_data_name, frozen_meta_name}) {
            if (!_files->exists(dir / name)) {
                return std::optional<Cut>{};
            }
        }
        auto state = _files->open(dir / state_name, false);
        auto preserved = _files->open(dir / preserved_name, false);
        auto fdata = _files->open(dir / frozen_data_name, false);
        auto fmeta = _files->open(dir / frozen_meta_name, false);
        if (!state || !preserved || !fdata || !fmeta) {
            return fail(EIO);
        }
        auto state_size = (*state)->size();
        auto preserved_size = (*preserved)->size();
        auto data_size = (*fdata)->size();
        auto fmeta_size = (*fmeta)->size();
        if (!state_size || !preserved_size || !data_size || !fmeta_size) {
            return fail(EIO);
        }
        if (*state_size != s::header_size + s::bitmap_bytes(chunks) ||
            *preserved_size != s::bitmap_bytes(chunks) ||
            *data_size != capacity_blocks() * block_size() || *fmeta_size != meta_size()) {
            return std::optional<Cut>{};
        }
        std::vector<std::byte> raw(*state_size);
        if (auto r = (*state)->pread(0, raw); !r) {
            return fail(r.error());
        }
        auto decoded = s::decode_cut_state(raw, chunks);
        if (!decoded) {
            return std::optional<Cut>{};
        }
        std::vector<std::uint8_t> bits(s::bitmap_bytes(chunks));
        if (auto r = (*preserved)->pread(0, std::as_writable_bytes(std::span{bits})); !r) {
            return fail(r.error());
        }
        // A preserved bit outside the pending set is never written; one
        // there is anyway (a bad sector) is not trusted.
        for (std::size_t i = 0; i < bits.size(); ++i) {
            bits[i] = static_cast<std::uint8_t>(bits[i] & decoded->pending[i]);
        }
        // The hydration capture, if the cut entry applied before the crash
        // (a short file is one whose write did not finish: not captured,
        // and applying the entry again captures it).
        std::optional<std::vector<std::uint8_t>> unhydrated;
        if (_files->exists(dir / unhydrated_name)) {
            auto f = _files->open(dir / unhydrated_name, false);
            if (!f) {
                return fail(f.error());
            }
            auto size = (*f)->size();
            if (!size) {
                return fail(EIO);
            }
            if (*size == s::bitmap_bytes(chunks)) {
                std::vector<std::uint8_t> u(*size);
                if (auto r = (*f)->pread(0, std::as_writable_bytes(std::span{u})); !r) {
                    return fail(r.error());
                }
                unhydrated = std::move(u);
            }
        }
        return std::optional<Cut>{
            Cut{.info = {decoded->cut_id, decoded->index, static_cast<CutKind>(decoded->kind)},
                .slot = slot,
                .pending = std::move(decoded->pending),
                .preserved = std::move(bits),
                .unhydrated = std::move(unhydrated),
                .preserved_file = std::move(*preserved),
                .frozen_data = std::move(*fdata),
                .frozen_meta = std::move(*fmeta)}};
    }

    // Before a change to [lba, lba + blocks): copies each chunk an open
    // cut still needs, as it stands, aside for that cut (for every open
    // cut when `any_cut`, else only those before the entry index), and
    // sets the chunks' changes bits when `mark`. Each durable on return.
    // A copy that finds no room ends its cut as not completed (it is cut
    // again later) rather than refusing the tenant's write.
    [[nodiscard]] auto before_change(std::uint64_t lba, std::uint64_t blocks, bool any_cut,
                                     bool mark) -> std::expected<void, StoreError> {
        namespace s = snapshot_format;
        if (!_changes || blocks == 0) {
            return {};
        }
        const auto first = lba >> _chunk_shift;
        const auto last = (lba + blocks - 1) >> _chunk_shift;
        std::vector<std::uint64_t> out_of_room;
        for (auto& cut : _cuts) {
            if (!any_cut && _entry_index <= cut.info.index) {
                continue;
            }
            for (auto c = first; c <= last; ++c) {
                if (!s::bit(cut.pending, c) || s::bit(cut.preserved, c)) {
                    continue;
                }
                auto r = preserve(cut, c);
                if (!r && r.error() == ENOSPC) {
                    out_of_room.push_back(cut.info.cut_id);
                    break;
                }
                if (!r) {
                    return fail(r.error());
                }
            }
        }
        for (const auto id : out_of_room) {
            if (auto r = end_cut(id, false); !r) {
                return r;
            }
        }
        if (!mark) {
            return {};
        }
        return mark_bits(first, last);
    }

    // Sets the changes bits of chunks [first, last], durably.
    [[nodiscard]] auto mark_bits(std::uint64_t first, std::uint64_t last)
        -> std::expected<void, StoreError> {
        namespace s = snapshot_format;
        std::optional<std::uint64_t> lo;
        std::uint64_t hi = 0;
        for (auto c = first; c <= last; ++c) {
            if (!s::bit(_changes_bits, c)) {
                s::set_bit(_changes_bits, c);
                lo = lo.value_or(c);
                hi = c;
            }
        }
        if (!lo) {
            return {};
        }
        const auto from = *lo / 8;
        const auto bytes = std::as_bytes(std::span{_changes_bits}.subspan(from, hi / 8 - from + 1));
        if (auto r = _changes->pwrite(s::changes_bitmap_offset + from, bytes); !r) {
            return fail(r.error());
        }
        if (auto r = _changes->sync(); !r) {
            return fail(r.error());
        }
        return {};
    }

    // Copies chunk `c` (its data and entries, as they stand) into the
    // cut's frozen files, then sets its preserved bit; durable on return.
    // An errno on failure (ENOSPC: the cut has no room).
    [[nodiscard]] auto preserve(Cut& cut, std::uint64_t c) -> std::expected<void, int> {
        namespace f = block_store_format;
        const auto bs = block_size();
        const auto lba = c << _chunk_shift;
        const auto n = std::min(chunk_blocks(), capacity_blocks() - lba);
        std::vector<std::byte> entries(n * f::entry_size);
        if (auto r = _meta->pread(entry_offset(lba), entries); !r) {
            return std::unexpected(r.error());
        }
        if (!snapshot_format::all_zero(entries)) {
            std::vector<std::byte> data(n * bs);
            if (auto r = _data->pread(lba * bs, data); !r) {
                if (!media_error(r.error())) {
                    return std::unexpected(r.error());
                }
                // Block by block; a block that cannot be read copies as
                // zeros under its CRC, so it reads bad from the copy too.
                for (std::uint64_t i = 0; i < n; ++i) {
                    auto block = std::span{data}.subspan(i * bs, bs);
                    if (auto b = _data->pread((lba + i) * bs, block); !b) {
                        if (!media_error(b.error())) {
                            return std::unexpected(b.error());
                        }
                        std::ranges::fill(block, std::byte{0});
                    }
                }
            }
            if (auto r = cut.frozen_data->pwrite(lba * bs, data); !r) {
                return std::unexpected(r.error());
            }
            if (auto r = cut.frozen_meta->pwrite(entry_offset(lba), entries); !r) {
                return std::unexpected(r.error());
            }
            if (auto r = cut.frozen_data->sync(); !r) {
                return std::unexpected(r.error());
            }
            if (auto r = cut.frozen_meta->sync(); !r) {
                return std::unexpected(r.error());
            }
        }
        snapshot_format::set_bit(cut.preserved, c);
        const auto byte = std::as_bytes(std::span{cut.preserved}.subspan(c / 8, 1));
        if (auto r = cut.preserved_file->pwrite(c / 8, byte); !r) {
            return std::unexpected(r.error());
        }
        if (auto r = cut.preserved_file->sync(); !r) {
            return std::unexpected(r.error());
        }
        return {};
    }

    FileLayer* _files;
    std::filesystem::path _dir;
    BlockStoreHeader _header;
    std::unique_ptr<File> _data;
    std::unique_ptr<File> _meta;
    std::uint64_t _fs_block;
    std::uint64_t _written_blocks{0};
    std::uint64_t _space_reserve{0};
    int _failed_errno{0};
    bool _dirty{false};         // data or meta changed since the last sync
    bool _header_dirty{false};  // the header differs from the newest slot
    // Snapshot tracking (null and empty until enable_changes()).
    std::unique_ptr<File> _changes;
    std::vector<std::uint8_t> _changes_bits;
    std::uint8_t _chunk_shift{0};
    bool _changes_dirty{false};  // begin_cut's clear, durable at sync()
    std::unique_ptr<File> _hydration;
    snapshot_format::HydrationHeader _hydration_header;
    std::vector<std::uint8_t> _hydration_bits;
    std::uint64_t _unhydrated{0};
    bool _hydration_dirty{false};  // bits set since the last sync
    std::size_t _hydration_lo{std::numeric_limits<std::size_t>::max()};
    std::size_t _hydration_hi{0};
    std::vector<Cut> _cuts;
    std::uint64_t _entry_index{std::numeric_limits<std::uint64_t>::max()};
};

}  // namespace kythira::khold
