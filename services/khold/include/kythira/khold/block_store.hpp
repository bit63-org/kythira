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
// Not thread-safe: the stripe group serializes calls.

#include <kythira/khold/file_layer.hpp>

#include "common/crc32c.hpp"
#include "common/wire.hpp"

#include <algorithm>
#include <array>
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
    [[nodiscard]] auto needs_sync() const noexcept -> bool { return _dirty || _header_dirty; }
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
        return *d + *m;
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
        if (auto r = check_payload(lba, data, crcs); !r) {
            return r;
        }
        const auto blocks = crcs.size();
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

    // Fills the blocks of [lba, ...) that were never written (or were
    // zeroed since), leaving written ones as they are: a mirror
    // migration's copier (task 18). Returns how many it filled.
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
        std::uint64_t filled = 0;
        std::array<std::byte, block_store_format::entry_size> raw{};
        for (std::size_t i = 0; i < crcs.size(); ++i) {
            if ((*entries)[i].flags != 0) {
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
        // In chunks, so a large range never holds its entries in memory.
        static constexpr std::uint64_t chunk_blocks = std::uint64_t{1} << 16U;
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
            const auto n = std::min(chunk_blocks, lba + blocks - from);
            auto entries = read_entries(from, n);
            if (!entries) {
                return std::unexpected(entries.error());
            }
            std::uint64_t gone = 0;
            for (const auto& e : *entries) {
                gone += (e.flags & block_store_format::flag_written) != 0 ? 1 : 0;
            }
            if (std::ranges::any_of(*entries,
                                    [](const auto& e) { return e.flags != 0 || e.crc != 0; })) {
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
        const auto bs = block_size();
        if (out.size() % bs != 0 || crcs.size() != out.size() / bs) {
            return std::unexpected(StoreError::bad_request);
        }
        const auto blocks = crcs.size();
        if (auto r = usable(lba, blocks); !r) {
            return std::unexpected(r.error());
        }
        auto entries = read_entries(lba, blocks);
        if (!entries) {
            return std::unexpected(entries.error());
        }
        BadBlocks bad;
        // One read for the whole range; on a media error, block by block,
        // so only the blocks that fail are bad.
        auto whole = _data->pread(lba * bs, out);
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
                if (auto r = _data->pread((lba + i) * bs, block); !r) {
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
        if (auto r = write(lba, block, crcs); !r) {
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
        if (_header_dirty) {
            if (auto r = write_header(); !r) {
                return r;
            }
        }
        if (!_dirty && !_header_dirty) {
            return {};
        }
        if (auto r = _data->sync(); !r) {
            return fail(r.error());
        }
        if (auto r = _meta->sync(); !r) {
            return fail(r.error());
        }
        _dirty = false;
        _header_dirty = false;
        return {};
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

private:
    static constexpr const char* data_name = "data";
    static constexpr const char* meta_name = "meta";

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
        std::vector<std::byte> raw(blocks * block_store_format::entry_size);
        if (auto r = _meta->pread(entry_offset(lba), raw); !r) {
            return fail(r.error());
        }
        std::vector<block_store_format::Entry> out(blocks);
        for (std::size_t i = 0; i < blocks; ++i) {
            out[i] = block_store_format::load_entry(std::span{raw}.subspan(
                i * block_store_format::entry_size, block_store_format::entry_size));
        }
        return out;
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
};

}  // namespace kythira::khold
