// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// The commands a khold stripe group's Raft log carries
// (.kiro/specs/khold-block-service/ task 7; design "The log carries
// descriptors; payloads are written once", "Layouts, authority and
// fencing").
//
// Every `normal` entry of a stripe group is one GroupCommand. A command
// that moves blocks (write, hydrate, reconcile) travels with its payload
// on the wire to data replicas; what the log stores, and what a witness
// receives, is its *descriptor*: the same header and CRCs with the
// `descriptor` flag set and no payload. zero (DISCARD and WRITE_ZEROES)
// and layout carry no block payload, so their descriptor is the command
// itself with the flag.
//
// Encoding (little-endian, decoded strictly with ak::wire):
//
//   0x00 magic u16 = 0x474B ("KG")   0x02 version u8 = 1
//   0x03 kind u8                     0x04 flags u32
//   0x08 lba u64 (column LBA)        0x10 blocks u32
//   0x14 generation u32              0x18 epoch u64
//   0x20 attachment_id u64
//   0x28 write, hydrate, reconcile: crc32c u32 per block, then (not in a
//        descriptor) blocks * block_size bytes of payload
//        layout: the signed VolumeLayout frame (kept in descriptors: a
//        witness applies layouts too)
//        cut: cut_id u64 | cut kind u8 (1 snapshot, 2 clone) | 0 [7]
//        cut_done: cut_id u64 | outcome u8 (1 ok, 2 failed) | 0 [7] |
//                  part digest [32] (SHA-256 of the column's part on ok,
//                  zero on failed)
//        (cut and cut_done carry lba 0 and blocks 0; their descriptor is
//        the command itself with the flag, design "Phase 2: snapshots")
//        hydrated: nothing; lba and blocks name the column range whose
//        chunks it marks (task 28b; any length, not bounded by max_blocks)
//
// The block size is the group's, so a command alone does not say how
// long its payload is; decode() takes it.

#include "common/wire.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>
#include <vector>

namespace kythira::khold {

enum class CommandKind : std::uint8_t {
    write = 1,      // a guest write
    zero = 2,       // DISCARD or WRITE_ZEROES
    hydrate = 3,    // fills only blocks never written (the mirror copier)
    reconcile = 4,  // a new leader's own content over suspect ranges
    layout = 5,     // a VolumeLayout the controller signed
    cut = 6,        // a snapshot or clone cut point (task 27d)
    cut_done = 7,   // ends a cut: uploaded (ok) or given up (failed)
    hydrated = 8,   // marks the column chunks of a range hydrated (task 28b)
};

// The body of a `cut` command.
enum class CutCommandKind : std::uint8_t {
    snapshot = 1,
    clone = 2,
};
struct CutBody {
    static constexpr std::size_t size = 16;
    std::uint64_t cut_id{0};
    CutCommandKind kind{CutCommandKind::snapshot};
    friend constexpr auto operator==(const CutBody&, const CutBody&) -> bool = default;
};

// The body of a `cut_done` command.
enum class CutOutcome : std::uint8_t {
    ok = 1,
    failed = 2,
};
struct CutDoneBody {
    static constexpr std::size_t size = 48;
    std::uint64_t cut_id{0};
    CutOutcome outcome{CutOutcome::failed};
    std::array<std::byte, 32> part{};  // zero unless ok
    friend constexpr auto operator==(const CutDoneBody&, const CutDoneBody&) -> bool = default;
};

namespace command_flags {
// No payload follows the CRCs: a stored or witness copy.
inline constexpr std::uint32_t descriptor = 0x1;
// The payload was read back from the sender's block store after a
// restart, not kept from the original append, so it may hold bytes of
// later entries that were never committed. The receiver records the range
// as suspect (design "Suspect ranges").
inline constexpr std::uint32_t restored = 0x2;
// On a zero only: a leader's reconcile of blocks it holds unwritten, so
// applying it settles the range like a reconcile (a rebuild skips sparse
// ranges this way instead of sending their zeros).
inline constexpr std::uint32_t settles = 0x4;
// On a settling zero only: the blocks are lost (Requirement 8.4: no data
// replica holds a copy that passes its CRC). Applying it records them
// lost instead of zero: reads of them fail with `io_error` until a write
// or zero replaces them, and nothing tries to repair them again.
inline constexpr std::uint32_t lost = 0x8;
inline constexpr std::uint32_t all = descriptor | restored | settles | lost;
}  // namespace command_flags

enum class CommandError : std::uint8_t {
    truncated,
    bad_magic,
    bad_version,
    bad_kind,
    bad_flags,
    bad_length,  // blocks out of range, or bytes after the end
};

struct GroupCommand {
    static constexpr std::uint16_t magic = 0x474B;
    static constexpr std::uint8_t version = 1;
    static constexpr std::size_t header_size = 0x28;
    // hold's 4 MiB part limit in 512-byte blocks: no part is longer.
    static constexpr std::uint32_t max_blocks = 8192;

    CommandKind kind{CommandKind::write};
    std::uint32_t flags{0};
    std::uint64_t lba{0};
    std::uint32_t blocks{0};
    std::uint32_t generation{0};
    std::uint64_t epoch{0};
    std::uint64_t attachment_id{0};
    std::vector<std::uint32_t> crcs;  // write, hydrate, reconcile
    std::vector<std::byte> payload;   // blocks, or the layout frame

    [[nodiscard]] auto is_descriptor() const noexcept -> bool {
        return (flags & command_flags::descriptor) != 0;
    }
    [[nodiscard]] auto carries_blocks() const noexcept -> bool {
        return kind == CommandKind::write || kind == CommandKind::hydrate ||
               kind == CommandKind::reconcile;
    }
    // Whether it changes blocks of the store at all.
    [[nodiscard]] auto touches_blocks() const noexcept -> bool {
        return carries_blocks() || kind == CommandKind::zero;
    }
    // cut and cut_done: a fixed body in `payload`, no blocks.
    [[nodiscard]] auto is_cut() const noexcept -> bool {
        return kind == CommandKind::cut || kind == CommandKind::cut_done;
    }

    friend auto operator==(const GroupCommand&, const GroupCommand&) -> bool = default;
};

[[nodiscard]] inline auto encode_command(const GroupCommand& c) -> std::vector<std::byte> {
    std::vector<std::byte> out;
    out.reserve(GroupCommand::header_size + (c.crcs.size() * 4) + c.payload.size());
    ak::wire::Writer w{out};
    w.le16(GroupCommand::magic);
    w.u8(GroupCommand::version);
    w.u8(static_cast<std::uint8_t>(c.kind));
    w.le32(c.flags);
    w.le64(c.lba);
    w.le32(c.blocks);
    w.le32(c.generation);
    w.le64(c.epoch);
    w.le64(c.attachment_id);
    for (const auto crc : c.crcs) {
        w.le32(crc);
    }
    w.bytes(c.payload);
    return out;
}

// A `cut` command and its body, strictly (a bad body is bad_length).
[[nodiscard]] inline auto cut_command(const CutBody& b) -> GroupCommand {
    GroupCommand c;
    c.kind = CommandKind::cut;
    ak::wire::Writer w{c.payload};
    w.le64(b.cut_id);
    w.u8(static_cast<std::uint8_t>(b.kind));
    for (int i = 0; i < 7; ++i) {
        w.u8(0);
    }
    return c;
}
[[nodiscard]] inline auto cut_body(const GroupCommand& c) -> std::expected<CutBody, CommandError> {
    if (c.kind != CommandKind::cut || c.payload.size() != CutBody::size) {
        return std::unexpected(CommandError::bad_kind);
    }
    ak::wire::Reader r{c.payload};
    const auto id = r.le64();
    const auto kind = r.u8();
    if (!id || !kind || *id == 0 ||
        (*kind != static_cast<std::uint8_t>(CutCommandKind::snapshot) &&
         *kind != static_cast<std::uint8_t>(CutCommandKind::clone))) {
        return std::unexpected(CommandError::bad_length);
    }
    for (const auto b : r.rest()) {
        if (b != std::byte{0}) {
            return std::unexpected(CommandError::bad_length);
        }
    }
    return CutBody{*id, static_cast<CutCommandKind>(*kind)};
}

[[nodiscard]] inline auto cut_done_command(const CutDoneBody& b) -> GroupCommand {
    GroupCommand c;
    c.kind = CommandKind::cut_done;
    ak::wire::Writer w{c.payload};
    w.le64(b.cut_id);
    w.u8(static_cast<std::uint8_t>(b.outcome));
    for (int i = 0; i < 7; ++i) {
        w.u8(0);
    }
    w.bytes(b.part);
    return c;
}
[[nodiscard]] inline auto cut_done_body(const GroupCommand& c)
    -> std::expected<CutDoneBody, CommandError> {
    if (c.kind != CommandKind::cut_done || c.payload.size() != CutDoneBody::size) {
        return std::unexpected(CommandError::bad_kind);
    }
    ak::wire::Reader r{c.payload};
    const auto id = r.le64();
    const auto outcome = r.u8();
    if (!id || !outcome || *id == 0 ||
        (*outcome != static_cast<std::uint8_t>(CutOutcome::ok) &&
         *outcome != static_cast<std::uint8_t>(CutOutcome::failed))) {
        return std::unexpected(CommandError::bad_length);
    }
    for (int i = 0; i < 7; ++i) {
        if (r.u8().value_or(1) != 0) {
            return std::unexpected(CommandError::bad_length);
        }
    }
    CutDoneBody out{*id, static_cast<CutOutcome>(*outcome), {}};
    const auto part = r.rest();
    std::copy(part.begin(), part.end(), out.part.begin());
    const bool zero = std::ranges::all_of(out.part, [](std::byte x) { return x == std::byte{0}; });
    if (zero != (out.outcome == CutOutcome::failed)) {
        return std::unexpected(CommandError::bad_length);  // ok names a part; failed none
    }
    return out;
}

// Decodes a command for a group of `block_size`-byte blocks.
[[nodiscard]] inline auto decode_command(std::span<const std::byte> bytes, std::uint32_t block_size)
    -> std::expected<GroupCommand, CommandError> {
    ak::wire::Reader r{bytes};
    const auto m = r.le16();
    const auto v = r.u8();
    const auto k = r.u8();
    const auto flags = r.le32();
    const auto lba = r.le64();
    const auto blocks = r.le32();
    const auto gen = r.le32();
    const auto epoch = r.le64();
    const auto att = r.le64();
    if (!m || !v || !k || !flags || !lba || !blocks || !gen || !epoch || !att) {
        return std::unexpected(CommandError::truncated);
    }
    if (*m != GroupCommand::magic) {
        return std::unexpected(CommandError::bad_magic);
    }
    if (*v != GroupCommand::version) {
        return std::unexpected(CommandError::bad_version);
    }
    if (*k < static_cast<std::uint8_t>(CommandKind::write) ||
        *k > static_cast<std::uint8_t>(CommandKind::hydrated)) {
        return std::unexpected(CommandError::bad_kind);
    }
    if ((*flags & ~command_flags::all) != 0) {
        return std::unexpected(CommandError::bad_flags);
    }
    GroupCommand c;
    c.kind = static_cast<CommandKind>(*k);
    c.flags = *flags;
    c.lba = *lba;
    c.blocks = *blocks;
    c.generation = *gen;
    c.epoch = *epoch;
    c.attachment_id = *att;
    if ((c.flags & command_flags::settles) != 0 && c.kind != CommandKind::zero) {
        return std::unexpected(CommandError::bad_flags);
    }
    if ((c.flags & command_flags::lost) != 0 && (c.flags & command_flags::settles) == 0) {
        return std::unexpected(CommandError::bad_flags);
    }
    if (c.kind == CommandKind::hydrated) {
        if (c.blocks == 0 || (c.flags & ~command_flags::descriptor) != 0 || r.remaining() != 0) {
            return std::unexpected(CommandError::bad_length);
        }
        return c;
    }
    if (c.is_cut()) {
        const auto want = c.kind == CommandKind::cut ? CutBody::size : CutDoneBody::size;
        if (c.blocks != 0 || c.lba != 0 || (c.flags & ~command_flags::descriptor) != 0 ||
            r.remaining() != want) {
            return std::unexpected(CommandError::bad_length);
        }
        auto rest = r.rest();
        c.payload.assign(rest.begin(), rest.end());
        const bool ok =
            c.kind == CommandKind::cut ? cut_body(c).has_value() : cut_done_body(c).has_value();
        if (!ok) {
            return std::unexpected(CommandError::bad_length);
        }
        return c;
    }
    if (c.kind == CommandKind::layout) {
        if (c.blocks != 0 || c.lba != 0 || (c.flags & command_flags::restored) != 0) {
            return std::unexpected(CommandError::bad_length);
        }
        auto rest = r.rest();
        c.payload.assign(rest.begin(), rest.end());
        return c;
    }
    if (c.blocks == 0 || c.blocks > GroupCommand::max_blocks) {
        return std::unexpected(CommandError::bad_length);
    }
    if (c.kind == CommandKind::zero) {
        if (r.remaining() != 0 || (c.flags & command_flags::restored) != 0) {
            return std::unexpected(CommandError::bad_length);
        }
        return c;
    }
    c.crcs.reserve(c.blocks);
    for (std::uint32_t i = 0; i < c.blocks; ++i) {
        auto crc = r.le32();
        if (!crc) {
            return std::unexpected(CommandError::truncated);
        }
        c.crcs.push_back(*crc);
    }
    if (c.is_descriptor()) {
        if (r.remaining() != 0) {
            return std::unexpected(CommandError::bad_length);
        }
        return c;
    }
    const auto want = static_cast<std::size_t>(c.blocks) * block_size;
    if (r.remaining() != want) {
        return std::unexpected(r.remaining() < want ? CommandError::truncated
                                                    : CommandError::bad_length);
    }
    auto rest = r.rest();
    c.payload.assign(rest.begin(), rest.end());
    return c;
}

// The descriptor of a command: the same with `descriptor` set and, for a
// command that carries blocks, no payload.
[[nodiscard]] inline auto describe_command(GroupCommand c) -> GroupCommand {
    c.flags |= command_flags::descriptor;
    if (c.carries_blocks()) {
        c.payload.clear();
    }
    return c;
}

}  // namespace kythira::khold
