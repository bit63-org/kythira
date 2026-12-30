// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// What one khold node asks another about a stripe group they share
// (.kiro/specs/khold-block-service/ task 13). Raft carries the log; these
// carry the three things the log does not:
//
//   - probe: does the member hold a replica of the group yet, and is it
//     still at the seed (`fresh`, with the layout epoch it was founded
//     from) or past it (`established`)? A node creating a replica decides
//     with it whether it founds the group or joins it as a learner
//     (Server::decide in server.hpp);
//   - copy: a leader whose own copy of a range is suspect asks a data
//     member for its content (StripeGroup::copy_out_checked), giving its
//     term and last log index. The member answers only in that term and
//     once it has applied that index: its log is then a prefix of the
//     leader's holding every entry that touched the range, and the
//     leader refuses writes there while it reconciles;
//   - suspect: a member tells the leader which of its ranges are suspect
//     (an empty list says its column is clean), as RaftLocalGroup's
//     report_member_suspect expects;
//   - read_cut (task 28c): a clone's leader asks the source group's
//     leader for one column chunk as an open cut froze it. Only the
//     source's leader answers (anyone else says not_leader, naming the
//     leader it knows), and only to a data member of a clone of the
//     source volume; the answer is the chunk's blocks, or nothing when
//     every one of them was unwritten at the cut.
//
// Frames are little endian: kind u8 | group u64 | the kind's body. Every
// decoder returns nullopt on a short, long or unknown frame.

#include <kythira/khold/block_store.hpp>
#include <kythira/khold/group_command.hpp>
#include <kythira/khold/stripe_group.hpp>

#include <common/wire.hpp>

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <variant>
#include <vector>

namespace kythira::khold::node {

enum class PeerKind : std::uint8_t {
    probe = 1,
    copy = 2,
    suspect = 3,
    read_cut = 4,
};

// A replica as a probe finds it.
enum class ReplicaState : std::uint8_t {
    absent = 0,       // no replica, nothing recorded
    fresh = 1,        // created from the seed and never past it
    established = 2,  // its log or its store went past the seed
};

struct ProbeRequest {
    std::uint64_t group{0};
};
struct ProbeAnswer {
    ReplicaState state{ReplicaState::absent};
    // Fresh or established: the layout epoch the replica was seeded from
    // and the digest of the members it was seeded with (members_digest).
    // Absent while creating the group: the layout it would seed from.
    // Absent and not creating: zeros.
    std::uint64_t epoch{0};
    std::uint64_t digest{0};
    // The answering member leads the group, and its configuration in force
    // (not a joint one) lists the asker as a voter or learner. A member the
    // layout dropped retires once the leader no longer lists it: removed
    // from the configuration, it would not hear of it otherwise.
    bool leading{false};
    bool lists_you{true};
    friend auto operator==(const ProbeAnswer&, const ProbeAnswer&) -> bool = default;
};

struct CopyRequest {
    std::uint64_t group{0};
    BlockRange range;
    std::uint64_t term{0};   // the leader's
    std::uint64_t index{0};  // the leader's last log index when it asked
};
enum class CopyStatus : std::uint8_t {
    copied = 0,     // the command follows
    not_ready = 1,  // other term, behind, or no replica: ask again later
    corrupt = 2,    // this member's copy reads bad
    suspect = 3,    // this member cannot vouch for its copy either
};
struct CopyAnswer {
    CopyStatus status{CopyStatus::not_ready};
    std::optional<GroupCommand> command;
};

struct SuspectReport {
    std::uint64_t group{0};
    std::uint64_t member{0};
    std::vector<BlockRange> ranges;
};

struct ReadCutRequest {
    std::uint64_t group{0};  // the source group
    std::uint64_t cut_id{0};
    std::uint64_t chunk{0};  // column chunk, in the source's chunk size
};
enum class ReadCutStatus : std::uint8_t {
    ok = 0,          // the chunk's blocks follow (none: all unwritten)
    not_leader = 1,  // the leader this member knows follows (0: none)
    not_ready = 2,   // no replica here, or not allowed: ask again later
    gone = 3,        // the cut is not open here (ended, or never was)
    corrupt = 4,     // a block of the frozen chunk reads bad here
};
struct ReadCutAnswer {
    ReadCutStatus status{ReadCutStatus::not_ready};
    std::uint64_t leader{0};
    std::vector<std::byte> data;
    friend auto operator==(const ReadCutAnswer&, const ReadCutAnswer&) -> bool = default;
};
// The largest answer: a 4 MiB chunk (chunk shift 22).
inline constexpr std::size_t max_read_cut_bytes = std::size_t{4} << 20U;

using PeerRequest = std::variant<ProbeRequest, CopyRequest, SuspectReport, ReadCutRequest>;

// A suspect list longer than this is cut; the rest follows next time.
inline constexpr std::size_t max_suspect_ranges = 4096;

[[nodiscard]] inline auto encode(const PeerRequest& req) -> std::vector<std::byte> {
    std::vector<std::byte> out;
    ak::wire::Writer w{out};
    if (const auto* p = std::get_if<ProbeRequest>(&req)) {
        w.u8(static_cast<std::uint8_t>(PeerKind::probe));
        w.le64(p->group);
    } else if (const auto* c = std::get_if<CopyRequest>(&req)) {
        w.u8(static_cast<std::uint8_t>(PeerKind::copy));
        w.le64(c->group);
        w.le64(c->range.lba);
        w.le64(c->range.blocks);
        w.le64(c->term);
        w.le64(c->index);
    } else if (const auto* rc = std::get_if<ReadCutRequest>(&req)) {
        w.u8(static_cast<std::uint8_t>(PeerKind::read_cut));
        w.le64(rc->group);
        w.le64(rc->cut_id);
        w.le64(rc->chunk);
    } else {
        const auto& s = std::get<SuspectReport>(req);
        w.u8(static_cast<std::uint8_t>(PeerKind::suspect));
        w.le64(s.group);
        w.le64(s.member);
        const auto n = std::min(s.ranges.size(), max_suspect_ranges);
        w.le32(static_cast<std::uint32_t>(n));
        for (std::size_t i = 0; i < n; ++i) {
            w.le64(s.ranges[i].lba);
            w.le64(s.ranges[i].blocks);
        }
    }
    return out;
}

[[nodiscard]] inline auto decode_request(std::span<const std::byte> bytes)
    -> std::optional<PeerRequest> {
    ak::wire::Reader r{bytes};
    const auto kind = r.u8();
    const auto group = r.le64();
    if (!kind || !group) {
        return std::nullopt;
    }
    std::optional<PeerRequest> out;
    switch (static_cast<PeerKind>(*kind)) {
        case PeerKind::probe:
            out = ProbeRequest{*group};
            break;
        case PeerKind::copy: {
            const auto lba = r.le64();
            const auto blocks = r.le64();
            const auto term = r.le64();
            const auto index = r.le64();
            if (!lba || !blocks || !term || !index) {
                return std::nullopt;
            }
            out = CopyRequest{*group, BlockRange{*lba, *blocks}, *term, *index};
            break;
        }
        case PeerKind::suspect: {
            const auto member = r.le64();
            const auto n = r.le32();
            if (!member || !n || *n > max_suspect_ranges) {
                return std::nullopt;
            }
            SuspectReport s{*group, *member, {}};
            s.ranges.reserve(*n);
            for (std::uint32_t i = 0; i < *n; ++i) {
                const auto lba = r.le64();
                const auto blocks = r.le64();
                if (!lba || !blocks) {
                    return std::nullopt;
                }
                s.ranges.push_back({*lba, *blocks});
            }
            out = std::move(s);
            break;
        }
        case PeerKind::read_cut: {
            const auto cut = r.le64();
            const auto chunk = r.le64();
            if (!cut || !chunk || *cut == 0) {
                return std::nullopt;
            }
            out = ReadCutRequest{*group, *cut, *chunk};
            break;
        }
        default:
            return std::nullopt;
    }
    if (r.remaining() != 0) {
        return std::nullopt;
    }
    return out;
}

[[nodiscard]] inline auto encode(const ProbeAnswer& a) -> std::vector<std::byte> {
    std::vector<std::byte> out;
    ak::wire::Writer w{out};
    w.u8(static_cast<std::uint8_t>(a.state));
    w.le64(a.epoch);
    w.le64(a.digest);
    w.u8(static_cast<std::uint8_t>((a.leading ? 1U : 0U) | (a.lists_you ? 2U : 0U)));
    return out;
}

[[nodiscard]] inline auto decode_probe_answer(std::span<const std::byte> bytes)
    -> std::optional<ProbeAnswer> {
    ak::wire::Reader r{bytes};
    const auto state = r.u8();
    const auto epoch = r.le64();
    const auto digest = r.le64();
    const auto flags = r.u8();
    if (!state || !epoch || !digest || !flags ||
        *state > static_cast<std::uint8_t>(ReplicaState::established) || (*flags & ~3U) != 0 ||
        r.remaining() != 0) {
        return std::nullopt;
    }
    return ProbeAnswer{static_cast<ReplicaState>(*state), *epoch, *digest, (*flags & 1U) != 0,
                       (*flags & 2U) != 0};
}

[[nodiscard]] inline auto encode(const CopyAnswer& a) -> std::vector<std::byte> {
    std::vector<std::byte> out;
    ak::wire::Writer w{out};
    const bool with = a.status == CopyStatus::copied && a.command;
    auto status = CopyStatus::not_ready;
    if (with) {
        status = CopyStatus::copied;
    } else if (a.status == CopyStatus::corrupt || a.status == CopyStatus::suspect) {
        status = a.status;
    }
    w.u8(static_cast<std::uint8_t>(status));
    if (with) {
        w.bytes(encode_command(*a.command));
    }
    return out;
}

[[nodiscard]] inline auto decode_copy_answer(std::span<const std::byte> bytes,
                                             std::uint32_t block_size)
    -> std::optional<CopyAnswer> {
    ak::wire::Reader r{bytes};
    const auto status = r.u8();
    if (!status || *status > static_cast<std::uint8_t>(CopyStatus::suspect)) {
        return std::nullopt;
    }
    CopyAnswer a;
    a.status = static_cast<CopyStatus>(*status);
    if (a.status != CopyStatus::copied) {
        return r.remaining() == 0 ? std::optional{a} : std::nullopt;
    }
    auto c = decode_command(r.rest(), block_size);
    if (!c) {
        return std::nullopt;
    }
    a.command = std::move(*c);
    return a;
}

[[nodiscard]] inline auto encode(const ReadCutAnswer& a) -> std::vector<std::byte> {
    std::vector<std::byte> out;
    ak::wire::Writer w{out};
    w.u8(static_cast<std::uint8_t>(a.status));
    w.le64(a.status == ReadCutStatus::not_leader ? a.leader : 0);
    if (a.status == ReadCutStatus::ok) {
        w.bytes(a.data);
    }
    return out;
}

// `block_size`: the blocks must be whole.
[[nodiscard]] inline auto decode_read_cut_answer(std::span<const std::byte> bytes,
                                                 std::uint32_t block_size)
    -> std::optional<ReadCutAnswer> {
    ak::wire::Reader r{bytes};
    const auto status = r.u8();
    const auto leader = r.le64();
    if (!status || !leader || *status > static_cast<std::uint8_t>(ReadCutStatus::corrupt)) {
        return std::nullopt;
    }
    ReadCutAnswer a;
    a.status = static_cast<ReadCutStatus>(*status);
    a.leader = *leader;
    if (a.status != ReadCutStatus::not_leader && a.leader != 0) {
        return std::nullopt;
    }
    if (a.status != ReadCutStatus::ok) {
        return r.remaining() == 0 ? std::optional{a} : std::nullopt;
    }
    const auto rest = r.rest();
    if (block_size == 0 || rest.size() % block_size != 0 || rest.size() > max_read_cut_bytes) {
        return std::nullopt;
    }
    a.data.assign(rest.begin(), rest.end());
    return a;
}

}  // namespace kythira::khold::node
