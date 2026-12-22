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
//     report_member_suspect expects.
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
    suspect = 3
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

using PeerRequest = std::variant<ProbeRequest, CopyRequest, SuspectReport>;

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

}  // namespace kythira::khold::node
