// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// Volume layouts for the khold module's tests: a valid, unsigned
// VolumeLayout with `width` general groups (two data replicas and a
// witness each) on servers 1, 2 and 3, and its encoded frame.

#include <kythira/khold/khold_proto.hpp>

#include <cstddef>
#include <cstdint>
#include <stdexcept>
#include <vector>

namespace khold_test {

namespace proto = ak::proto;

inline constexpr std::uint64_t volume_id = 0x5601;
inline constexpr std::uint64_t lineage_id = 0x5602;
inline constexpr std::uint64_t first_group_id = 100;
inline constexpr std::uint64_t attachment_id = 0xA77;
inline constexpr std::uint64_t attachment_server = 1;  // the compute server attached
inline constexpr std::uint32_t generation = 4;
inline constexpr std::uint16_t port = 3260;
inline constexpr std::uint32_t member_deadline_ms = 1000;
inline constexpr std::uint32_t election_min_ms = 1000;
inline constexpr std::uint32_t resync_window_s = 900;
inline constexpr std::uint8_t skew_pct = 100;
inline constexpr std::uint32_t iops = 3000;
inline constexpr std::uint32_t mib_per_s = 125;
inline constexpr proto::KeyId key_id = 1;

inline auto endpoint(std::uint64_t server) -> proto::StorageEndpoint {
    static constexpr std::uint8_t ula = 0xFD;
    proto::StorageEndpoint e{};
    e[0] = std::byte{ula};
    e[e.size() - 1] = std::byte{static_cast<std::uint8_t>(server)};
    return e;
}

inline auto layout(std::uint64_t epoch, std::uint64_t capacity_blocks, std::uint32_t block_size,
                   std::uint32_t stripe_unit, std::size_t width) -> proto::VolumeLayout {
    proto::VolumeLayout l;
    l.key_id = key_id;
    l.server_id = 1;
    l.volume_id = volume_id;
    l.epoch = epoch;
    l.lineage_id = lineage_id;
    l.capacity_blocks = capacity_blocks;
    l.block_size = block_size;
    l.stripe_unit = stripe_unit;
    l.commit_rule = proto::CommitRule::all_in_sync;
    l.group_skew_pct = skew_pct;
    l.qos = {iops, mib_per_s, iops, mib_per_s};
    l.timings = {member_deadline_ms, election_min_ms, resync_window_s};
    for (std::size_t g = 0; g < width; ++g) {
        proto::StripeGroup sg;
        sg.group_id = first_group_id + g;
        sg.members = {
            {1, endpoint(1), port, proto::MemberKind::data, 0},
            {2, endpoint(2), port, proto::MemberKind::data, 0},
            {3, endpoint(3), port, proto::MemberKind::witness, 0},
        };
        l.groups.push_back(sg);
    }
    l.attachments = {{attachment_id, attachment_server, generation, proto::AttachMode::rw}};
    return l;
}

inline auto frame(const proto::VolumeLayout& l) -> std::vector<std::byte> {
    auto f = proto::encode_volume_layout(l);
    if (!f) {
        throw std::logic_error("khold_test: layout does not encode");
    }
    return *f;
}

}  // namespace khold_test
