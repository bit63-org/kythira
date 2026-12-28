// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file ec2_volume_group.hpp
/// @brief The volume master's committed state in a volume group
///        (`.kiro/specs/ec2-compatible-api/` task 9, design "The volume
///        master runs on the volume group's leader", Requirements 9.3-9.5).
///
/// The master itself (`ak_hold_master`, linked from antikythera) runs on
/// the group's leader (ec2_volume_master.hpp); what this state machine
/// replicates is only what the master decided: its exported state as
/// opaque records, one per storage server, volume, snapshot, lineage,
/// erased lineage and pending op, plus the next op id, each encoded by
/// antikythera's `hold/master/master_state.hpp`. Reports, lease
/// acknowledgement times and silence clocks never reach the log.
///
/// ### One command: a batch against a version
///
/// The leader diffs the master's export against the committed records
/// after every call that decided something and proposes the difference
/// as one batch: the records to put, the keys to erase, the leader's
/// clock when it exported (`taken`, which a later leader uses to move the
/// records' times onto its own clock), and `base`, the version it diffed
/// against. A batch applies only at that version (`stale` otherwise) and
/// moves the version on by one, so a batch computed from state a later
/// leader has since changed can never land on top of it.
///
/// Key layout (fixed-width lower-case hex, so key order is id order):
/// `s/<server>`, `v/<volume>`, `n/<snapshot>`, `l/<lineage>`,
/// `e/<lineage>` (erased; empty value), `o/<op>`, and `x` (next op id).
///
/// ### One record space per backend (khold-block-service task 21)
///
/// The group's leader also runs khold's controller beside the master, for
/// the volume classes the operator gives khold (ec2_volume_router.hpp).
/// Its records live in a space of their own, with their own version, so
/// the two never see or conflict with each other's batches: a command
/// names its space (`volume_backend_space`), and each space applies
/// batches by the shared rule of raft/committed_records.hpp. Command
/// version 1 is a hold batch; version 2 carries the space. The snapshot
/// (version 2) holds every space; version 1 restores as hold alone.
///
/// No `std::expected` here: this header builds on every toolchain, the
/// state machine needs nothing of antikythera's.

#include <kythira/ec2/ec2_codec.hpp>

#include <raft/committed_records.hpp>

#include <cstddef>
#include <cstdint>
#include <map>
#include <set>
#include <span>
#include <string>
#include <utility>
#include <vector>

namespace kythira::ec2 {

inline constexpr std::uint8_t k_volume_master_command_version = 1;
inline constexpr std::uint8_t k_volume_group_command_version = 2;
inline constexpr std::uint8_t k_volume_master_snapshot_version = 1;
inline constexpr std::uint8_t k_volume_group_snapshot_version = 2;
/// Longest record key: a prefix and 16 hex digits.
inline constexpr std::size_t k_max_volume_master_key = kythira::k_max_record_key;

/// Whose records a batch changes.
enum class volume_backend_space : std::uint8_t {
    hold = 0,   ///< antikythera's hold volume master (ec2_volume_master.hpp)
    khold = 1,  ///< khold's controller (the khold module's hosted controller)
};
inline constexpr std::uint8_t k_max_volume_backend_space = 1;

using volume_master_status = kythira::record_status;
inline constexpr std::uint8_t k_max_volume_master_status = kythira::k_max_record_status;

/// One commit of a controller's decisions.
using volume_master_batch = kythira::record_batch;

namespace detail {
inline auto write_batch_body(codec::writer& w, const volume_master_batch& b) -> void {
    w.u64(b._base).i64(b._taken);
    w.u32(static_cast<std::uint32_t>(b._puts.size()));
    for (const auto& [key, value] : b._puts) {
        w.str(key).bytes(value);
    }
    w.u32(static_cast<std::uint32_t>(b._erases.size()));
    for (const auto& key : b._erases) {
        w.str(key);
    }
}
inline auto read_batch_body(codec::reader& r) -> volume_master_batch {
    volume_master_batch b;
    b._base = r.u64();
    b._taken = r.i64();
    for (auto n = r.count(8); n > 0; --n) {
        auto key = r.str();
        auto value = r.bytes();
        b._puts.emplace_back(std::move(key), std::move(value));
    }
    for (auto n = r.count(4); n > 0; --n) {
        b._erases.push_back(r.str());
    }
    r.expect_end("volume master batch");
    return b;
}
}  // namespace detail

/// A hold batch (command version 1, the bytes task 9 committed).
[[nodiscard]] inline auto encode_volume_master_batch(const volume_master_batch& b)
    -> std::vector<std::byte> {
    codec::writer w;
    w.u8(k_volume_master_command_version);
    detail::write_batch_body(w, b);
    return w.take();
}

/// A batch for `space` (version 1 for hold, else version 2).
[[nodiscard]] inline auto encode_volume_group_batch(volume_backend_space space,
                                                    const volume_master_batch& b)
    -> std::vector<std::byte> {
    if (space == volume_backend_space::hold) {
        return encode_volume_master_batch(b);
    }
    codec::writer w;
    w.u8(k_volume_group_command_version).u8(static_cast<std::uint8_t>(space));
    detail::write_batch_body(w, b);
    return w.take();
}

/// The space and batch of a command, either version.
[[nodiscard]] inline auto decode_volume_group_batch(std::span<const std::byte> bytes)
    -> std::pair<volume_backend_space, volume_master_batch> {
    codec::reader r(bytes);
    const auto version = r.u8();
    auto space = volume_backend_space::hold;
    if (version == k_volume_group_command_version) {
        space = r.enumeration<volume_backend_space>(k_max_volume_backend_space);
    } else if (version != k_volume_master_command_version) {
        throw ec2_codec_error("ec2 codec: unknown volume master command version");
    }
    return {space, detail::read_batch_body(r)};
}

[[nodiscard]] inline auto decode_volume_master_batch(std::span<const std::byte> bytes)
    -> volume_master_batch {
    auto [space, b] = decode_volume_group_batch(bytes);
    if (space != volume_backend_space::hold) {
        throw ec2_codec_error("ec2 codec: not a hold volume master batch");
    }
    return std::move(b);
}

/// The committed records of one space, as a new leader reads them.
using volume_master_view = kythira::record_view;

/// The volume group's copy of every backend's decisions.
class volume_master_state_machine {
public:
    auto apply(const std::vector<std::byte>& command, std::uint64_t index)
        -> std::vector<std::byte> {
        _last_applied = index;
        volume_master_status st = volume_master_status::invalid;
        try {
            const auto [space, batch] = decode_volume_group_batch(command);
            st = kythira::apply_record_batch(_spaces[space], batch);
        } catch (const ec2_codec_error&) {
            st = volume_master_status::invalid;
        }
        return {static_cast<std::byte>(st)};
    }

    [[nodiscard]] static auto decode_result(std::span<const std::byte> bytes)
        -> volume_master_status {
        codec::reader r(bytes);
        const auto st = r.enumeration<volume_master_status>(k_max_volume_master_status);
        r.expect_end("volume master result");
        return st;
    }

    [[nodiscard]] auto get_state() const -> std::vector<std::byte> {
        codec::writer w;
        w.u8(k_volume_group_snapshot_version);
        w.u32(static_cast<std::uint32_t>(_spaces.size()));
        for (const auto& [space, view] : _spaces) {
            w.u8(static_cast<std::uint8_t>(space)).u64(view._version).i64(view._taken);
            w.u32(static_cast<std::uint32_t>(view._records.size()));
            for (const auto& [key, value] : view._records) {
                w.str(key).bytes(value);
            }
        }
        return w.take();
    }

    auto restore_from_snapshot(const std::vector<std::byte>& data, std::uint64_t index) -> void {
        codec::reader r(data);
        const auto version = r.u8();
        std::map<volume_backend_space, volume_master_view> spaces;
        if (version == k_volume_master_snapshot_version) {
            spaces[volume_backend_space::hold] = read_view(r);
        } else if (version == k_volume_group_snapshot_version) {
            for (auto n = r.count(1); n > 0; --n) {
                const auto space = r.enumeration<volume_backend_space>(k_max_volume_backend_space);
                if (spaces.contains(space)) {
                    throw ec2_codec_error("ec2 codec: volume group snapshot names a space twice");
                }
                spaces[space] = read_view(r);
            }
        } else {
            throw ec2_codec_error("ec2 codec: unknown volume master snapshot version");
        }
        r.expect_end("volume master snapshot");
        _spaces = std::move(spaces);
        _last_applied = index;
    }

    [[nodiscard]] auto last_applied_index() const noexcept -> std::uint64_t {
        return _last_applied;
    }
    /// The hold master's records.
    [[nodiscard]] auto view() const -> const volume_master_view& {
        return view(volume_backend_space::hold);
    }
    [[nodiscard]] auto view(volume_backend_space space) const -> const volume_master_view& {
        static const volume_master_view empty;
        const auto it = _spaces.find(space);
        return it == _spaces.end() ? empty : it->second;
    }

private:
    static auto read_view(codec::reader& r) -> volume_master_view {
        volume_master_view v;
        v._version = r.u64();
        v._taken = r.i64();
        for (auto n = r.count(8); n > 0; --n) {
            auto key = r.str();
            auto value = r.bytes();
            if (!v._records.emplace(std::move(key), std::move(value)).second) {
                throw ec2_codec_error("ec2 codec: volume group snapshot repeats a key");
            }
        }
        return v;
    }

    std::map<volume_backend_space, volume_master_view> _spaces;
    std::uint64_t _last_applied{0};
};

}  // namespace kythira::ec2
