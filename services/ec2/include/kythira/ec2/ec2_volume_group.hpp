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
/// No `std::expected` here: this header builds on every toolchain, the
/// state machine needs nothing of antikythera's.

#include <kythira/ec2/ec2_codec.hpp>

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
inline constexpr std::uint8_t k_volume_master_snapshot_version = 1;
/// Longest record key: a prefix and 16 hex digits.
inline constexpr std::size_t k_max_volume_master_key = 18;

enum class volume_master_status : std::uint8_t {
    ok = 0,
    stale = 1,    ///< `base` is not the committed version
    invalid = 2,  ///< empty, malformed, a key twice, or an erase of a missing key
};
inline constexpr std::uint8_t k_max_volume_master_status = 2;

/// One commit of the master's decisions.
struct volume_master_batch {
    std::uint64_t _base{0};  ///< the committed version the leader diffed against
    std::int64_t _taken{0};  ///< the leader's clock at export, milliseconds
    std::vector<std::pair<std::string, std::vector<std::byte>>> _puts;
    std::vector<std::string> _erases;
};

[[nodiscard]] inline auto encode_volume_master_batch(const volume_master_batch& b)
    -> std::vector<std::byte> {
    codec::writer w;
    w.u8(k_volume_master_command_version).u64(b._base).i64(b._taken);
    w.u32(static_cast<std::uint32_t>(b._puts.size()));
    for (const auto& [key, value] : b._puts) {
        w.str(key).bytes(value);
    }
    w.u32(static_cast<std::uint32_t>(b._erases.size()));
    for (const auto& key : b._erases) {
        w.str(key);
    }
    return w.take();
}

[[nodiscard]] inline auto decode_volume_master_batch(std::span<const std::byte> bytes)
    -> volume_master_batch {
    codec::reader r(bytes);
    if (r.u8() != k_volume_master_command_version) {
        throw ec2_codec_error("ec2 codec: unknown volume master command version");
    }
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

/// The committed records, as a new leader reads them.
struct volume_master_view {
    std::uint64_t _version{0};  ///< batches applied
    std::int64_t _taken{0};     ///< the clock of the leader that wrote the last batch
    std::map<std::string, std::vector<std::byte>> _records;
};

/// The volume group's copy of the master's decisions.
class volume_master_state_machine {
public:
    auto apply(const std::vector<std::byte>& command, std::uint64_t index)
        -> std::vector<std::byte> {
        _last_applied = index;
        volume_master_status st = volume_master_status::invalid;
        try {
            st = apply_batch(decode_volume_master_batch(command));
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
        w.u8(k_volume_master_snapshot_version).u64(_view._version).i64(_view._taken);
        w.u32(static_cast<std::uint32_t>(_view._records.size()));
        for (const auto& [key, value] : _view._records) {
            w.str(key).bytes(value);
        }
        return w.take();
    }

    auto restore_from_snapshot(const std::vector<std::byte>& data, std::uint64_t index) -> void {
        codec::reader r(data);
        if (r.u8() != k_volume_master_snapshot_version) {
            throw ec2_codec_error("ec2 codec: unknown volume master snapshot version");
        }
        volume_master_view v;
        v._version = r.u64();
        v._taken = r.i64();
        for (auto n = r.count(8); n > 0; --n) {
            auto key = r.str();
            auto value = r.bytes();
            v._records.insert_or_assign(std::move(key), std::move(value));
        }
        r.expect_end("volume master snapshot");
        _view = std::move(v);
        _last_applied = index;
    }

    [[nodiscard]] auto last_applied_index() const noexcept -> std::uint64_t {
        return _last_applied;
    }
    [[nodiscard]] auto view() const noexcept -> const volume_master_view& { return _view; }

private:
    auto apply_batch(const volume_master_batch& b) -> volume_master_status {
        if (b._puts.empty() && b._erases.empty()) {
            return volume_master_status::invalid;
        }
        std::set<std::string> seen;
        const auto fresh = [&](const std::string& key) {
            return !key.empty() && key.size() <= k_max_volume_master_key && seen.insert(key).second;
        };
        for (const auto& [key, value] : b._puts) {
            if (!fresh(key)) {
                return volume_master_status::invalid;
            }
        }
        for (const auto& key : b._erases) {
            if (!fresh(key) || !_view._records.contains(key)) {
                return volume_master_status::invalid;
            }
        }
        // Validity first, then the version: a malformed batch is invalid
        // whatever it was based on.
        if (b._base != _view._version) {
            return volume_master_status::stale;
        }
        for (const auto& [key, value] : b._puts) {
            _view._records.insert_or_assign(key, value);
        }
        for (const auto& key : b._erases) {
            _view._records.erase(key);
        }
        ++_view._version;
        _view._taken = b._taken;
        return volume_master_status::ok;
    }

    volume_master_view _view;
    std::uint64_t _last_applied{0};
};

}  // namespace kythira::ec2
