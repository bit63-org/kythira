// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file ec2_volumes.hpp
/// @brief The EBS volume operations (`.kiro/specs/ec2-compatible-api/`
///        task 11, Requirements 9.1 and 10.1) over the volume master:
///        CreateVolume, DeleteVolume, DescribeVolumes,
///        DescribeVolumeStatus, ModifyVolume, DescribeVolumesModifications,
///        EnableVolumeIO, ModifyVolumeAttribute and DescribeVolumeAttribute,
///        with antikythera controller-interface design "Network volumes in
///        EC2"'s parameter, state and status tables.
///
/// ### Two records per volume
///
/// The volume master (`ec2_volume_master.hpp`) owns the replica set:
/// placement, epochs, QoS, class, attachments. What EC2 shows that the
/// master does not know (the account, zone, volume type, the size and
/// IOPS as asked, tags, the KMS key, the time it was made, its
/// modifications, `AutoEnableIO`) lives in the volume-record group here.
/// A create commits the record first (so a lost answer leaves a record, not
/// an unnamed replica set), then asks the master; if the master refuses,
/// the record is marked failed and the caller gets EC2's error. A delete
/// asks the master first, then marks the record deleted; a deleted record
/// is shown as `deleted` for an hour, then purged.
///
/// Every volume is encrypted under its lineage's own KMS key
/// (ec2_lineage_keys.hpp): a create provisions the lineage's key and
/// wrapped data key before it asks the master, and a delete that leaves
/// the lineage unused retires them (`purge` retries one KMS could not
/// finish). A KMS refusal fails the create with the record in `error`.
///
/// ### States, derived
///
/// The state is never stored: it is derived on every describe from the
/// record and the master's view of the volume (`volume_condition`), so it
/// cannot drift from what the replicas report:
///
/// | State | Condition |
/// |---|---|
/// | `creating` | not every member has reported `replica_status` yet |
/// | `available` | every member reported, no attachment |
/// | `in-use` | at least one attachment |
/// | `deleting` | deleted in the record, the master still holds it |
/// | `deleted` | the master no longer holds it |
/// | `error` | the master refused it, or lost it unasked |
///
/// Status checks follow the design's table; modifications are
/// `optimizing` until the master reports the class's replica count in
/// sync at the new size and QoS, then `completed`.
///
/// ### Parameters
///
/// `gp2` / `gp3` are class `general` (2 replicas), `io1` / `io2` class
/// `provisioned` (3). Sizes, IOPS and throughput are checked against
/// EBS's published bounds (`volume_limits`, configurable): gp2's IOPS are
/// 3 per GiB between 100 and 16,000; gp3's default is 3,000 IOPS and
/// 125 MiB/s; io1/io2 need `Iops`. `capacity_blocks = Size × 2³⁰ / 512`:
/// 512-byte blocks, as EBS presents. `st1`, `sc1`, `standard`,
/// `OutpostArn` and `Operator` are refused with UnsupportedOperation.
///
/// ### Restores (task 12)
///
/// `SnapshotId` restores one of the caller's completed snapshots
/// (ec2_snapshots.hpp): the size defaults to the snapshot's and may not be
/// smaller, and the volume joins the snapshot's lineage, so it keeps the
/// snapshot's KMS key and its group (a `KmsKeyId` naming another key is
/// refused until a backend re-encrypts as it copies).
/// `VolumeInitializationRate` (100-300 MiB/s) is the backend's copy rate.
/// With fast snapshot restore on for the snapshot in the volume's zone the
/// restore is fast: the backend copies at its fast rate and the volume
/// stays `creating` until every block is there, and it shows
/// `fastRestored`.
///
/// `CopyVolumes` is the backend's clone of a volume: the copy shares the
/// source's lineage (key and group), size and zone and reads a cut of the
/// source while the guest keeps writing. The type may change within the
/// source's class; another size, class or key is refused.
///
/// Only khold restores or copies: hold refuses with UnsupportedOperation.
///
/// AttachVolume and DetachVolume need instances and arrive with task 13.

#include <kythira/ec2/ec2_account_settings.hpp>
#include <kythira/ec2/ec2_client_token.hpp>
#include <kythira/ec2/ec2_codec.hpp>
#include <kythira/ec2/ec2_filters.hpp>
#include <kythira/ec2/ec2_front_end.hpp>
#include <kythira/ec2/ec2_ids.hpp>
#include <kythira/ec2/ec2_lineage_keys.hpp>
#include <kythira/ec2/ec2_region.hpp>
#include <kythira/ec2/ec2_tags.hpp>

#include <raft/aws_ec2_protocol.hpp>
#include <raft/aws_query_protocol.hpp>
#include <raft/block_volume_backend.hpp>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

namespace kythira::ec2 {

enum class volume_type : std::uint8_t {
    gp2 = 0,
    gp3 = 1,
    io1 = 2,
    io2 = 3
};

[[nodiscard]] inline auto volume_type_name(volume_type t) -> std::string_view {
    switch (t) {
        case volume_type::gp2:
            return "gp2";
        case volume_type::gp3:
            return "gp3";
        case volume_type::io1:
            return "io1";
        case volume_type::io2:
            return "io2";
    }
    return "gp2";
}

[[nodiscard]] inline auto parse_volume_type(std::string_view s) -> std::optional<volume_type> {
    for (const auto t : {volume_type::gp2, volume_type::gp3, volume_type::io1, volume_type::io2}) {
        if (volume_type_name(t) == s) {
            return t;
        }
    }
    return std::nullopt;
}

[[nodiscard]] inline auto provisioned(volume_type t) -> bool {
    return t == volume_type::io1 || t == volume_type::io2;
}

/// One modification, as DescribeVolumesModifications shows it.
struct volume_modification {
    std::int64_t _start_ms = 0;
    volume_type _original_type = volume_type::gp2;
    std::uint32_t _original_size = 0;
    std::uint32_t _original_iops = 0;
    std::uint32_t _original_throughput = 0;
    bool _original_multi_attach = false;
    volume_type _target_type = volume_type::gp2;
    std::uint32_t _target_size = 0;
    std::uint32_t _target_iops = 0;
    std::uint32_t _target_throughput = 0;
    bool _target_multi_attach = false;
    friend auto operator==(const volume_modification&, const volume_modification&)
        -> bool = default;
};

struct volume_record {
    std::uint64_t _id = 0;
    std::string _account{};
    std::string _zone{};
    volume_type _type = volume_type::gp2;
    std::uint32_t _size_gib = 0;
    std::uint32_t _iops = 0;
    std::uint32_t _throughput = 0;  ///< MiB/s
    bool _multi_attach = false;
    std::string _kms_key{};  ///< ARN
    std::uint64_t _lineage = 0;
    std::int64_t _created_ms = 0;
    tag_map _tags{};
    bool _auto_enable_io = false;
    bool _failed = false;                               ///< the master refused it
    std::int64_t _deleted_ms = 0;                       ///< 0: not deleted
    std::vector<volume_modification> _modifications{};  ///< oldest first, at most 16 kept
    std::uint64_t _snapshot = 0;                        ///< restored from this snapshot (0: none)
    std::uint64_t _source_volume = 0;                   ///< copied from this volume (0: none)
    bool _fast_restored = false;                        ///< restored with fast snapshot restore
    std::uint32_t _initialization_rate = 0;             ///< MiB/s asked for its copy (0: default)
    friend auto operator==(const volume_record&, const volume_record&) -> bool = default;
};

/// What EBS shows of a snapshot besides what its backend knows (task 12).
/// The backend cuts and stores it; its state and progress are derived
/// from the backend's view on every describe, as a volume's are.
struct snapshot_record {
    std::uint64_t _id = 0;
    std::string _account{};
    std::uint64_t _volume = 0;  ///< the volume it was taken of
    std::uint64_t _lineage = 0;
    std::uint32_t _volume_size = 0;  ///< GiB, the volume's at the snapshot
    std::string _kms_key{};          ///< ARN, the volume's
    std::string _description{};
    std::int64_t _created_ms = 0;
    tag_map _tags{};
    bool _failed = false;          ///< the backend refused it
    std::int64_t _deleted_ms = 0;  ///< 0: not deleted
    friend auto operator==(const snapshot_record&, const snapshot_record&) -> bool = default;
};

inline constexpr std::size_t k_kept_modifications = 16;
inline constexpr std::int64_t k_deleted_shown_ms = 60LL * 60 * 1000;

// ---- commands -----------------------------------------------------------------

struct put_volume_command {
    volume_record _record{};  ///< a create when `_id` is new, else refused
};
struct fail_volume_command {
    std::string _account{};
    std::uint64_t _id = 0;
};
struct delete_volume_record_command {
    std::string _account{};
    std::uint64_t _id = 0;
    std::int64_t _now_ms = 0;
};
struct modify_volume_record_command {
    std::string _account{};
    std::uint64_t _id = 0;
    volume_modification _modification{};
};
struct set_auto_enable_io_command {
    std::string _account{};
    std::uint64_t _id = 0;
    bool _value = false;
};
struct purge_volumes_command {
    std::int64_t _now_ms = 0;
};
struct put_snapshot_command {
    snapshot_record _record{};  ///< a create when `_id` is new, else `duplicate`
};
struct fail_snapshot_command {
    std::string _account{};
    std::uint64_t _id = 0;
};
/// Hides the snapshot; its record stays until the backend no longer holds
/// it (`forget_snapshot_command`), so its lineage's key outlives its data.
struct delete_snapshot_record_command {
    std::string _account{};
    std::uint64_t _id = 0;
    std::int64_t _now_ms = 0;
};
struct forget_snapshot_command {
    std::uint64_t _id = 0;
};
/// Fast snapshot restore on for one snapshot in one zone (a retry keeps
/// the first time).
struct enable_fast_restore_command {
    std::string _account{};
    std::uint64_t _snapshot = 0;
    std::string _zone{};
    std::int64_t _now_ms = 0;
};
struct disable_fast_restore_command {
    std::string _account{};
    std::uint64_t _snapshot = 0;
    std::string _zone{};
};

/// The most snapshot and zone pairs with fast snapshot restore on per
/// account, EBS's default quota.
inline constexpr std::size_t k_max_fast_restores = 50;

using volume_record_command =
    std::variant<put_volume_command, fail_volume_command, delete_volume_record_command,
                 modify_volume_record_command, set_auto_enable_io_command, purge_volumes_command,
                 put_lineage_command, lineage_ready_command, lineage_state_command,
                 put_snapshot_command, fail_snapshot_command, delete_snapshot_record_command,
                 forget_snapshot_command, enable_fast_restore_command,
                 disable_fast_restore_command>;

/// 0 applied, 1 unknown volume or snapshot, 2 duplicate ID (a retried
/// create: done), 3 invalid, 4 over a quota.
enum class volume_record_status : std::uint8_t {
    ok,
    unknown,
    duplicate,
    invalid,
    limit
};

namespace volume_codec {

inline auto put(codec::writer& w, const volume_modification& m) -> void {
    w.i64(m._start_ms).u8(static_cast<std::uint8_t>(m._original_type)).u32(m._original_size);
    w.u32(m._original_iops).u32(m._original_throughput).boolean(m._original_multi_attach);
    w.u8(static_cast<std::uint8_t>(m._target_type)).u32(m._target_size).u32(m._target_iops);
    w.u32(m._target_throughput).boolean(m._target_multi_attach);
}

inline auto type(codec::reader& r) -> volume_type {
    const auto t = r.u8();
    if (t > static_cast<std::uint8_t>(volume_type::io2)) {
        throw ec2_codec_error("ec2 codec: unknown volume type");
    }
    return static_cast<volume_type>(t);
}

inline auto get_modification(codec::reader& r) -> volume_modification {
    volume_modification m;
    m._start_ms = r.i64();
    m._original_type = type(r);
    m._original_size = r.u32();
    m._original_iops = r.u32();
    m._original_throughput = r.u32();
    m._original_multi_attach = r.boolean();
    m._target_type = type(r);
    m._target_size = r.u32();
    m._target_iops = r.u32();
    m._target_throughput = r.u32();
    m._target_multi_attach = r.boolean();
    return m;
}

inline auto put(codec::writer& w, const volume_record& v) -> void {
    w.u64(v._id).str(v._account).str(v._zone).u8(static_cast<std::uint8_t>(v._type));
    w.u32(v._size_gib).u32(v._iops).u32(v._throughput).boolean(v._multi_attach);
    w.str(v._kms_key).u64(v._lineage).i64(v._created_ms).strings(v._tags);
    w.boolean(v._auto_enable_io).boolean(v._failed).i64(v._deleted_ms);
    w.u32(static_cast<std::uint32_t>(v._modifications.size()));
    for (const auto& m : v._modifications) {
        put(w, m);
    }
    w.u64(v._snapshot).u64(v._source_volume).boolean(v._fast_restored);
    w.u32(v._initialization_rate);
}

/// `with_source`: encoded by command version 2 or snapshot version 3 on,
/// which carry where the volume's contents came from.
inline auto get_record(codec::reader& r, bool with_source) -> volume_record {
    volume_record v;
    v._id = r.u64();
    v._account = r.str();
    v._zone = r.str();
    v._type = type(r);
    v._size_gib = r.u32();
    v._iops = r.u32();
    v._throughput = r.u32();
    v._multi_attach = r.boolean();
    v._kms_key = r.str();
    v._lineage = r.u64();
    v._created_ms = r.i64();
    v._tags = r.strings();
    v._auto_enable_io = r.boolean();
    v._failed = r.boolean();
    v._deleted_ms = r.i64();
    const auto n = r.count(8);
    if (n > k_kept_modifications) {
        throw ec2_codec_error("ec2 codec: too many volume modifications");
    }
    for (std::uint32_t i = 0; i < n; ++i) {
        v._modifications.push_back(get_modification(r));
    }
    if (with_source) {
        v._snapshot = r.u64();
        v._source_volume = r.u64();
        v._fast_restored = r.boolean();
        v._initialization_rate = r.u32();
    }
    return v;
}

inline auto put(codec::writer& w, const snapshot_record& s) -> void {
    w.u64(s._id).str(s._account).u64(s._volume).u64(s._lineage).u32(s._volume_size);
    w.str(s._kms_key).str(s._description).i64(s._created_ms).strings(s._tags);
    w.boolean(s._failed).i64(s._deleted_ms);
}

inline auto get_snapshot(codec::reader& r) -> snapshot_record {
    snapshot_record s;
    s._id = r.u64();
    s._account = r.str();
    s._volume = r.u64();
    s._lineage = r.u64();
    s._volume_size = r.u32();
    s._kms_key = r.str();
    s._description = r.str();
    s._created_ms = r.i64();
    s._tags = r.strings();
    s._failed = r.boolean();
    s._deleted_ms = r.i64();
    return s;
}

}  // namespace volume_codec

/// v1: task 11; v2: volume records carry their source (task 12).
inline constexpr std::uint8_t k_volume_command_version = 2;

[[nodiscard]] inline auto encode_command(const volume_record_command& c) -> std::vector<std::byte> {
    codec::writer w;
    w.u8(k_volume_command_version).u8(static_cast<std::uint8_t>(c.index()));
    std::visit(
        [&w](const auto& v) {
            using T = std::decay_t<decltype(v)>;
            if constexpr (std::is_same_v<T, put_volume_command> ||
                          std::is_same_v<T, put_snapshot_command>) {
                volume_codec::put(w, v._record);
            } else if constexpr (std::is_same_v<T, fail_volume_command> ||
                                 std::is_same_v<T, fail_snapshot_command>) {
                w.str(v._account).u64(v._id);
            } else if constexpr (std::is_same_v<T, delete_volume_record_command> ||
                                 std::is_same_v<T, delete_snapshot_record_command>) {
                w.str(v._account).u64(v._id).i64(v._now_ms);
            } else if constexpr (std::is_same_v<T, modify_volume_record_command>) {
                w.str(v._account).u64(v._id);
                volume_codec::put(w, v._modification);
            } else if constexpr (std::is_same_v<T, set_auto_enable_io_command>) {
                w.str(v._account).u64(v._id).boolean(v._value);
            } else if constexpr (std::is_same_v<T, purge_volumes_command>) {
                w.i64(v._now_ms);
            } else if constexpr (std::is_same_v<T, put_lineage_command>) {
                lineage_codec::put(w, v._record);
            } else if constexpr (std::is_same_v<T, lineage_ready_command>) {
                w.str(v._account).u64(v._id).str(v._key).bytes(v._wrapped).str(v._grant);
            } else if constexpr (std::is_same_v<T, lineage_state_command>) {
                w.str(v._account).u64(v._id).u8(static_cast<std::uint8_t>(v._state));
            } else if constexpr (std::is_same_v<T, forget_snapshot_command>) {
                w.u64(v._id);
            } else if constexpr (std::is_same_v<T, enable_fast_restore_command>) {
                w.str(v._account).u64(v._snapshot).str(v._zone).i64(v._now_ms);
            } else {
                w.str(v._account).u64(v._snapshot).str(v._zone);
            }
        },
        c);
    return w.take();
}

[[nodiscard]] inline auto decode_volume_command(std::span<const std::byte> bytes)
    -> volume_record_command {
    codec::reader r(bytes);
    const auto version = r.u8();
    if (version < 1 || version > k_volume_command_version) {
        throw ec2_codec_error("ec2 codec: unknown volume command version");
    }
    volume_record_command out;
    switch (r.u8()) {
        case 0:
            out = put_volume_command{volume_codec::get_record(r, version >= 2)};
            break;
        case 1: {
            fail_volume_command c;
            c._account = r.str();
            c._id = r.u64();
            out = std::move(c);
            break;
        }
        case 2: {
            delete_volume_record_command c;
            c._account = r.str();
            c._id = r.u64();
            c._now_ms = r.i64();
            out = std::move(c);
            break;
        }
        case 3: {
            modify_volume_record_command c;
            c._account = r.str();
            c._id = r.u64();
            c._modification = volume_codec::get_modification(r);
            out = std::move(c);
            break;
        }
        case 4: {
            set_auto_enable_io_command c;
            c._account = r.str();
            c._id = r.u64();
            c._value = r.boolean();
            out = std::move(c);
            break;
        }
        case 5:
            out = purge_volumes_command{r.i64()};
            break;
        case 6:
            out = put_lineage_command{lineage_codec::get(r)};
            break;
        case 7: {
            lineage_ready_command c;
            c._account = r.str();
            c._id = r.u64();
            c._key = r.str();
            c._wrapped = r.bytes();
            c._grant = r.str();
            out = std::move(c);
            break;
        }
        case 8: {
            lineage_state_command c;
            c._account = r.str();
            c._id = r.u64();
            const auto st = r.u8();
            if (st > static_cast<std::uint8_t>(lineage_state::retired)) {
                throw ec2_codec_error("ec2 codec: unknown lineage state");
            }
            c._state = static_cast<lineage_state>(st);
            out = std::move(c);
            break;
        }
        case 9:
            out = put_snapshot_command{volume_codec::get_snapshot(r)};
            break;
        case 10: {
            fail_snapshot_command c;
            c._account = r.str();
            c._id = r.u64();
            out = std::move(c);
            break;
        }
        case 11: {
            delete_snapshot_record_command c;
            c._account = r.str();
            c._id = r.u64();
            c._now_ms = r.i64();
            out = std::move(c);
            break;
        }
        case 12:
            out = forget_snapshot_command{r.u64()};
            break;
        case 13: {
            enable_fast_restore_command c;
            c._account = r.str();
            c._snapshot = r.u64();
            c._zone = r.str();
            c._now_ms = r.i64();
            out = std::move(c);
            break;
        }
        case 14: {
            disable_fast_restore_command c;
            c._account = r.str();
            c._snapshot = r.u64();
            c._zone = r.str();
            out = std::move(c);
            break;
        }
        default:
            throw ec2_codec_error("ec2 codec: unknown volume command");
    }
    r.expect_end("volume command");
    return out;
}

/// The EC2 half of every volume: the volume-record group's state machine.
class volume_record_state_machine {
public:
    auto apply(const std::vector<std::byte>& command, std::uint64_t index)
        -> std::vector<std::byte> {
        _last_applied = index;
        auto st = static_cast<std::uint8_t>(volume_record_status::invalid);
        try {
            const auto c = decode_volume_command(command);
            st = std::visit(
                [this](const auto& v) { return static_cast<std::uint8_t>(apply_one(v)); }, c);
        } catch (const ec2_codec_error&) {
            st = static_cast<std::uint8_t>(volume_record_status::invalid);
        }
        return {std::byte{st}};
    }

    [[nodiscard]] auto get_state() const -> std::vector<std::byte> {
        codec::writer w;
        w.u8(k_snapshot_version).u32(static_cast<std::uint32_t>(_volumes.size()));
        for (const auto& [_, v] : _volumes) {
            volume_codec::put(w, v);
        }
        _lineages.put(w);
        w.u32(static_cast<std::uint32_t>(_snapshots.size()));
        for (const auto& [_, sn] : _snapshots) {
            volume_codec::put(w, sn);
        }
        w.u32(static_cast<std::uint32_t>(_fast_restores.size()));
        for (const auto& [key, since] : _fast_restores) {
            w.u64(key.first).str(key.second).i64(since);
        }
        return w.take();
    }

    auto restore_from_snapshot(const std::vector<std::byte>& data, std::uint64_t index) -> void {
        codec::reader r(data);
        const auto version = r.u8();
        if (version < 1 || version > k_snapshot_version) {
            throw ec2_codec_error("ec2 codec: unknown volume snapshot version");
        }
        std::map<std::uint64_t, volume_record> out;
        const auto n = r.count(16);
        for (std::uint32_t i = 0; i < n; ++i) {
            auto v = volume_codec::get_record(r, version >= 3);
            if (v._id == 0 || !out.emplace(v._id, v).second) {
                throw ec2_codec_error("ec2 codec: bad volume ID in snapshot");
            }
        }
        lineage_table lineages;
        if (version >= 2) {
            lineages.get(r);
        }
        std::map<std::uint64_t, snapshot_record> snapshots;
        if (version >= 3) {
            const auto m = r.count(16);
            for (std::uint32_t i = 0; i < m; ++i) {
                auto sn = volume_codec::get_snapshot(r);
                if (sn._id == 0 || !snapshots.emplace(sn._id, sn).second) {
                    throw ec2_codec_error("ec2 codec: bad snapshot ID in snapshot");
                }
            }
        }
        std::map<std::pair<std::uint64_t, std::string>, std::int64_t> fast;
        if (version >= 4) {
            const auto m = r.count(16);
            for (std::uint32_t i = 0; i < m; ++i) {
                const auto id = r.u64();
                auto zone = r.str();
                const auto since = r.i64();
                if (!snapshots.contains(id) || !fast.emplace(std::pair{id, zone}, since).second) {
                    throw ec2_codec_error("ec2 codec: bad fast restore in snapshot");
                }
            }
        }
        r.expect_end("volume snapshot");
        _volumes = std::move(out);
        _lineages = std::move(lineages);
        _snapshots = std::move(snapshots);
        _fast_restores = std::move(fast);
        _last_applied = index;
    }

    [[nodiscard]] auto last_applied_index() const -> std::uint64_t { return _last_applied; }
    [[nodiscard]] auto volumes() const -> const std::map<std::uint64_t, volume_record>& {
        return _volumes;
    }
    [[nodiscard]] auto find(std::string_view account, std::uint64_t id) const
        -> const volume_record* {
        const auto it = _volumes.find(id);
        return it == _volumes.end() || it->second._account != account ? nullptr : &it->second;
    }
    [[nodiscard]] auto lineages() const -> const lineage_table& { return _lineages; }
    [[nodiscard]] auto snapshots() const -> const std::map<std::uint64_t, snapshot_record>& {
        return _snapshots;
    }
    [[nodiscard]] auto find_snapshot(std::string_view account, std::uint64_t id) const
        -> const snapshot_record* {
        const auto it = _snapshots.find(id);
        return it == _snapshots.end() || it->second._account != account ? nullptr : &it->second;
    }
    /// Fast snapshot restore on `snapshot` in `zone`: since when, if on.
    [[nodiscard]] auto fast_restore(std::uint64_t snapshot, std::string_view zone) const
        -> std::optional<std::int64_t> {
        const auto it = _fast_restores.find(std::pair{snapshot, std::string(zone)});
        return it == _fast_restores.end() ? std::nullopt : std::optional{it->second};
    }
    /// Every (snapshot, zone) with fast snapshot restore on, and since when.
    [[nodiscard]] auto fast_restores() const
        -> const std::map<std::pair<std::uint64_t, std::string>, std::int64_t>& {
        return _fast_restores;
    }
    /// Whether any volume of `lineage` is not deleted, or any snapshot of
    /// it is still held (a deleted one until its backend swept its data,
    /// which the lineage's key must outlive).
    [[nodiscard]] auto lineage_in_use(std::uint64_t lineage) const -> bool {
        return std::ranges::any_of(_volumes,
                                   [&](const auto& kv) {
                                       return kv.second._lineage == lineage &&
                                              kv.second._deleted_ms == 0;
                                   }) ||
               std::ranges::any_of(_snapshots,
                                   [&](const auto& kv) { return kv.second._lineage == lineage; });
    }

private:
    /// v1: volumes; v2 adds lineages; v3 adds snapshots and each volume's
    /// source; v4 adds fast snapshot restores.
    static constexpr std::uint8_t k_snapshot_version = 4;

    auto mutable_find(std::string_view account, std::uint64_t id) -> volume_record* {
        const auto it = _volumes.find(id);
        return it == _volumes.end() || it->second._account != account ? nullptr : &it->second;
    }

    auto apply_one(const put_volume_command& c) -> volume_record_status {
        const auto& v = c._record;
        if (v._id == 0 || v._account.empty() || v._size_gib == 0) {
            return volume_record_status::invalid;
        }
        if (_volumes.contains(v._id)) {
            return volume_record_status::duplicate;
        }
        _volumes.emplace(v._id, v);
        return volume_record_status::ok;
    }
    auto apply_one(const fail_volume_command& c) -> volume_record_status {
        auto* v = mutable_find(c._account, c._id);
        if (v == nullptr) {
            return volume_record_status::unknown;
        }
        v->_failed = true;
        return volume_record_status::ok;
    }
    auto apply_one(const delete_volume_record_command& c) -> volume_record_status {
        auto* v = mutable_find(c._account, c._id);
        if (v == nullptr) {
            return volume_record_status::unknown;
        }
        if (v->_deleted_ms == 0) {
            v->_deleted_ms = c._now_ms;
        }
        return volume_record_status::ok;
    }
    auto apply_one(const modify_volume_record_command& c) -> volume_record_status {
        auto* v = mutable_find(c._account, c._id);
        if (v == nullptr || v->_deleted_ms != 0) {
            return volume_record_status::unknown;
        }
        const auto& m = c._modification;
        if (!v->_modifications.empty() && v->_modifications.back() == m) {
            return volume_record_status::ok;  // a retried proposal
        }
        v->_type = m._target_type;
        v->_size_gib = m._target_size;
        v->_iops = m._target_iops;
        v->_throughput = m._target_throughput;
        v->_multi_attach = m._target_multi_attach;
        v->_modifications.push_back(m);
        if (v->_modifications.size() > k_kept_modifications) {
            v->_modifications.erase(v->_modifications.begin());
        }
        return volume_record_status::ok;
    }
    auto apply_one(const set_auto_enable_io_command& c) -> volume_record_status {
        auto* v = mutable_find(c._account, c._id);
        if (v == nullptr || v->_deleted_ms != 0) {
            return volume_record_status::unknown;
        }
        v->_auto_enable_io = c._value;
        return volume_record_status::ok;
    }
    auto apply_one(const purge_volumes_command& c) -> volume_record_status {
        std::erase_if(_volumes, [&](const auto& kv) {
            return kv.second._deleted_ms != 0 &&
                   c._now_ms - kv.second._deleted_ms > k_deleted_shown_ms;
        });
        return volume_record_status::ok;
    }

    auto apply_one(const put_snapshot_command& c) -> volume_record_status {
        const auto& sn = c._record;
        if (sn._id == 0 || sn._account.empty() || sn._volume == 0) {
            return volume_record_status::invalid;
        }
        if (_snapshots.contains(sn._id)) {
            return volume_record_status::duplicate;
        }
        _snapshots.emplace(sn._id, sn);
        return volume_record_status::ok;
    }
    auto apply_one(const fail_snapshot_command& c) -> volume_record_status {
        const auto it = _snapshots.find(c._id);
        if (it == _snapshots.end() || it->second._account != c._account) {
            return volume_record_status::unknown;
        }
        it->second._failed = true;
        return volume_record_status::ok;
    }
    auto apply_one(const delete_snapshot_record_command& c) -> volume_record_status {
        const auto it = _snapshots.find(c._id);
        if (it == _snapshots.end() || it->second._account != c._account) {
            return volume_record_status::unknown;
        }
        if (it->second._deleted_ms == 0) {
            it->second._deleted_ms = c._now_ms;
        }
        // A deleted snapshot restores nothing, fast or not.
        std::erase_if(_fast_restores, [&](const auto& kv) { return kv.first.first == c._id; });
        return volume_record_status::ok;
    }
    auto apply_one(const enable_fast_restore_command& c) -> volume_record_status {
        const auto it = _snapshots.find(c._snapshot);
        if (it == _snapshots.end() || it->second._account != c._account ||
            it->second._deleted_ms != 0) {
            return volume_record_status::unknown;
        }
        if (c._zone.empty()) {
            return volume_record_status::invalid;
        }
        const std::pair key{c._snapshot, c._zone};
        if (_fast_restores.contains(key)) {
            return volume_record_status::ok;  // already on: keeps its first time
        }
        const auto held = std::ranges::count_if(_fast_restores, [&](const auto& kv) {
            const auto s = _snapshots.find(kv.first.first);
            return s != _snapshots.end() && s->second._account == c._account;
        });
        if (static_cast<std::size_t>(held) >= k_max_fast_restores) {
            return volume_record_status::limit;
        }
        _fast_restores.emplace(key, c._now_ms);
        return volume_record_status::ok;
    }
    auto apply_one(const disable_fast_restore_command& c) -> volume_record_status {
        const auto it = _snapshots.find(c._snapshot);
        if (it == _snapshots.end() || it->second._account != c._account) {
            return volume_record_status::unknown;
        }
        _fast_restores.erase(std::pair{c._snapshot, c._zone});
        return volume_record_status::ok;
    }
    auto apply_one(const forget_snapshot_command& c) -> volume_record_status {
        const auto it = _snapshots.find(c._id);
        if (it == _snapshots.end()) {
            return volume_record_status::unknown;
        }
        if (it->second._deleted_ms == 0) {
            return volume_record_status::invalid;  // only a deleted one is forgotten
        }
        _snapshots.erase(it);
        return volume_record_status::ok;
    }

    auto apply_one(const put_lineage_command& c) -> lineage_status { return _lineages.apply(c); }
    auto apply_one(const lineage_ready_command& c) -> lineage_status { return _lineages.apply(c); }
    auto apply_one(const lineage_state_command& c) -> lineage_status { return _lineages.apply(c); }

    std::map<std::uint64_t, volume_record> _volumes;
    lineage_table _lineages;
    std::map<std::uint64_t, snapshot_record> _snapshots;
    std::map<std::pair<std::uint64_t, std::string>, std::int64_t> _fast_restores;
    std::uint64_t _last_applied = 0;
};

// ---- the backend, as the service sees it ----------------------------------------

/// What the service asks of a volume's backend, its view of a volume, its
/// refusals and the backend itself are the core concept the EC2 module
/// shares with khold (raft/block_volume_backend.hpp): hold's backend is
/// ec2_volume_backend.hpp's, khold's lives in the khold module, and
/// ec2_volume_router.hpp picks one per volume class.
using volume_spec = kythira::block_volume_spec;
using volume_condition = kythira::block_volume_condition;
using volume_refusal = kythira::block_volume_refusal;
using volume_backend = kythira::block_volume_backend;
using volume_source = kythira::block_volume_source;
using snapshot_spec = kythira::block_snapshot_spec;
using snapshot_state = kythira::block_snapshot_state;
using snapshot_condition = kythira::block_snapshot_condition;

/// The volume-record group, as the service reaches it.
class volume_record_store : public lineage_store {
public:
    virtual auto submit(const volume_record_command& c) -> std::optional<volume_record_status> = 0;
    virtual auto read(const std::function<void(const volume_record_state_machine&)>& f) const
        -> void = 0;

    [[nodiscard]] auto lineage(std::string_view account, std::uint64_t id) const
        -> std::optional<lineage_record> override {
        std::optional<lineage_record> out;
        read([&](const volume_record_state_machine& sm) {
            if (const auto* l = sm.lineages().find(account, id)) {
                out = *l;
            }
        });
        return out;
    }
};

class local_volume_record_store final : public volume_record_store {
public:
    auto submit(const volume_record_command& c) -> std::optional<volume_record_status> override {
        return static_cast<volume_record_status>(apply(c));
    }
    auto submit_lineage(const lineage_command& c) -> std::optional<lineage_status> override {
        return static_cast<lineage_status>(
            std::visit([this](const auto& v) { return apply(volume_record_command{v}); }, c));
    }
    auto read(const std::function<void(const volume_record_state_machine&)>& f) const
        -> void override {
        const std::scoped_lock lock(_mutex);
        f(_sm);
    }

private:
    auto apply(const volume_record_command& c) -> std::uint8_t {
        const std::scoped_lock lock(_mutex);
        return std::to_integer<std::uint8_t>(_sm.apply(encode_command(c), ++_index).front());
    }

    mutable std::mutex _mutex;
    volume_record_state_machine _sm;
    std::uint64_t _index = 0;
};

/// EBS's bounds per type (sizes in GiB, throughput in MiB/s).
struct volume_type_limits {
    std::uint32_t _min_size = 1;
    std::uint32_t _max_size = 16384;
    std::uint32_t _min_iops = 0;
    std::uint32_t _max_iops = 0;
    std::uint32_t _iops_per_gib = 0;  ///< the most IOPS per GiB (0: no ratio)
    std::uint32_t _min_throughput = 0;
    std::uint32_t _max_throughput = 0;
};

struct volume_limits {
    volume_type_limits _gp2{1, 16384, 100, 16000, 3, 128, 250};
    volume_type_limits _gp3{1, 16384, 3000, 16000, 500, 125, 1000};
    volume_type_limits _io1{4, 16384, 100, 64000, 50, 0, 1000};
    volume_type_limits _io2{4, 16384, 100, 64000, 500, 0, 4000};
    std::uint32_t _gp3_throughput_per_iops_milli = 250;  ///< 0.25 MiB/s per IOPS

    [[nodiscard]] auto of(volume_type t) const -> const volume_type_limits& {
        switch (t) {
            case volume_type::gp2:
                return _gp2;
            case volume_type::gp3:
                return _gp3;
            case volume_type::io1:
                return _io1;
            case volume_type::io2:
                return _io2;
        }
        return _gp2;
    }
};

inline constexpr std::uint32_t k_ebs_block_size = 512;

/// One instance's attachment of a volume, as DescribeVolumes shows it
/// (task 13: the instance records hold them).
struct volume_attachment_view {
    std::string _instance{};  ///< `i-...`
    std::string _device{};
    std::string _status{};  ///< attaching, attached, detaching
    std::int64_t _attached_ms = 0;
    bool _delete_on_termination = false;
};

class volume_service {
public:
    using default_key_fn = std::function<std::string(const call_context&)>;
    using attachments_fn =
        std::function<std::vector<volume_attachment_view>(std::string_view account, std::uint64_t)>;

    volume_service(catalog_store& catalog, volume_record_store& records, volume_backend& backend,
                   lineage_keys& keys, region_config region,
                   std::shared_ptr<const aws_query::marker_sealer> sealer,
                   default_key_fn default_key, volume_limits limits = {})
        : _catalog(catalog),
          _records(records),
          _backend(backend),
          _keys(keys),
          _region(std::move(region)),
          _sealer(std::move(sealer)),
          _default_key(std::move(default_key)),
          _limits(limits) {}

    /// Where DescribeVolumes finds each volume's attachments (the instance
    /// service's records); without it every `attachmentSet` is empty.
    auto set_attachments(attachments_fn f) -> void { _attachments = std::move(f); }

    /// A volume a launch creates for an instance (RunInstances' block
    /// device mappings and snapshot roots, task 13): CreateVolume's checks
    /// and steps on `p`, which holds CreateVolume's parameters, for the
    /// caller in `ctx`.
    auto create_for_instance(const call_context& ctx, const aws_ec2::params& p)
        -> aws_ec2::result<volume_record> {
        auto in = create_inputs(ctx, p);
        if (!in) {
            return in.err();
        }
        return make_volume(ctx, *in);
    }

    /// Deletes volume `id` of `account` as DeleteVolume does, for a
    /// termination or a launch undone: true once it is gone (or never
    /// was), false while the backend still holds an attachment or cannot
    /// answer.
    auto delete_for_instance(std::string_view account, std::uint64_t id) -> bool {
        std::optional<volume_record> v;
        _records.read([&](const volume_record_state_machine& sm) {
            if (const auto* r = sm.find(account, id)) {
                v = *r;
            }
        });
        if (!v || v->_deleted_ms != 0) {
            return true;
        }
        return delete_record(*v) == volume_refusal::none;
    }

    /// Volume `id` of `account`, if it exists and is neither deleted nor
    /// failed.
    [[nodiscard]] auto live_volume(std::string_view account, std::uint64_t id) const
        -> std::optional<volume_record> {
        std::optional<volume_record> out;
        _records.read([&](const volume_record_state_machine& sm) {
            const auto* r = sm.find(account, id);
            if (r != nullptr && r->_deleted_ms == 0 && !r->_failed) {
                out = *r;
            }
        });
        return out;
    }

    template<class FrontEnd> void register_with(FrontEnd& fe) {
        const auto bind = [this](auto prep, auto exec) -> operation_handler {
            return {[this, prep](call_context& c, const aws_ec2::params& p) {
                        return (this->*prep)(c, p);
                    },
                    [this, exec](call_context& c, const aws_ec2::params& p) {
                        return (this->*exec)(c, p);
                    }};
        };
        const auto read = [this](auto exec) -> operation_handler {
            return {[](call_context&, const aws_ec2::params&) -> aws_ec2::result<authz_plan> {
                        return authz_plan{};
                    },
                    [this, exec](call_context& c, const aws_ec2::params& p) {
                        return (this->*exec)(c, p);
                    }};
        };
        fe.on("CreateVolume", bind(&volume_service::prepare_create, &volume_service::create));
        fe.on("CopyVolumes", bind(&volume_service::prepare_copy, &volume_service::copy));
        fe.on("DeleteVolume", bind(&volume_service::prepare_volume, &volume_service::remove));
        fe.on("ModifyVolume", bind(&volume_service::prepare_volume, &volume_service::modify));
        fe.on("EnableVolumeIO", bind(&volume_service::prepare_volume, &volume_service::enable_io));
        fe.on("ModifyVolumeAttribute",
              bind(&volume_service::prepare_volume, &volume_service::modify_attribute));
        fe.on("DescribeVolumeAttribute",
              bind(&volume_service::prepare_volume, &volume_service::describe_attribute));
        fe.on("DescribeVolumes", read(&volume_service::describe_volumes));
        fe.on("DescribeVolumeStatus", read(&volume_service::describe_status));
        fe.on("DescribeVolumesModifications", read(&volume_service::describe_modifications));
    }

    /// The leader's sweep: forgets deleted snapshots the backend has swept
    /// (asking it to delete each again, which is how a lost DeleteSnapshot
    /// answer is finished too), retires lineages no volume or snapshot uses
    /// (finishing any a lost answer left half done), then drops volume
    /// records deleted more than an hour ago.
    auto purge(std::int64_t now_ms) -> void {
        std::vector<std::uint64_t> deleted;
        _records.read([&](const volume_record_state_machine& sm) {
            for (const auto& [id, sn] : sm.snapshots()) {
                if (sn._deleted_ms != 0) {
                    deleted.push_back(id);
                }
            }
        });
        for (const auto id : deleted) {
            const auto r = _backend.delete_snapshot(id);
            // Gone from the backend, or one it never held (hold refuses
            // every snapshot, so only a failed create leaves one there).
            if (r == volume_refusal::unknown_snapshot || r == volume_refusal::unsupported) {
                (void)_records.submit(forget_snapshot_command{id});
            }
        }
        std::vector<std::pair<std::string, std::uint64_t>> unused;
        _records.read([&](const volume_record_state_machine& sm) {
            for (const auto& [id, l] : sm.lineages().all()) {
                if (l._state != lineage_state::retired && !sm.lineage_in_use(id)) {
                    unused.emplace_back(l._account, id);
                }
            }
        });
        for (const auto& [account, id] : unused) {
            (void)_keys.retire(account, id);
        }
        (void)_records.submit(purge_volumes_command{now_ms});
    }

private:
    catalog_store& _catalog;
    volume_record_store& _records;
    volume_backend& _backend;
    lineage_keys& _keys;
    region_config _region;
    std::shared_ptr<const aws_query::marker_sealer> _sealer;
    default_key_fn _default_key;
    volume_limits _limits;
    attachments_fn _attachments{};

    using result_xml = aws_ec2::result<std::string>;
    using plan_result = aws_ec2::result<authz_plan>;

    // ---- helpers --------------------------------------------------------------

    [[nodiscard]] static auto invalid(std::string m) -> aws_ec2::error {
        return aws_ec2::make_error(aws_ec2::codes::invalid_parameter_value, std::move(m));
    }
    [[nodiscard]] static auto unsupported(std::string m) -> aws_ec2::error {
        return aws_ec2::make_error(aws_ec2::codes::unsupported_operation, std::move(m));
    }
    [[nodiscard]] static auto unavailable() -> aws_ec2::error {
        return aws_ec2::make_error(aws_ec2::codes::internal_error,
                                   "The request could not be committed in time; retry it.");
    }
    [[nodiscard]] static auto now_ms() -> std::int64_t {
        return std::chrono::duration_cast<std::chrono::milliseconds>(
                   std::chrono::system_clock::now().time_since_epoch())
            .count();
    }
    [[nodiscard]] static auto not_found(std::string_view id) -> aws_ec2::error {
        return aws_ec2::make_error("InvalidVolume.NotFound",
                                   "The volume '" + std::string(id) + "' does not exist.");
    }

    [[nodiscard]] static auto refusal_error(volume_refusal r, std::string_view id)
        -> aws_ec2::error {
        switch (r) {
            case volume_refusal::no_placement:
                return aws_ec2::make_error("InsufficientVolumeCapacity",
                                           "There is not enough capacity to fulfill your EBS "
                                           "volume provision request.");
            case volume_refusal::attached:
                return aws_ec2::make_error("VolumeInUse",
                                           "Volume " + std::string(id) + " is currently attached.");
            case volume_refusal::unknown:
                return not_found(id);
            case volume_refusal::busy:
                return aws_ec2::make_error(
                    "IncorrectModificationState",
                    "Volume " + std::string(id) + " is being modified or snapshotted.");
            case volume_refusal::shrink:
                return invalid("New size cannot be smaller than existing size.");
            case volume_refusal::no_candidate:
                return aws_ec2::make_error(
                    "IncorrectState",
                    "No replica of volume " + std::string(id) + " can resume I/O yet.");
            case volume_refusal::unsupported:
                return unsupported("Volume " + std::string(id) +
                                   ": snapshots, restores and copies need a volume class that "
                                   "khold serves (EC2_VOLUME_BACKENDS).");
            case volume_refusal::unknown_snapshot:
                return aws_ec2::make_error(
                    "InvalidSnapshot.NotFound",
                    "The snapshot named for " + std::string(id) + " does not exist.");
            case volume_refusal::snapshot_busy:
                return aws_ec2::make_error("IncorrectState",
                                           "The snapshot named for " + std::string(id) +
                                               " is not in a state that allows it.");
            case volume_refusal::unavailable:
            case volume_refusal::none:
            case volume_refusal::other:
                break;
        }
        return unavailable();
    }

    [[nodiscard]] auto zone_id(std::string_view name) const -> std::string {
        for (const auto& z : _region._zones) {
            if (z._name == name) {
                return z._id;
            }
        }
        return {};
    }

    template<class F> auto read_records(F&& f) const {
        using R = decltype(f(std::declval<const volume_record_state_machine&>()));
        std::optional<R> out;
        _records.read([&](const volume_record_state_machine& sm) { out = f(sm); });
        return std::move(*out);
    }

    [[nodiscard]] auto record(const call_context& ctx, std::uint64_t id) const
        -> std::optional<volume_record> {
        return read_records([&](const volume_record_state_machine& sm) {
            const auto* v = sm.find(ctx._principal.account, id);
            return v == nullptr ? std::nullopt : std::optional{*v};
        });
    }

    static auto volume_id(const aws_ec2::params& p) -> aws_ec2::result<std::uint64_t> {
        const auto text = p.get("VolumeId");
        if (!text || text->empty()) {
            return aws_ec2::make_error(aws_ec2::codes::missing_parameter,
                                       "The request must contain the parameter VolumeId");
        }
        const auto id = parse_id(id_kind::volume, *text);
        if (!id) {
            return aws_ec2::make_error(malformed_id_code(id_kind::volume),
                                       "Invalid id: \"" + std::string(*text) + "\"");
        }
        return *id;
    }

    /// Checked target values for a type: size, IOPS, throughput.
    struct shape {
        volume_type _type = volume_type::gp2;
        std::uint32_t _size = 0;
        std::uint32_t _iops = 0;
        std::uint32_t _throughput = 0;
        bool _multi_attach = false;
    };

    [[nodiscard]] auto check_shape(shape s, bool iops_given, bool throughput_given) const
        -> aws_ec2::result<shape> {
        const auto& l = _limits.of(s._type);
        const auto name = std::string(volume_type_name(s._type));
        if (s._size < l._min_size || s._size > l._max_size) {
            return invalid("Volume of " + std::to_string(s._size) + "GiB is not valid for " + name +
                           "; the size must be between " + std::to_string(l._min_size) + " and " +
                           std::to_string(l._max_size) + " GiB.");
        }
        switch (s._type) {
            case volume_type::gp2:
                if (iops_given || throughput_given) {
                    return invalid("Iops and Throughput are not supported for gp2 volumes.");
                }
                s._iops = std::clamp(s._size * 3, l._min_iops, l._max_iops);
                s._throughput = s._size <= 170 ? l._min_throughput : l._max_throughput;
                break;
            case volume_type::gp3:
                if (!iops_given) {
                    s._iops = l._min_iops;
                }
                if (!throughput_given) {
                    s._throughput = l._min_throughput;
                }
                if (s._throughput < l._min_throughput || s._throughput > l._max_throughput) {
                    return invalid("Throughput must be between " +
                                   std::to_string(l._min_throughput) + " and " +
                                   std::to_string(l._max_throughput) + " MiB/s for gp3.");
                }
                if (static_cast<std::uint64_t>(s._throughput) * 1000 >
                    static_cast<std::uint64_t>(s._iops) * _limits._gp3_throughput_per_iops_milli) {
                    return invalid("Throughput cannot exceed 0.25 MiB/s per provisioned IOPS.");
                }
                break;
            case volume_type::io1:
            case volume_type::io2:
                if (!iops_given) {
                    return aws_ec2::make_error(
                        aws_ec2::codes::missing_parameter,
                        "The parameter iops must be specified for " + name + " volumes.");
                }
                if (throughput_given) {
                    return invalid("Throughput is supported only for gp3 volumes.");
                }
                s._throughput = std::min(l._max_throughput, s._iops / 4);
                break;
        }
        if (s._iops < l._min_iops || s._iops > l._max_iops) {
            return invalid("Iops must be between " + std::to_string(l._min_iops) + " and " +
                           std::to_string(l._max_iops) + " for " + name + " volumes.");
        }
        if (l._iops_per_gib != 0 && s._type != volume_type::gp2 &&
            static_cast<std::uint64_t>(s._iops) >
                static_cast<std::uint64_t>(s._size) * l._iops_per_gib &&
            s._iops > l._min_iops) {
            return invalid("Iops to volume size ratio of " +
                           std::to_string(s._iops / std::max<std::uint32_t>(s._size, 1)) +
                           " is too high; maximum is " + std::to_string(l._iops_per_gib) + ".");
        }
        if (s._multi_attach && !provisioned(s._type)) {
            return aws_ec2::make_error(aws_ec2::codes::invalid_parameter_combination,
                                       "Multi-Attach is supported only for io1 and io2 volumes.");
        }
        return s;
    }

    [[nodiscard]] static auto spec_of(std::uint64_t id, std::uint64_t lineage, const shape& s)
        -> volume_spec {
        return {._id = id,
                ._lineage = lineage,
                ._capacity_blocks =
                    static_cast<std::uint64_t>(s._size) * (1ULL << 30U) / k_ebs_block_size,
                ._provisioned = provisioned(s._type),
                ._iops = s._iops,
                ._mib_per_s = s._throughput,
                ._multi_attach = s._multi_attach};
    }

    // ---- derived state ----------------------------------------------------------

    [[nodiscard]] static auto state_of(const volume_record& v,
                                       const std::optional<volume_condition>& c)
        -> std::string_view {
        if (v._failed) {
            return "error";
        }
        if (v._deleted_ms != 0) {
            return c ? "deleting" : "deleted";
        }
        if (!c) {
            return "error";  // lost without being asked: an operator's matter
        }
        if (c->_members == 0 || c->_reported < c->_members || c->_creating) {
            return "creating";
        }
        return c->_attachments == 0 ? "available" : "in-use";
    }

    [[nodiscard]] static auto status_of(const volume_record& v,
                                        const std::optional<volume_condition>& c)
        -> std::string_view {
        const auto state = state_of(v, c);
        if (!c || state == "creating" || state == "error") {
            return "insufficient-data";
        }
        if (c->_io_suspended || c->_impaired) {
            return "impaired";
        }
        if (!c->_serving) {
            return "insufficient-data";
        }
        if (c->_in_sync < c->_replicas) {
            return "warning";
        }
        return "ok";
    }

    [[nodiscard]] static auto modification_state(const volume_record& v,
                                                 const volume_modification& m,
                                                 const std::optional<volume_condition>& c)
        -> std::string_view {
        if (&m != &v._modifications.back()) {
            return "completed";  // superseded by a later one
        }
        const auto blocks =
            static_cast<std::uint64_t>(m._target_size) * (1ULL << 30U) / k_ebs_block_size;
        if (c && c->_capacity_blocks >= blocks && c->_in_sync >= c->_replicas) {
            return "completed";
        }
        return "optimizing";
    }

    // ---- prepare ---------------------------------------------------------------

    static auto tags_of(const aws_ec2::params& p) -> aws_ec2::result<tag_map> {
        auto all = tags_on_create(p, {"volume"});
        if (!all) {
            return all.err();
        }
        const auto it = all->find("volume");
        return it == all->end() ? tag_map{} : it->second;
    }

    struct create_input {
        shape _shape{};
        std::string _zone{};
        std::string _kms_key{};
        tag_map _tags{};
        std::optional<snapshot_record> _snapshot{};  ///< restored from it
        std::uint32_t _hydrate_mib_per_s = 0;        ///< VolumeInitializationRate
    };

    /// The snapshot a restore names: the caller's, completed, not deleted.
    [[nodiscard]] auto restorable(const call_context& ctx, std::string_view text) const
        -> aws_ec2::result<snapshot_record> {
        const auto id = parse_id(id_kind::snapshot, text);
        if (!id) {
            return aws_ec2::make_error(malformed_id_code(id_kind::snapshot),
                                       "Invalid id: \"" + std::string(text) + "\"");
        }
        const auto sn = read_records([&](const volume_record_state_machine& sm) {
            const auto* r = sm.find_snapshot(ctx._principal.account, *id);
            return r == nullptr || r->_deleted_ms != 0 ? std::nullopt : std::optional{*r};
        });
        if (!sn) {
            return aws_ec2::make_error("InvalidSnapshot.NotFound",
                                       "The snapshot '" + std::string(text) + "' does not exist.");
        }
        const auto c = _backend.snapshot_condition(*id);
        if (sn->_failed || !c || c->_state != snapshot_state::completed) {
            return aws_ec2::make_error("IncorrectState",
                                       "Snapshot '" + std::string(text) +
                                           "' is not completed; a volume can be created only "
                                           "from a completed snapshot.");
        }
        return *sn;
    }

    [[nodiscard]] auto create_inputs(const call_context& ctx, const aws_ec2::params& p) const
        -> aws_ec2::result<create_input> {
        for (const auto* name : {"OutpostArn", "Operator.Principal"}) {
            if (p.has(name)) {
                return unsupported(std::string(name) + " is not supported.");
            }
        }
        create_input in;
        if (const auto snap = p.get("SnapshotId"); snap && !snap->empty()) {
            auto sn = restorable(ctx, *snap);
            if (!sn) {
                return sn.err();
            }
            in._snapshot = *sn;
        }
        auto rate = p.integer("VolumeInitializationRate", 100, 300);
        if (!rate) {
            return rate.err();
        }
        if (*rate) {
            if (!in._snapshot) {
                return aws_ec2::make_error(aws_ec2::codes::invalid_parameter_combination,
                                           "VolumeInitializationRate can be specified only with "
                                           "SnapshotId.");
            }
            in._hydrate_mib_per_s = static_cast<std::uint32_t>(**rate);
        }
        const auto type_text = p.get("VolumeType").value_or("gp2");
        const auto type = parse_volume_type(type_text);
        if (!type) {
            if (type_text == "st1" || type_text == "sc1" || type_text == "standard") {
                return unsupported("Volume type " + std::string(type_text) +
                                   " is not supported; use gp2, gp3, io1 or io2.");
            }
            return invalid("Value (" + std::string(type_text) +
                           ") for parameter volumeType is invalid.");
        }
        auto given = p.integer("Size", 1, 1LL << 20);
        if (!given) {
            return given.err();
        }
        std::optional<std::int64_t> size_gib = *given;
        if (!size_gib && in._snapshot) {
            size_gib = in._snapshot->_volume_size;  // the snapshot's size by default
        }
        const auto* size = &size_gib;
        if (!*size) {
            return aws_ec2::make_error(aws_ec2::codes::missing_parameter,
                                       "The request must contain the parameter size or "
                                       "snapshotId");
        }
        if (in._snapshot && **size < in._snapshot->_volume_size) {
            return invalid(
                "Volume of size " + std::to_string(**size) + "GiB is smaller than snapshot '" +
                render_id(id_kind::snapshot, in._snapshot->_id) +
                "', expect size >= " + std::to_string(in._snapshot->_volume_size) + "GiB");
        }
        auto iops = p.integer("Iops", 1, 1LL << 20);
        if (!iops) {
            return iops.err();
        }
        auto tput = p.integer("Throughput", 1, 1LL << 20);
        if (!tput) {
            return tput.err();
        }
        auto multi = p.boolean("MultiAttachEnabled");
        if (!multi) {
            return multi.err();
        }
        auto checked =
            check_shape(shape{._type = *type,
                              ._size = static_cast<std::uint32_t>(**size),
                              ._iops = static_cast<std::uint32_t>(iops->value_or(0)),
                              ._throughput = static_cast<std::uint32_t>(tput->value_or(0)),
                              ._multi_attach = multi->value_or(false)},
                        iops->has_value(), tput->has_value());
        if (!checked) {
            return checked.err();
        }
        in._shape = *checked;
        const auto zone = p.get("AvailabilityZone");
        const auto zid = p.get("AvailabilityZoneId");
        if (!zone && !zid) {
            return aws_ec2::make_error(aws_ec2::codes::missing_parameter,
                                       "The request must contain the parameter "
                                       "AvailabilityZone");
        }
        for (const auto& z : _region._zones) {
            if ((zone && z._name == *zone) || (zid && z._id == *zid)) {
                in._zone = z._name;
            }
        }
        if (in._zone.empty()) {
            return invalid("Value (" + std::string(zone ? *zone : *zid) +
                           ") for parameter availabilityZone is invalid.");
        }
        if (const auto key = p.get("KmsKeyId")) {
            const auto arn = kms_key_arn(*key, ctx._partition, ctx._region, ctx._principal.account);
            if (!arn) {
                return invalid("Invalid id: \"" + std::string(*key) +
                               "\" (expecting \"key ID, alias or ARN\")");
            }
            in._kms_key = *arn;
            // A restore keeps the snapshot's lineage, and so its key: one
            // under another key is a new lineage whose data oar-blk would
            // re-encrypt as it copies, which no backend does yet.
            if (in._snapshot && in._kms_key != in._snapshot->_kms_key) {
                return unsupported(
                    "A volume restored from a snapshot keeps the snapshot's KMS "
                    "key; re-encrypting it under another is not supported yet.");
            }
        } else {
            in._kms_key = in._snapshot ? in._snapshot->_kms_key : _default_key(ctx);
        }
        auto tags = tags_of(p);
        if (!tags) {
            return tags.err();
        }
        in._tags = *tags;
        return in;
    }

    auto prepare_create(call_context& ctx, const aws_ec2::params& p) -> plan_result {
        auto in = create_inputs(ctx, p);
        if (!in) {
            return in.err();
        }
        authz_plan plan;
        auto& c = plan.on("volume", "*");
        c._keys.emplace_back(
            "ec2:VolumeType",
            std::vector<std::string>{std::string(volume_type_name(in->_shape._type))});
        c._keys.emplace_back("ec2:VolumeSize",
                             std::vector<std::string>{std::to_string(in->_shape._size)});
        c._keys.emplace_back("ec2:Encrypted", std::vector<std::string>{"true"});
        c._keys.emplace_back("ec2:AvailabilityZone", std::vector<std::string>{in->_zone});
        if (in->_snapshot) {
            // EC2 also checks CreateVolume on the snapshot it restores.
            auto& sn = plan.on("snapshot", render_id(id_kind::snapshot, in->_snapshot->_id));
            sn._resource_tags = to_pairs(in->_snapshot->_tags);
            sn._keys.emplace_back(
                "ec2:VolumeSize",
                std::vector<std::string>{std::to_string(in->_snapshot->_volume_size)});
        }
        if (!in->_tags.empty()) {
            plan.tag_on_create(ctx._operation, "volume", "*", to_pairs(in->_tags));
        }
        return plan;
    }

    auto prepare_volume(call_context& ctx, const aws_ec2::params& p) -> plan_result {
        auto id = volume_id(p);
        if (!id) {
            return id.err();
        }
        authz_plan plan;
        auto& c = plan.on("volume", render_id(id_kind::volume, *id));
        if (const auto v = record(ctx, *id)) {
            c._resource_tags = to_pairs(v->_tags);
            c._keys.emplace_back("ec2:VolumeType",
                                 std::vector<std::string>{std::string(volume_type_name(v->_type))});
        }
        return plan;
    }

    // ---- execute ----------------------------------------------------------------

    [[nodiscard]] auto attachments(const volume_record& v) const
        -> std::vector<volume_attachment_view> {
        if (!_attachments || v._deleted_ms != 0) {
            return {};
        }
        return _attachments(v._account, v._id);
    }

    auto render_volume(aws_query::xml_writer& w, const volume_record& v,
                       const std::optional<volume_condition>& c) const -> void {
        const auto id = render_id(id_kind::volume, v._id);
        w.element("volumeId", id)
            .element("size", std::to_string(v._size_gib))
            .element("availabilityZone", v._zone)
            .element("availabilityZoneId", zone_id(v._zone))
            .element("status", state_of(v, c))
            .element("createTime", aws_ec2::timestamp(std::chrono::system_clock::time_point(
                                       std::chrono::milliseconds(v._created_ms))))
            .open("attachmentSet");
        for (const auto& a : attachments(v)) {
            w.open("item")
                .element("attachTime", aws_ec2::timestamp(std::chrono::system_clock::time_point(
                                           std::chrono::milliseconds(a._attached_ms))))
                .element("device", a._device)
                .element("instanceId", a._instance)
                .element("status", a._status)
                .element("volumeId", id)
                .boolean("deleteOnTermination", a._delete_on_termination)
                .close();
        }
        w.close()
            .element("volumeType", volume_type_name(v._type))
            .element("iops", std::to_string(v._iops));
        if (v._type == volume_type::gp3) {
            w.element("throughput", std::to_string(v._throughput));
        }
        w.boolean("encrypted", true)
            .element("kmsKeyId", v._kms_key)
            .boolean("multiAttachEnabled", v._multi_attach)
            .boolean("fastRestored", v._fast_restored)
            .element("snapshotId",
                     v._snapshot == 0 ? std::string{} : render_id(id_kind::snapshot, v._snapshot))
            .element("ownerId", v._account)
            .element("sseType", "sse-ebs");
        if (v._source_volume != 0) {
            w.element("sourceVolumeId", render_id(id_kind::volume, v._source_volume));
        }
        if (v._initialization_rate != 0) {
            w.element("volumeInitializationRate", std::to_string(v._initialization_rate));
        }
        aws_ec2::tag_set(w, v._tags);
    }

    auto create(call_context& ctx, const aws_ec2::params& p) -> result_xml {
        return run_once(_catalog, ctx, p, 24LL * 60 * 60 * 1000, [&]() -> result_xml {
            auto in = create_inputs(ctx, p);
            if (!in) {
                return in.err();
            }
            auto v = make_volume(ctx, *in);
            if (!v) {
                return v.err();
            }
            aws_query::xml_writer w;
            render_volume(w, *v, _backend.condition(v->_id));
            return w.str();
        });
    }

    /// CreateVolume's record, key and backend volume for `in`; the record
    /// is marked failed when the key or the backend refuses.
    auto make_volume(const call_context& ctx, const create_input& in)
        -> aws_ec2::result<volume_record> {
        const auto ids = _catalog.catalog(allocate_ids_command{id_kind::volume, 1});
        if (!ids) {
            return unavailable();
        }
        if (ids->_status != catalog_status::ok) {
            return aws_ec2::make_error(aws_ec2::codes::internal_error,
                                       "The region has run out of volume identifiers.");
        }
        volume_record v;
        v._id = ids->_first;
        v._account = ctx._principal.account;
        v._zone = in._zone;
        v._type = in._shape._type;
        v._size_gib = in._shape._size;
        v._iops = in._shape._iops;
        v._throughput = in._shape._throughput;
        v._multi_attach = in._shape._multi_attach;
        v._kms_key = in._kms_key;
        // A new volume starts its own lineage (IDs are never reused); a
        // restore joins its snapshot's, whose key reads its chunks.
        v._lineage = in._snapshot ? in._snapshot->_lineage : v._id;
        v._snapshot = in._snapshot ? in._snapshot->_id : 0;
        v._initialization_rate = in._hydrate_mib_per_s;
        v._created_ms = now_ms();
        v._tags = in._tags;
        // Fast snapshot restore on for this snapshot in this zone: the
        // backend copies it at its fast rate and keeps it `creating`
        // until every block is there.
        v._fast_restored = in._snapshot && read_records([&](const auto& sm) {
                               return sm.fast_restore(in._snapshot->_id, v._zone).has_value();
                           });
        const auto put = _records.submit(put_volume_command{v});
        if (!put || (*put != volume_record_status::ok && *put != volume_record_status::duplicate)) {
            return unavailable();
        }
        if (auto e = _keys.provision(v._account, v._lineage, v._kms_key, ctx._principal)) {
            (void)_records.submit(fail_volume_command{v._account, v._id});
            return *e;
        }
        auto spec = spec_of(v._id, v._lineage, in._shape);
        if (in._snapshot) {
            spec._source = volume_source{._kind = volume_source::kind::snapshot,
                                         ._id = in._snapshot->_id,
                                         ._fast = v._fast_restored,
                                         ._hydrate_mib_per_s = in._hydrate_mib_per_s};
        }
        const auto r = _backend.create(spec);
        if (r != volume_refusal::none) {
            (void)_records.submit(fail_volume_command{v._account, v._id});
            return refusal_error(r, render_id(id_kind::volume, v._id));
        }
        return v;
    }

    // ---- CopyVolumes -------------------------------------------------------------

    struct copy_input {
        volume_record _source{};
        shape _shape{};
        tag_map _tags{};
    };

    /// A copy is the backend's clone: same lineage (so the same key and
    /// group), size and zone as its source, read from a cut of the source
    /// while the guest keeps writing. The type may change within the
    /// source's class; a size, class or key of its own is refused until a
    /// backend can copy into one.
    [[nodiscard]] auto copy_inputs(const call_context& ctx, const aws_ec2::params& p) const
        -> aws_ec2::result<copy_input> {
        const auto text = p.get("SourceVolumeId");
        if (!text || text->empty()) {
            return aws_ec2::make_error(aws_ec2::codes::missing_parameter,
                                       "The request must contain the parameter SourceVolumeId");
        }
        const auto id = parse_id(id_kind::volume, *text);
        if (!id) {
            return aws_ec2::make_error(malformed_id_code(id_kind::volume),
                                       "Invalid id: \"" + std::string(*text) + "\"");
        }
        const auto src = record(ctx, *id);
        if (!src || src->_deleted_ms != 0 || src->_failed) {
            return not_found(*text);
        }
        copy_input in;
        in._source = *src;
        auto size = p.integer("Size", 1, 1LL << 20);
        auto iops = p.integer("Iops", 1, 1LL << 20);
        auto tput = p.integer("Throughput", 1, 1LL << 20);
        for (const auto* e : {&size, &iops, &tput}) {
            if (!*e) {
                return e->err();
            }
        }
        auto multi = p.boolean("MultiAttachEnabled");
        if (!multi) {
            return multi.err();
        }
        auto encrypted = p.boolean("Encrypted");
        if (!encrypted) {
            return encrypted.err();
        }
        if (*encrypted && !**encrypted) {
            return aws_ec2::make_error(aws_ec2::codes::invalid_parameter_combination,
                                       "Every volume is encrypted; Encrypted cannot be false.");
        }
        if (*size && **size != src->_size_gib) {
            return unsupported(
                "A copy keeps its source's size; grow it with ModifyVolume once "
                "it is available.");
        }
        auto type = src->_type;
        if (const auto t = p.get("VolumeType")) {
            const auto parsed = parse_volume_type(*t);
            if (!parsed) {
                return invalid("Value (" + std::string(*t) +
                               ") for parameter volumeType is invalid.");
            }
            type = *parsed;
        }
        if (provisioned(type) != provisioned(src->_type)) {
            return unsupported("A copy keeps its source's class: " +
                               std::string(provisioned(src->_type) ? "io1 or io2" : "gp2 or gp3") +
                               ".");
        }
        if (const auto key = p.get("KmsKeyId")) {
            const auto arn = kms_key_arn(*key, ctx._partition, ctx._region, ctx._principal.account);
            if (!arn) {
                return invalid("Invalid id: \"" + std::string(*key) +
                               "\" (expecting \"key ID, alias or ARN\")");
            }
            if (*arn != src->_kms_key) {
                return unsupported(
                    "A copy keeps its source's KMS key; re-encrypting it under "
                    "another is not supported yet.");
            }
        }
        const bool same_type = type == src->_type;
        auto checked = check_shape(
            shape{._type = type,
                  ._size = src->_size_gib,
                  ._iops = static_cast<std::uint32_t>(iops->value_or(same_type ? src->_iops : 0)),
                  ._throughput =
                      static_cast<std::uint32_t>(tput->value_or(same_type ? src->_throughput : 0)),
                  ._multi_attach = multi->value_or(src->_multi_attach)},
            iops->has_value() || (same_type && type != volume_type::gp2),
            tput->has_value() || (same_type && type == volume_type::gp3));
        if (!checked) {
            return checked.err();
        }
        in._shape = *checked;
        auto tags = tags_of(p);
        if (!tags) {
            return tags.err();
        }
        in._tags = *tags;
        return in;
    }

    auto prepare_copy(call_context& ctx, const aws_ec2::params& p) -> plan_result {
        auto in = copy_inputs(ctx, p);
        if (!in) {
            return in.err();
        }
        authz_plan plan;
        auto& src = plan.on("volume", render_id(id_kind::volume, in->_source._id));
        src._resource_tags = to_pairs(in->_source._tags);
        auto& c = plan.on("volume", "*");
        c._keys.emplace_back(
            "ec2:VolumeType",
            std::vector<std::string>{std::string(volume_type_name(in->_shape._type))});
        c._keys.emplace_back("ec2:VolumeSize",
                             std::vector<std::string>{std::to_string(in->_shape._size)});
        c._keys.emplace_back("ec2:Encrypted", std::vector<std::string>{"true"});
        c._keys.emplace_back("ec2:AvailabilityZone", std::vector<std::string>{in->_source._zone});
        if (!in->_tags.empty()) {
            plan.tag_on_create(ctx._operation, "volume", "*", to_pairs(in->_tags));
        }
        return plan;
    }

    auto copy(call_context& ctx, const aws_ec2::params& p) -> result_xml {
        return run_once(_catalog, ctx, p, 24LL * 60 * 60 * 1000, [&]() -> result_xml {
            auto in = copy_inputs(ctx, p);
            if (!in) {
                return in.err();
            }
            const auto ids = _catalog.catalog(allocate_ids_command{id_kind::volume, 1});
            if (!ids) {
                return unavailable();
            }
            if (ids->_status != catalog_status::ok) {
                return aws_ec2::make_error(aws_ec2::codes::internal_error,
                                           "The region has run out of volume identifiers.");
            }
            const auto& src = in->_source;
            volume_record v;
            v._id = ids->_first;
            v._account = src._account;
            v._zone = src._zone;
            v._type = in->_shape._type;
            v._size_gib = in->_shape._size;
            v._iops = in->_shape._iops;
            v._throughput = in->_shape._throughput;
            v._multi_attach = in->_shape._multi_attach;
            v._kms_key = src._kms_key;
            v._lineage = src._lineage;  // a clone shares its source's lineage
            v._source_volume = src._id;
            v._created_ms = now_ms();
            v._tags = in->_tags;
            const auto put = _records.submit(put_volume_command{v});
            if (!put ||
                (*put != volume_record_status::ok && *put != volume_record_status::duplicate)) {
                return unavailable();
            }
            auto spec = spec_of(v._id, v._lineage, in->_shape);
            spec._source = volume_source{._kind = volume_source::kind::copy, ._id = src._id};
            const auto r = _backend.create(spec);
            if (r != volume_refusal::none) {
                (void)_records.submit(fail_volume_command{v._account, v._id});
                if (r == volume_refusal::busy) {
                    return aws_ec2::make_error("IncorrectState",
                                               "Volume " + render_id(id_kind::volume, src._id) +
                                                   " is being moved, or is still copying its own "
                                                   "contents; copy it once that ends.");
                }
                return refusal_error(r, render_id(id_kind::volume, src._id));
            }
            aws_query::xml_writer w;
            w.open("volumeSet").open("item");
            render_volume(w, v, _backend.condition(v._id));
            w.close().close();
            return w.str();
        });
    }

    auto remove(call_context& ctx, const aws_ec2::params& p) -> result_xml {
        const auto id = *volume_id(p);
        const auto rendered = render_id(id_kind::volume, id);
        const auto v = record(ctx, id);
        if (!v || v->_deleted_ms != 0) {
            return not_found(rendered);
        }
        const auto r = delete_record(*v);
        if (r == volume_refusal::unavailable) {
            return unavailable();
        }
        if (r != volume_refusal::none) {
            return refusal_error(r, rendered);
        }
        return std::string(aws_ec2::return_true);
    }

    /// DeleteVolume's steps: the backend's volume, the record, then the
    /// lineage's key once nothing else uses it. `unavailable` when the
    /// record group cannot commit.
    auto delete_record(const volume_record& v) -> volume_refusal {
        if (!v._failed) {
            const auto r = _backend.destroy(v._id);
            if (r != volume_refusal::none && r != volume_refusal::unknown) {
                return r;
            }
        }
        const auto d = _records.submit(delete_volume_record_command{v._account, v._id, now_ms()});
        if (!d) {
            return volume_refusal::unavailable;
        }
        const auto in_use = read_records(
            [&](const volume_record_state_machine& sm) { return sm.lineage_in_use(v._lineage); });
        if (!in_use) {
            (void)_keys.retire(v._account, v._lineage);  // purge() retries a failure
        }
        return volume_refusal::none;
    }

    auto write_modification(aws_query::xml_writer& w, const volume_record& v,
                            const volume_modification& m,
                            const std::optional<volume_condition>& c) const -> void {
        const auto state = modification_state(v, m, c);
        w.element("volumeId", render_id(id_kind::volume, v._id))
            .element("modificationState", state)
            .element("targetSize", std::to_string(m._target_size))
            .element("targetIops", std::to_string(m._target_iops))
            .element("targetVolumeType", volume_type_name(m._target_type))
            .element("targetThroughput", std::to_string(m._target_throughput))
            .boolean("targetMultiAttachEnabled", m._target_multi_attach)
            .element("originalSize", std::to_string(m._original_size))
            .element("originalIops", std::to_string(m._original_iops))
            .element("originalVolumeType", volume_type_name(m._original_type))
            .element("originalThroughput", std::to_string(m._original_throughput))
            .boolean("originalMultiAttachEnabled", m._original_multi_attach)
            .element("progress", state == "completed" ? "100" : "50")
            .element("startTime", aws_ec2::timestamp(std::chrono::system_clock::time_point(
                                      std::chrono::milliseconds(m._start_ms))));
    }

    auto modify(call_context& ctx, const aws_ec2::params& p) -> result_xml {
        const auto id = *volume_id(p);
        const auto rendered = render_id(id_kind::volume, id);
        const auto v = record(ctx, id);
        if (!v || v->_deleted_ms != 0 || v->_failed) {
            return not_found(rendered);
        }
        const auto c = _backend.condition(id);
        if (!v->_modifications.empty() &&
            modification_state(*v, v->_modifications.back(), c) != "completed") {
            return aws_ec2::make_error(
                "IncorrectModificationState",
                "Volume " + rendered + " is already being modified; wait for it to complete.");
        }
        auto size = p.integer("Size", 1, 1LL << 20);
        auto iops = p.integer("Iops", 1, 1LL << 20);
        auto tput = p.integer("Throughput", 1, 1LL << 20);
        auto multi = p.boolean("MultiAttachEnabled");
        for (const auto* e : {&size, &iops, &tput}) {
            if (!*e) {
                return e->err();
            }
        }
        if (!multi) {
            return multi.err();
        }
        shape target{._type = v->_type,
                     ._size = static_cast<std::uint32_t>(size->value_or(v->_size_gib)),
                     ._iops = static_cast<std::uint32_t>(iops->value_or(v->_iops)),
                     ._throughput = static_cast<std::uint32_t>(tput->value_or(v->_throughput)),
                     ._multi_attach = multi->value_or(v->_multi_attach)};
        if (const auto t = p.get("VolumeType")) {
            const auto type = parse_volume_type(*t);
            if (!type) {
                return invalid("Value (" + std::string(*t) +
                               ") for parameter volumeType is invalid.");
            }
            target._type = *type;
        }
        if (target._size < v->_size_gib) {
            return invalid("New size cannot be smaller than existing size.");
        }
        // Moving between types keeps what the caller gave and lets the new
        // type's defaults fill the rest, as EBS does.
        const bool same_type = target._type == v->_type;
        auto checked =
            check_shape(target, iops->has_value() || (same_type && v->_type != volume_type::gp2),
                        tput->has_value() || (same_type && v->_type == volume_type::gp3));
        if (!checked) {
            return checked.err();
        }
        if (checked->_type == v->_type && checked->_size == v->_size_gib &&
            checked->_iops == v->_iops && checked->_throughput == v->_throughput &&
            checked->_multi_attach == v->_multi_attach) {
            return invalid("New parameters must differ from the volume's current ones.");
        }
        const auto r = _backend.modify(spec_of(id, v->_lineage, *checked));
        if (r != volume_refusal::none) {
            return refusal_error(r, rendered);
        }
        const volume_modification m{._start_ms = now_ms(),
                                    ._original_type = v->_type,
                                    ._original_size = v->_size_gib,
                                    ._original_iops = v->_iops,
                                    ._original_throughput = v->_throughput,
                                    ._original_multi_attach = v->_multi_attach,
                                    ._target_type = checked->_type,
                                    ._target_size = checked->_size,
                                    ._target_iops = checked->_iops,
                                    ._target_throughput = checked->_throughput,
                                    ._target_multi_attach = checked->_multi_attach};
        if (!_records.submit(modify_volume_record_command{v->_account, id, m})) {
            return unavailable();
        }
        const auto after = record(ctx, id);
        aws_query::xml_writer w;
        w.open("volumeModification");
        write_modification(w, *after, after->_modifications.back(), _backend.condition(id));
        w.close();
        return w.str();
    }

    auto enable_io(call_context& ctx, const aws_ec2::params& p) -> result_xml {
        const auto id = *volume_id(p);
        const auto rendered = render_id(id_kind::volume, id);
        const auto v = record(ctx, id);
        if (!v || v->_deleted_ms != 0 || v->_failed) {
            return not_found(rendered);
        }
        const auto c = _backend.condition(id);
        if (c && !c->_io_suspended) {
            return std::string(aws_ec2::return_true);  // nothing to resume
        }
        const auto r = _backend.enable_io(id);
        if (r != volume_refusal::none) {
            return refusal_error(r, rendered);
        }
        return std::string(aws_ec2::return_true);
    }

    auto modify_attribute(call_context& ctx, const aws_ec2::params& p) -> result_xml {
        const auto id = *volume_id(p);
        const auto rendered = render_id(id_kind::volume, id);
        auto value = p.boolean("AutoEnableIO.Value");
        if (!value) {
            return value.err();
        }
        if (!*value) {
            return aws_ec2::make_error(aws_ec2::codes::missing_parameter,
                                       "The request must contain the parameter AutoEnableIO");
        }
        const auto r =
            _records.submit(set_auto_enable_io_command{ctx._principal.account, id, **value});
        if (!r) {
            return unavailable();
        }
        if (*r == volume_record_status::unknown) {
            return not_found(rendered);
        }
        return std::string(aws_ec2::return_true);
    }

    auto describe_attribute(call_context& ctx, const aws_ec2::params& p) -> result_xml {
        const auto id = *volume_id(p);
        const auto rendered = render_id(id_kind::volume, id);
        const auto attribute = p.get("Attribute");
        if (!attribute) {
            return aws_ec2::make_error(aws_ec2::codes::missing_parameter,
                                       "The request must contain the parameter Attribute");
        }
        const auto v = record(ctx, id);
        if (!v || (v->_deleted_ms != 0 && !_backend.condition(id))) {
            return not_found(rendered);
        }
        aws_query::xml_writer w;
        w.element("volumeId", rendered);
        if (*attribute == "autoEnableIO") {
            w.open("autoEnableIO").boolean("value", v->_auto_enable_io).close();
        } else if (*attribute == "productCodes") {
            w.raw("<productCodes/>");
        } else {
            return invalid("Value (" + std::string(*attribute) +
                           ") for parameter attribute is invalid.");
        }
        return w.str();
    }

    // ---- describes ----------------------------------------------------------------

    /// The account's visible records (deleted ones for an hour) matching
    /// the requested IDs, or the NotFound error for one that is not.
    [[nodiscard]] auto visible(const call_context& ctx, const aws_ec2::params& p,
                               std::string_view list) const
        -> aws_ec2::result<std::vector<volume_record>> {
        auto texts = p.list(list);
        if (!texts) {
            return texts.err();
        }
        std::vector<std::uint64_t> wanted;
        for (const auto& t : *texts) {
            const auto id = parse_id(id_kind::volume, t);
            if (!id) {
                return aws_ec2::make_error(malformed_id_code(id_kind::volume),
                                           "Invalid id: \"" + t + "\"");
            }
            wanted.push_back(*id);
        }
        const auto now = now_ms();
        auto out = read_records([&](const volume_record_state_machine& sm) {
            std::vector<volume_record> v;
            for (const auto& [id, r] : sm.volumes()) {
                if (r._account != ctx._principal.account ||
                    (r._deleted_ms != 0 && now - r._deleted_ms > k_deleted_shown_ms)) {
                    continue;
                }
                if (!wanted.empty() && std::ranges::find(wanted, id) == wanted.end()) {
                    continue;
                }
                v.push_back(r);
            }
            return v;
        });
        for (const auto id : wanted) {
            if (std::ranges::none_of(out, [&](const auto& r) { return r._id == id; })) {
                return not_found(render_id(id_kind::volume, id));
            }
        }
        return out;
    }

    template<class Fields, class Write>
    [[nodiscard]] auto describe(const call_context& ctx, const aws_ec2::params& p,
                                std::string_view list, std::string_view set_name,
                                const filter_names& names, std::int64_t lo, std::int64_t hi,
                                Fields fields, Write write) const -> result_xml {
        const auto fs = filter_set::read(p, names);
        if (!fs) {
            return fs.err();
        }
        auto records = visible(ctx, p, list);
        if (!records) {
            return records.err();
        }
        const auto context = page_context(ctx._operation, ctx._principal.account);
        const auto req = read_page(p, *_sealer, context, lo, hi);
        if (!req) {
            return req.err();
        }
        std::vector<std::pair<std::string, std::string>> items;
        for (const auto& v : *records) {
            const auto c = _backend.condition(v._id);
            const auto lookup = [&](std::string_view n) { return fields(v, c, n); };
            if (!fs->matches(lookup, v._tags)) {
                continue;
            }
            aws_query::xml_writer w;
            if (write(w, v, c)) {
                items.emplace_back(render_id(id_kind::volume, v._id), w.str());
            }
        }
        const auto pg = paginate(items, *req, *_sealer, context);
        std::string out = "<" + std::string(set_name) + ">";
        for (const auto& x : pg._items) {
            out += x;
        }
        return out + "</" + std::string(set_name) + ">" + next_token_xml(pg._next_token);
    }

    auto describe_volumes(call_context& ctx, const aws_ec2::params& p) -> result_xml {
        const auto fields = [this](const volume_record& v, const std::optional<volume_condition>& c,
                                   std::string_view n) -> std::vector<std::string> {
            if (n == "volume-id") {
                return {render_id(id_kind::volume, v._id)};
            }
            if (n == "size") {
                return {std::to_string(v._size_gib)};
            }
            if (n == "status") {
                return {std::string(state_of(v, c))};
            }
            if (n == "volume-type") {
                return {std::string(volume_type_name(v._type))};
            }
            if (n == "availability-zone") {
                return {v._zone};
            }
            if (n == "availability-zone-id") {
                return {zone_id(v._zone)};
            }
            if (n == "create-time") {
                return {aws_ec2::timestamp(std::chrono::system_clock::time_point(
                    std::chrono::milliseconds(v._created_ms)))};
            }
            if (n == "encrypted") {
                return {"true"};
            }
            if (n == "multi-attach-enabled") {
                return {v._multi_attach ? "true" : "false"};
            }
            if (n == "fast-restored") {
                return {v._fast_restored ? "true" : "false"};
            }
            if (n == "snapshot-id") {
                return v._snapshot == 0 ? std::vector<std::string>{}
                                        : std::vector{render_id(id_kind::snapshot, v._snapshot)};
            }
            if (n.starts_with("attachment.")) {
                std::vector<std::string> out;
                for (const auto& a : attachments(v)) {
                    if (n == "attachment.attach-time") {
                        out.push_back(aws_ec2::timestamp(std::chrono::system_clock::time_point(
                            std::chrono::milliseconds(a._attached_ms))));
                    } else if (n == "attachment.delete-on-termination") {
                        out.emplace_back(a._delete_on_termination ? "true" : "false");
                    } else if (n == "attachment.device") {
                        out.push_back(a._device);
                    } else if (n == "attachment.instance-id") {
                        out.push_back(a._instance);
                    } else if (n == "attachment.status") {
                        out.push_back(a._status);
                    }
                }
                return out;
            }
            return {};
        };
        return describe(ctx, p, "VolumeId", "volumeSet",
                        {"attachment.attach-time", "attachment.delete-on-termination",
                         "attachment.device", "attachment.instance-id", "attachment.status",
                         "availability-zone", "availability-zone-id", "create-time", "encrypted",
                         "fast-restored", "multi-attach-enabled", "size", "snapshot-id", "status",
                         "tag:", "tag-key", "tag-value", "volume-id", "volume-type"},
                        5, 500, fields,
                        [this](aws_query::xml_writer& w, const volume_record& v,
                               const std::optional<volume_condition>& c) {
                            w.open("item");
                            render_volume(w, v, c);
                            w.close();
                            return true;
                        });
    }

    auto describe_status(call_context& ctx, const aws_ec2::params& p) -> result_xml {
        const auto fields = [](const volume_record& v, const std::optional<volume_condition>& c,
                               std::string_view n) -> std::vector<std::string> {
            if (n == "availability-zone") {
                return {v._zone};
            }
            if (n == "volume-status.status") {
                return {std::string(status_of(v, c))};
            }
            if (n == "volume-status.details-name") {
                return {"io-enabled", "io-performance"};
            }
            if (n == "volume-status.details-status") {
                const bool io = c && !c->_io_suspended;
                return {io ? "passed" : "failed", "normal"};
            }
            if (n == "action.code") {
                return c && c->_io_suspended ? std::vector<std::string>{"enable-volume-io"}
                                             : std::vector<std::string>{};
            }
            if (n == "event.event-type") {
                return c && (c->_io_suspended || c->_loss_possible)
                           ? std::vector<std::string>{"potential-data-inconsistency"}
                           : std::vector<std::string>{};
            }
            return {};
        };
        return describe(
            ctx, p, "VolumeId", "volumeStatusSet",
            {"action.code", "availability-zone", "event.event-type", "volume-status.details-name",
             "volume-status.details-status", "volume-status.status"},
            5, 1000, fields,
            [this](aws_query::xml_writer& w, const volume_record& v,
                   const std::optional<volume_condition>& c) {
                const auto state = state_of(v, c);
                if (state == "deleted" || state == "deleting") {
                    return false;
                }
                const auto status = status_of(v, c);
                const bool io = c && !c->_io_suspended;
                const auto id = render_id(id_kind::volume, v._id);
                w.open("item")
                    .element("volumeId", id)
                    .element("availabilityZone", v._zone)
                    .element("availabilityZoneId", zone_id(v._zone))
                    .open("volumeStatus")
                    .element("status", status)
                    .open("details")
                    .open("item")
                    .element("name", "io-enabled")
                    .element("status", io ? "passed" : "failed")
                    .close()
                    .open("item")
                    .element("name", "io-performance")
                    .element("status", "normal")
                    .close()
                    .close()
                    .close();
                w.open("eventsSet");
                if (c && (c->_io_suspended || c->_loss_possible)) {
                    w.open("item")
                        .element("eventType", "potential-data-inconsistency")
                        .element("description",
                                 c->_io_suspended
                                     ? "I/O is suspended: no replica is known to be in sync."
                                     : "I/O resumed from a replica not known to be in sync.")
                        .close();
                }
                w.close().open("actionsSet");
                if (c && c->_io_suspended) {
                    w.open("item")
                        .element("code", "enable-volume-io")
                        .element("description", "Enable volume I/O")
                        .close();
                }
                w.close().close();
                return true;
            });
    }

    auto describe_modifications(call_context& ctx, const aws_ec2::params& p) -> result_xml {
        const auto fields = [](const volume_record& v, const std::optional<volume_condition>& c,
                               std::string_view n) -> std::vector<std::string> {
            if (v._modifications.empty()) {
                return {};
            }
            const auto& m = v._modifications.back();
            if (n == "volume-id") {
                return {render_id(id_kind::volume, v._id)};
            }
            if (n == "modification-state") {
                return {std::string(modification_state(v, m, c))};
            }
            if (n == "target-size") {
                return {std::to_string(m._target_size)};
            }
            if (n == "target-iops") {
                return {std::to_string(m._target_iops)};
            }
            if (n == "target-volume-type") {
                return {std::string(volume_type_name(m._target_type))};
            }
            if (n == "original-size") {
                return {std::to_string(m._original_size)};
            }
            if (n == "original-iops") {
                return {std::to_string(m._original_iops)};
            }
            if (n == "original-volume-type") {
                return {std::string(volume_type_name(m._original_type))};
            }
            if (n == "start-time") {
                return {aws_ec2::timestamp(
                    std::chrono::system_clock::time_point(std::chrono::milliseconds(m._start_ms)))};
            }
            return {m._target_multi_attach ? "true" : "false"};  // target-multi-attach-enabled
        };
        // Only volumes asked for by ID answer NotFound for "never modified".
        return describe(ctx, p, "VolumeId", "volumeModificationSet",
                        {"modification-state", "original-iops", "original-size",
                         "original-volume-type", "start-time", "target-iops", "target-size",
                         "target-volume-type", "target-multi-attach-enabled", "volume-id"},
                        1, 500, fields,
                        [this](aws_query::xml_writer& w, const volume_record& v,
                               const std::optional<volume_condition>& c) {
                            if (v._modifications.empty() || v._deleted_ms != 0) {
                                return false;
                            }
                            w.open("item");
                            write_modification(w, v, v._modifications.back(), c);
                            w.close();
                            return true;
                        });
    }
};

}  // namespace kythira::ec2
