// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file block_volume_backend.hpp
/// @brief What a block volume API asks of a block storage backend, and how
///        it runs a backend's controller on a Raft group's leader.
///
/// The EC2 module's volume operations (`services/ec2/`, `ec2_volumes.hpp`)
/// serve EBS calls over a backend chosen per volume class: antikythera's
/// hold, through its volume master, or khold (`services/khold/`, the
/// khold-block-service spec, task 21). Modules may not include each other
/// (services/README.md, "Boundary rules"), so the interface between them is
/// this core concept: the EC2 module calls a `block_volume_backend`, the
/// khold module implements one, and the daemon that runs both wires them
/// together.
///
/// Sizes are in 512-byte blocks, as EBS presents a volume; a backend with
/// larger blocks converts. Classes are `general` (gp2/gp3) and
/// `provisioned` (io1/io2).

#include <raft/committed_records.hpp>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>

namespace kythira {

/// The bytes in one block of `block_volume_spec::_capacity_blocks`.
inline constexpr std::uint32_t k_block_volume_block_size = 512;

/// What the API asks of the backend: blocks, class, QoS.
struct block_volume_spec {
    std::uint64_t _id = 0;
    std::uint64_t _lineage = 0;
    std::uint64_t _capacity_blocks = 0;
    bool _provisioned = false;  ///< class provisioned (3 replicas), else general (2)
    std::uint32_t _iops = 0;
    std::uint32_t _mib_per_s = 0;
    bool _multi_attach = false;
};

/// The backend's view of one volume, which the API derives its states from.
struct block_volume_condition {
    std::size_t _members = 0;
    std::size_t _reported = 0;  ///< members that reported the current layout or config
    std::size_t _in_sync = 0;   ///< data replicas in sync (khold: in the worst stripe group)
    std::size_t _replicas = 0;  ///< the class's replication factor
    std::size_t _attachments = 0;
    std::uint64_t _capacity_blocks = 0;
    /// The volume can serve I/O. hold: its primary holds a lease and no
    /// failover is under way. khold, which has no controller leases (its
    /// stripe groups elect their own leaders): every stripe group has
    /// reported a leader.
    bool _serving = false;
    bool _io_suspended = false;
    bool _impaired = false;
    bool _loss_possible = false;
    /// Restored from a snapshot or image and not every chunk is copied
    /// yet: reads of the rest wait for the source. khold only.
    bool _hydrating = false;
    /// A fast snapshot restore that is not hydrated yet: the API reports
    /// the volume `creating` and it cannot be attached. khold only.
    bool _creating = false;
};

/// The backend's refusals, as the API maps them to its errors.
enum class block_volume_refusal : std::uint8_t {
    none,
    no_placement,  ///< InsufficientVolumeCapacity
    attached,      ///< VolumeInUse
    unknown,       ///< InvalidVolume.NotFound
    busy,          ///< IncorrectModificationState
    shrink,        ///< InvalidParameterValue
    no_candidate,  ///< nothing to resume I/O from
    unavailable,   ///< not leading, or the commit was lost: retry
    other,
};

class block_volume_backend {
public:
    block_volume_backend() = default;
    block_volume_backend(const block_volume_backend&) = delete;
    block_volume_backend(block_volume_backend&&) = delete;
    auto operator=(const block_volume_backend&) -> block_volume_backend& = delete;
    auto operator=(block_volume_backend&&) -> block_volume_backend& = delete;
    virtual ~block_volume_backend() = default;

    virtual auto create(const block_volume_spec& spec) -> block_volume_refusal = 0;
    virtual auto destroy(std::uint64_t id) -> block_volume_refusal = 0;
    /// Size, QoS and class in one change (each part only when it differs).
    virtual auto modify(const block_volume_spec& spec) -> block_volume_refusal = 0;
    virtual auto enable_io(std::uint64_t id) -> block_volume_refusal = 0;
    [[nodiscard]] virtual auto condition(std::uint64_t id) const
        -> std::optional<block_volume_condition> = 0;
};

/// A backend whose controller runs on a Raft group's leader over records
/// that group commits (committed_records.hpp): the host commits each batch
/// before anything the controller decided leaves the leader, and rebuilds
/// the controller from the committed records when leadership changes.
class hosted_block_volume_backend : public block_volume_backend {
public:
    using time = std::chrono::milliseconds;  ///< the leader's monotonic clock

    /// This node became the group's leader, everything committed before it
    /// applied: rebuild from the committed records. False (and not leading)
    /// when they cannot be read or do not decode.
    virtual auto take_leadership(time now) -> bool = 0;
    /// Leadership lost: the controller and anything unreleased go.
    virtual auto step_down() -> void = 0;
    [[nodiscard]] virtual auto leading() const -> bool = 0;
    /// Periodic work: resends, replacements, migrations.
    virtual auto tick(time now) -> void = 0;
    /// One encoded host report (antikythera's `proto/report.hpp`), as the
    /// fleet layer received it; reports the backend has no use for are
    /// ignored. Reports stay in the leader's memory.
    virtual auto on_report(std::span<const std::byte> report, time now) -> void = 0;
};

}  // namespace kythira
